use crate::account::{Entry, Policy, escape};
use crate::model::{Protocol, Record, Result};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry, SearchOptions};
use libgssapi::{
    credential::{Cred, CredUsage},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL, OidSet},
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{env, io::Write, path::Path, process::Stdio, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(15);
const USER_ATTRS: &[&str] = &[
    "sAMAccountName",
    "displayName",
    "userAccountControl",
    "accountExpires",
    "msDS-User-Account-Control-Computed",
    "pwdLastSet",
    "msDS-UserPasswordExpiryTimeComputed",
    "msDS-ResultantPSO",
];
const GENERAL: &[&str] = &[
    "minPwdLength",
    "minPwdAge",
    "pwdHistoryLength",
    "pwdProperties",
    "maxPwdAge",
    "lockoutThreshold",
];
const PERSONAL: &[&str] = &[
    "msDS-MinimumPasswordLength",
    "msDS-MinimumPasswordAge",
    "msDS-PasswordHistoryLength",
    "msDS-PasswordComplexityEnabled",
    "msDS-MaximumPasswordAge",
    "msDS-LockoutThreshold",
];

pub type Tls = Arc<rustls::ClientConfig>;

pub fn tls(ca: Option<&str>) -> Result<Tls> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca) = ca {
        for cert in CertificateDer::pem_slice_iter(ca.as_bytes()) {
            roots
                .add(cert.map_err(|_| "域 CA 格式无效")?)
                .map_err(|_| "域 CA 无效")?;
        }
    } else {
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    }
    if roots.is_empty() {
        return Err("找不到受信任的 CA 证书");
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .map_err(|_| "TLS 初始化失败")?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

pub enum Failure {
    Network(&'static str),
    Kerberos(&'static str),
    Ticket(libgssapi::error::Error),
    Login,
    Read,
}
pub enum Change {
    Success,
    Rejected,
    Unknown,
}

pub struct Session {
    ldap: Ldap,
    dn: String,
    pub user: Entry,
    pub policy: Policy,
}

async fn read(
    ldap: &mut Ldap,
    base: &str,
    filter: Option<&str>,
    attrs: &[&'static str],
) -> std::result::Result<(String, Entry), Failure> {
    let scope = if filter.is_some() {
        Scope::Subtree
    } else {
        Scope::Base
    };
    let (mut rows, _) = ldap
        .with_search_options(SearchOptions::new().sizelimit(2))
        .with_timeout(WAIT)
        .search(base, scope, filter.unwrap_or("(objectClass=*)"), attrs)
        .await
        .map_err(|_| Failure::Read)?
        .success()
        .map_err(|_| Failure::Read)?;
    if rows.len() != 1 {
        return Err(Failure::Read);
    }
    let row = SearchEntry::construct(rows.remove(0));
    let mut result = Entry::default();
    for (key, values) in row.attrs {
        if let Some(&name) = attrs.iter().find(|a| a.eq_ignore_ascii_case(&key)) {
            result.0.insert(name, values);
        }
    }
    Ok((row.dn, result))
}

const CONTAINER_CONFIG: &str = "/etc/krb5.conf:/tmp/adcp-krb5.conf";

fn kdc_profile(
    realm: &str,
    host: &str,
) -> std::result::Result<Option<tempfile::NamedTempFile>, Failure> {
    if env::var("KRB5_CONFIG").as_deref() != Ok(CONTAINER_CONFIG)
        || Path::new("/etc/krb5.conf").exists()
    {
        return Ok(None);
    }
    let mut file = tempfile::Builder::new()
        .prefix("adcp-krb5.conf")
        .rand_bytes(0)
        .tempfile_in("/tmp")
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                Failure::Network("上次 Kerberos 认证尚未结束，请稍后检查")
            }
            _ => Failure::Kerberos("无法创建临时 Kerberos 配置，请检查 /tmp 权限"),
        })?;
    write_kdc_config(&mut file, realm, host)?;
    Ok(Some(file))
}

fn write_kdc_config(
    out: &mut impl Write,
    realm: &str,
    host: &str,
) -> std::result::Result<(), Failure> {
    if !crate::domain::dns_name(realm)
        || !crate::domain::dns_name(host)
        || !host.ends_with(&format!(".{}", realm.to_ascii_lowercase()))
    {
        return Err(Failure::Kerberos("域控主机名与 Kerberos 域不匹配"));
    }
    writeln!(
        out,
        "[libdefaults]\n udp_preference_limit = 1\n[realms]\n {realm} = {{\n  kdc = {host}\n }}"
    )
    .map_err(|_| Failure::Kerberos("无法写入临时 Kerberos 配置"))
}

fn credentials(
    principal: &str,
    password: &str,
) -> std::result::Result<Cred, libgssapi::error::Error> {
    let name = Name::new(principal.as_bytes(), Some(&GSS_NT_KRB5_PRINCIPAL))?;
    let mut mechs = OidSet::new()?;
    mechs.add(&GSS_MECH_KRB5)?;
    Cred::acquire_with_password(
        Some(&name),
        password,
        None,
        CredUsage::Initiate,
        Some(&mechs),
    )
}

async fn sasl_bind(mut ldap: Ldap, record: &Record) -> std::result::Result<Ldap, Failure> {
    let realm = record.plan.domain.to_ascii_uppercase();
    let principal = format!("{}@{realm}", record.plan.user);
    let host = record.plan.host.clone();
    let service = format!("{host}@{realm}");
    let password = Zeroizing::new(record.secrets.current.clone());
    let bind = tokio::task::spawn_blocking(move || {
        // 超时不会取消阻塞中的 GSSAPI，临时配置必须由该任务持有至绑定结束。
        let _profile = kdc_profile(&realm, &host)?;
        let cred = credentials(&principal, &password).map_err(Failure::Ticket)?;
        drop(password);
        let result = tokio::runtime::Handle::current()
            .block_on(timeout(
                WAIT,
                ldap.sasl_gssapi_cred_bind(cred.into(), &service),
            ))
            .map_err(|_| Failure::Kerberos("Kerberos 绑定超时，请检查域控和 KDC 连接"))?
            .map_err(|_| {
                Failure::Kerberos("Kerberos 绑定失败，请检查域控主机名、服务主体和系统时间")
            })?;
        // ldap3 在第三次 Bind 成功后才启用 SASL 加密，不能接受提前返回的成功响应。
        if result.rc != 0 || ldap.last_id() != 3 {
            return Err(Failure::Kerberos("域控未完成 Kerberos 加密绑定"));
        }
        Ok(ldap)
    });
    timeout(WAIT, bind)
        .await
        .map_err(|_| Failure::Kerberos("Kerberos 认证超时，请检查域内 DNS 和 KDC 连接"))?
        .map_err(|_| Failure::Kerberos("Kerberos 认证中断"))?
}

impl Session {
    pub async fn connect(record: &Record, tls: Tls) -> std::result::Result<Self, Failure> {
        let plan = &record.plan;
        let (url, message) = match plan.protocol {
            Protocol::Sasl => (
                format!("ldap://{}:389", plan.host),
                "无法连接域控 LDAP 389，请检查域控主机名、DNS 和网络",
            ),
            Protocol::Ldaps | Protocol::Kerberos => (
                format!("ldaps://{}:636", plan.host),
                "无法建立 LDAPS 连接，请检查内网、域控和 CA 证书",
            ),
        };
        let options = LdapConnSettings::new()
            .set_config(tls)
            .set_conn_timeout(WAIT);
        let (conn, mut ldap) = timeout(WAIT, LdapConnAsync::with_settings(options, &url))
            .await
            .map_err(|_| Failure::Network(message))?
            .map_err(|_| Failure::Network(message))?;
        ldap3::drive!(conn);
        if plan.protocol == Protocol::Sasl {
            ldap = sasl_bind(ldap, record).await?;
        } else {
            let login = format!("{}@{}", plan.user, plan.domain);
            ldap.with_timeout(WAIT)
                .simple_bind(&login, &record.secrets.current)
                .await
                .map_err(|_| Failure::Login)?
                .success()
                .map_err(|_| Failure::Login)?;
        }
        let base = plan
            .domain
            .split('.')
            .map(|s| format!("DC={s}"))
            .collect::<Vec<_>>()
            .join(",");
        let filter = format!(
            "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
            escape(&plan.user)
        );
        let (dn, user) = read(&mut ldap, &base, Some(&filter), USER_ATTRS).await?;
        if dn.is_empty() || !user.get("sAMAccountName").eq_ignore_ascii_case(&plan.user) {
            return Err(Failure::Read);
        }
        let pso = user.get("msDS-ResultantPSO");
        let fine = !pso.is_empty();
        let (path, attrs) = if fine {
            (pso, PERSONAL)
        } else {
            (base.as_str(), GENERAL)
        };
        let policy = match read(&mut ldap, path, None, attrs).await {
            Ok((_, row)) => Policy::read(&row, fine),
            Err(_) => Policy {
                source: "策略不可读",
                ..Policy::default()
            },
        };
        Ok(Self {
            ldap,
            dn,
            user,
            policy,
        })
    }

    pub async fn change(&mut self, record: &Record) -> Change {
        if record.plan.protocol == Protocol::Kerberos {
            return timeout(Duration::from_secs(30), kerberos(record))
                .await
                .unwrap_or(Change::Unknown);
        }
        let old = unicode_pwd(&record.secrets.current);
        let new = unicode_pwd(&record.secrets.pending);
        let modifications = vec![
            Mod::Delete(&b"unicodePwd"[..], [old.as_slice()].into()),
            Mod::Add(&b"unicodePwd"[..], [new.as_slice()].into()),
        ];
        match self
            .ldap
            .with_timeout(WAIT)
            .modify(&self.dn, modifications)
            .await
        {
            Ok(result) if result.rc == 0 => Change::Success,
            Ok(result) if matches!(result.rc, 19 | 50 | 53) => Change::Rejected,
            _ => Change::Unknown,
        }
    }

    pub async fn refresh(&mut self) -> Option<Entry> {
        read(&mut self.ldap, &self.dn, None, USER_ATTRS)
            .await
            .ok()
            .map(|(_, row)| row)
    }
}

fn unicode_pwd(password: &str) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity((password.len() + 2) * 2));
    bytes.extend([34, 0]);
    bytes.extend(password.encode_utf16().flat_map(u16::to_le_bytes));
    bytes.extend([34, 0]);
    bytes
}

async fn kerberos(record: &Record) -> Change {
    let principal = format!(
        "{}@{}",
        record.plan.user,
        record.plan.domain.to_ascii_uppercase()
    );
    let mut command = Command::new("/usr/bin/kpasswd");
    if env::var("KRB5_CONFIG").as_deref() == Ok(CONTAINER_CONFIG) {
        command.env_remove("KRB5_CONFIG");
    }
    let Ok(mut child) = command
        .arg(principal)
        .env("KRB5CCNAME", "MEMORY:adcp")
        .env_remove("KRB5_TRACE")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        return Change::Rejected;
    };
    let mut pipe = child.stdin.take().unwrap();
    let secrets = &record.secrets;
    for part in [&secrets.current, &secrets.pending, &secrets.pending] {
        if pipe.write_all(part.as_bytes()).await.is_err() || pipe.write_all(b"\n").await.is_err() {
            return Change::Unknown;
        }
    }
    drop(pipe);
    if child.wait().await.is_ok_and(|s| s.success()) {
        Change::Success
    } else {
        Change::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdc_matches_selected_controller_and_rejects_foreign_hosts() {
        let mut conf = Vec::new();
        assert!(write_kdc_config(&mut conf, "CORP.EXAMPLE", "dc01.corp.example").is_ok());
        let text = std::str::from_utf8(&conf).unwrap();
        assert!(text.contains("CORP.EXAMPLE = {\n  kdc = dc01.corp.example\n }"));
        assert!(text.contains("udp_preference_limit = 1"));
        for host in [
            "dc.other.example",
            "dc.notcorp.example",
            "dc\n kdc = another.corp.example",
        ] {
            assert!(write_kdc_config(&mut Vec::new(), "CORP.EXAMPLE", host).is_err());
        }
    }
}
