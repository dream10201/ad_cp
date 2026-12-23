use crate::account::{Entry, Policy, escape};
use crate::model::{Protocol, Record, Result};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry, SearchOptions};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{path::Path, process::Stdio, sync::Arc, time::Duration};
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

pub fn tls(ca: &Path) -> Result<Tls> {
    let mut roots = rustls::RootCertStore::empty();
    if ca.exists() {
        for cert in CertificateDer::pem_file_iter(ca).map_err(|_| "无法读取域 CA")? {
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
    Network,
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

impl Session {
    pub async fn connect(record: &Record, tls: Tls) -> std::result::Result<Self, Failure> {
        let plan = &record.plan;
        let url = format!("ldaps://{}:636", plan.host);
        let options = LdapConnSettings::new()
            .set_config(tls)
            .set_conn_timeout(WAIT);
        let (conn, mut ldap) = timeout(WAIT, LdapConnAsync::with_settings(options, &url))
            .await
            .map_err(|_| Failure::Network)?
            .map_err(|_| Failure::Network)?;
        ldap3::drive!(conn);
        let login = format!("{}@{}", plan.user, plan.domain);
        ldap.with_timeout(WAIT)
            .simple_bind(&login, &record.secrets.current)
            .await
            .map_err(|_| Failure::Login)?
            .success()
            .map_err(|_| Failure::Login)?;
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
    let Ok(mut child) = Command::new("/usr/bin/kpasswd")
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
