use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::IpAddr;
use std::path::Path;
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, String>;
pub const CONFIG_FILE: &str = "domain.json";

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    pub dns: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<Controller>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Controller {
    pub host: String,
    pub address: IpAddr,
}

pub(crate) fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.bytes().any(|b| b.is_ascii_alphabetic())
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Domain {
    pub fn manual(name: &str) -> Result<Self> {
        Self {
            dns: name.trim().to_owned(),
            ..Self::default()
        }
        .validate()
    }

    pub fn validate(mut self) -> Result<Self> {
        self.dns.make_ascii_lowercase();
        if !dns_name(&self.dns) {
            return Err("请输入完整的 AD 域名，例如 corp.example.com".into());
        }
        if let Some(short) = &self.netbios
            && (short.is_empty()
                || short.encode_utf16().count() > 15
                || short
                    .chars()
                    .any(|c| c.is_control() || r#"\/@:. "#.contains(c)))
        {
            return Err("配置中的域简称无效".into());
        }
        if let Some(dc) = &mut self.controller {
            dc.host.make_ascii_lowercase();
            if !dns_name(&dc.host) || !dc.host.ends_with(&format!(".{}", self.dns)) {
                return Err("域控制器名称与域名不匹配".into());
            }
        }
        Ok(self)
    }

    pub fn load_saved(exe: &Path) -> Result<Option<Self>> {
        match File::open(exe.with_file_name(CONFIG_FILE)) {
            Ok(file) => Self::read(file).map(Some),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::read(File::open(path).map_err(|e| format!("无法打开配置，{e}"))?)
    }

    fn read(file: File) -> Result<Self> {
        const MAX: u64 = 16 * 1024;
        let mut bytes = Vec::new();
        file.take(MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("无法读取配置，{e}"))?;
        if bytes.len() as u64 > MAX {
            return Err("配置文件超过 16 KB".into());
        }
        let config: Self =
            serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
                .map_err(|_| "配置格式无效，请选择由域密码助手导出的 JSON 文件")?;
        config.validate()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, data).map_err(|e| format!("无法保存配置，{e}"))
    }

    pub fn account(&self, input: &str) -> Result<String> {
        let input = input.trim();
        let user = if let Some((prefix, name)) = input.split_once('\\') {
            if !prefix.eq_ignore_ascii_case(&self.dns)
                && !self
                    .netbios
                    .as_ref()
                    .is_some_and(|n| prefix.eq_ignore_ascii_case(n))
            {
                return Err("账户所属域不匹配，请只填写域登录名".into());
            }
            name
        } else {
            input
        };
        if user.is_empty()
            || user.trim() != user
            || user.ends_with('.')
            || user.encode_utf16().count() > 20
            || user
                .chars()
                .any(|c| c.is_control() || r#""/\[]:;|=,+*?<>@"#.contains(c))
        {
            return Err("请填写域登录名（sAMAccountName），不要使用邮箱地址".into());
        }
        Ok(user.to_owned())
    }
}

pub struct Passwords {
    pub old: Zeroizing<Vec<u16>>,
    pub new: Zeroizing<Vec<u16>>,
}

impl Passwords {
    pub fn new(old: &str, new: &str, confirm: &str) -> Result<Self> {
        if old.is_empty() || new.is_empty() || confirm.is_empty() {
            return Err("请填写原密码、新密码和确认密码".into());
        }
        if new != confirm {
            return Err("两次输入的新密码不一致".into());
        }
        if old == new {
            return Err("新密码不能与原密码相同".into());
        }
        let wide = |value: &str| -> Result<Zeroizing<Vec<u16>>> {
            if value.contains('\0') || value.encode_utf16().count() > 256 {
                return Err("密码含空字符或超过 Windows 长度限制".into());
            }
            let mut out = Zeroizing::new(Vec::with_capacity(value.len() + 1));
            out.extend(value.encode_utf16());
            out.push(0);
            Ok(out)
        };
        Ok(Self {
            old: wide(old)?,
            new: wide(new)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Domain {
        Domain {
            dns: "corp.example.com".into(),
            netbios: Some("OFFICE".into()),
            controller: Some(Controller {
                host: "dc01.corp.example.com".into(),
                address: "192.0.2.12".parse().unwrap(),
            }),
        }
    }

    #[test]
    fn startup_uses_only_domain_json_beside_the_executable() {
        let dir = std::env::temp_dir().join(format!("ad-cp-startup-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("renamed.exe");
        let config = dir.join("domain.json");
        profile().save(&dir.join("other.json")).unwrap();
        assert!(Domain::load_saved(&exe).unwrap().is_none());
        profile().save(&config).unwrap();
        let saved = Domain::load_saved(&exe).unwrap().unwrap();
        assert_eq!(saved.dns, "corp.example.com");
        assert_eq!(saved.netbios.as_deref(), Some("OFFICE"));
        assert_eq!(saved.controller.unwrap().address.to_string(), "192.0.2.12");
        std::fs::write(&config, r#"{"dns":"invalid"}"#).unwrap();
        assert!(Domain::load_saved(&exe).is_err());
        std::fs::remove_file(config).unwrap();
        std::fs::remove_file(dir.join("other.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn configuration_round_trip() {
        let path = std::env::temp_dir().join(format!("ad-cp-test-{}.json", std::process::id()));
        profile().save(&path).unwrap();
        let data = std::fs::read(&path).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "dns": "corp.example.com", "netbios": "OFFICE",
                "controller": { "host": "dc01.corp.example.com", "address": "192.0.2.12" }
            })
        );
        std::fs::write(&path, [&b"\xef\xbb\xbf"[..], &data].concat()).unwrap();
        let loaded = Domain::load(&path).unwrap();
        assert_eq!(loaded.controller.unwrap().host, "dc01.corp.example.com");
        std::fs::write(&path, r#"{"dns":"corp.example.com","password":"x"}"#).unwrap();
        assert!(Domain::load(&path).is_err());
        std::fs::write(&path, vec![0; 16385]).unwrap();
        assert!(Domain::load(&path).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dns_and_controller_boundaries() {
        assert_eq!(
            Domain::manual(" CORP.Example.COM ").unwrap().dns,
            "corp.example.com"
        );
        for name in [
            "",
            "workgroup",
            "127.0.0.1",
            "a..b",
            "-x.test",
            "corp.test:445",
            "corp.test\0.example",
            r"\\server.test",
            "file:///example.org",
        ] {
            assert!(Domain::manual(name).is_err());
        }
        let mut config = profile();
        config.controller.as_mut().unwrap().host = "dc01.othercorp.example.com".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn account_belongs_to_selected_domain() {
        for name in ["zhang", r"office\zhang", r"CORP.EXAMPLE.COM\zhang"] {
            assert_eq!(profile().account(name).unwrap(), "zhang");
        }
        for name in [
            "",
            r"other\user",
            r".\user",
            r"office\x\user",
            "a\0b",
            "user@other.test",
        ] {
            assert!(profile().account(name).is_err());
        }
    }

    #[test]
    fn passwords_preserve_spaces_and_surrogate_pairs() {
        let input = Passwords::new(" 原密 ", " 密码🔐", " 密码🔐").unwrap();
        assert_eq!(&*input.old, &" 原密 \0".encode_utf16().collect::<Vec<_>>());
        assert_eq!(&*input.new, &" 密码🔐\0".encode_utf16().collect::<Vec<_>>());
    }

    #[test]
    fn invalid_passwords_never_reach_windows() {
        assert!(Passwords::new("", "a", "a").is_err());
        assert!(Passwords::new("a", "", "").is_err());
        assert!(Passwords::new("a", "b", "c").is_err());
        assert!(Passwords::new("a", "a", "a").is_err());
        assert!(Passwords::new("a\0b", "c", "c").is_err());
        assert!(Passwords::new("a", "b\0c", "b\0c").is_err());
        assert!(Passwords::new(&"🔒".repeat(129), "b", "b").is_err());
    }
}
