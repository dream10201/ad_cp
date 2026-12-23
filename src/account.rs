use crate::domain::{Result, dns_name};
use chrono::{DateTime, Local};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Entry(pub BTreeMap<&'static str, Vec<String>>);

impl Entry {
    pub fn get(&self, name: &str) -> &str {
        self.0
            .get(name)
            .and_then(|v| v.first())
            .map_or("", String::as_str)
    }

    pub fn number(&self, name: &str) -> Option<i64> {
        self.get(name).parse().ok()
    }

    pub fn writable(&self, name: &str) -> bool {
        self.0
            .get("allowedAttributesEffective")
            .is_some_and(|attrs| attrs.iter().any(|a| a.eq_ignore_ascii_case(name)))
    }

    pub fn flag(&self, name: &str, bit: i64) -> Option<bool> {
        self.number(name).map(|v| v & bit != 0)
    }

    pub fn name(&self) -> &str {
        ["displayName", "name", "sAMAccountName"]
            .iter()
            .map(|key| self.get(key))
            .find(|s| !s.is_empty())
            .unwrap_or("—")
    }

    pub fn expiry(&self) -> Expiry {
        if self.flag("userAccountControl", 0x10000) == Some(true) {
            return Expiry::Never;
        }
        match self.number("msDS-UserPasswordExpiryTimeComputed") {
            Some(i64::MAX) => Expiry::Never,
            Some(0) => Expiry::MustChange,
            _ if self.number("pwdLastSet") == Some(0) => Expiry::MustChange,
            value => filetime(value).map_or(Expiry::Unknown, Expiry::At),
        }
    }

    pub fn status(&self, now: i64) -> String {
        let mut flags = Vec::new();
        let disabled = self.flag("userAccountControl", 2);
        let locked = self.flag("msDS-User-Account-Control-Computed", 16);
        if disabled == Some(true) {
            flags.push("已禁用");
        }
        if locked == Some(true) {
            flags.push("已锁定");
        }
        if filetime(self.number("accountExpires")).is_some_and(|t| t <= now) {
            flags.push("账户已过期");
        }
        match self.expiry() {
            Expiry::MustChange => flags.push("下次登录必须改密"),
            Expiry::At(t) if t <= now => flags.push("密码已过期"),
            _ if self.flag("msDS-User-Account-Control-Computed", 0x800000) == Some(true) => {
                flags.push("密码已过期")
            }
            _ => {}
        }
        if !flags.is_empty() {
            flags.join(" · ")
        } else if disabled.is_none() || locked.is_none() || self.number("accountExpires").is_none()
        {
            "部分状态不可读".into()
        } else {
            "已启用 · 未锁定".into()
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Expiry {
    Unknown,
    Never,
    MustChange,
    At(i64),
}

pub fn filetime(value: Option<i64>) -> Option<i64> {
    let ticks = value?;
    if ticks <= 0 || ticks == i64::MAX {
        return None;
    }
    let time = ticks / 10_000_000 - 11_644_473_600;
    DateTime::from_timestamp(time, 0).map(|_| time)
}

pub fn date(time: Option<i64>) -> String {
    time.and_then(|t| DateTime::from_timestamp(t, 0))
        .map(|t| t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "未知".into())
}

pub fn days_left(time: i64, now: i64) -> i64 {
    let seconds = time.saturating_sub(now);
    seconds.div_euclid(86400) + i64::from(seconds.rem_euclid(86400) > 0)
}

impl Expiry {
    pub fn label(&self, now: i64) -> String {
        match self {
            Self::Never => "永不过期".into(),
            Self::Unknown => "到期时间不可读".into(),
            Self::MustChange => "下次登录必须改密".into(),
            Self::At(end) if *end <= now => format!("已过期 · {}", date(Some(*end))),
            Self::At(end) => format!(
                "剩余 {} 天 · {} 到期",
                days_left(*end, now),
                date(Some(*end))
            ),
        }
    }
}

#[derive(Default)]
pub struct Policy {
    pub source: &'static str,
    pub length: Option<i64>,
    pub history: Option<i64>,
    pub complexity: Option<bool>,
    pub min_age: Option<i64>,
    pub max_age: Option<i64>,
    pub lockout: Option<i64>,
}

fn seconds(ticks: i64) -> i64 {
    ticks.saturating_abs() / 10_000_000
}

impl Policy {
    pub fn read(row: &Entry, fine: bool) -> Self {
        let key = |general, personal| if fine { personal } else { general };
        Self {
            source: key("域默认策略", "账户细粒度策略"),
            length: row.number(key("minPwdLength", "msDS-MinimumPasswordLength")),
            history: row.number(key("pwdHistoryLength", "msDS-PasswordHistoryLength")),
            complexity: if fine {
                match row.get("msDS-PasswordComplexityEnabled") {
                    "TRUE" => Some(true),
                    "FALSE" => Some(false),
                    _ => None,
                }
            } else {
                row.flag("pwdProperties", 1)
            },
            min_age: row
                .number(key("minPwdAge", "msDS-MinimumPasswordAge"))
                .map(seconds),
            max_age: row
                .number(key("maxPwdAge", "msDS-MaximumPasswordAge"))
                .map(seconds),
            lockout: row.number(key("lockoutThreshold", "msDS-LockoutThreshold")),
        }
    }

    pub fn age(value: Option<i64>, maximum: bool) -> String {
        match value {
            None => "未知".into(),
            Some(s) if maximum && (s == 0 || s == seconds(i64::MIN)) => "不限制".into(),
            Some(0) => "不限制".into(),
            Some(s) if s % 86400 == 0 => format!("{} 天", s / 86400),
            Some(s) if s % 3600 == 0 => format!("{} 小时", s / 3600),
            Some(s) if s % 60 == 0 => format!("{} 分钟", s / 60),
            Some(s) => format!("{s} 秒"),
        }
    }

    pub fn preview(&self, user: &str, display: &str, password: &str) -> String {
        self.precheck(user, display, password).0
    }

    pub fn precheck(&self, user: &str, display: &str, password: &str) -> (String, bool) {
        let mut valid = true;
        let length = password.encode_utf16().count();
        let mut rules = vec![match self.length {
            Some(min) if (length as i64) < min => {
                valid = false;
                format!("长度不足 {length}/{min}")
            }
            Some(min) => format!("长度 {length}/{min} ✓"),
            None => format!("长度 {length}"),
        }];
        if self.complexity == Some(true) {
            let mut classes = [false; 5];
            for c in password.chars() {
                if c.is_uppercase() {
                    classes[0] = true;
                } else if c.is_lowercase() {
                    classes[1] = true;
                } else if c.is_numeric() {
                    classes[2] = true;
                } else if c.is_alphabetic() {
                    classes[3] = true;
                } else if !c.is_whitespace() && !c.is_control() {
                    classes[4] = true;
                }
            }
            let count = classes.iter().filter(|v| **v).count();
            rules.push(if count >= 3 {
                "字符类别 ✓".into()
            } else {
                valid = false;
                format!("字符类别不足 {count}/3")
            });
            let lower = zeroize::Zeroizing::new(password.to_lowercase());
            if std::iter::once(user)
                .chain(display.split([',', '.', '-', '_', ' ', '#', '\t']))
                .any(|part| part.chars().count() >= 3 && lower.contains(&part.to_lowercase()))
            {
                valid = false;
                rules.push("含账户或姓名".into());
            }
        }
        (rules.join("  ·  "), valid)
    }
}

pub fn escape(input: &str) -> String {
    let mut out = String::new();
    for c in input.chars() {
        match c {
            '*' => out.push_str(r"\2a"),
            '(' => out.push_str(r"\28"),
            ')' => out.push_str(r"\29"),
            '\\' => out.push_str(r"\5c"),
            '\0' => out.push_str(r"\00"),
            _ => out.push(c),
        }
    }
    out
}

pub fn contact_filter(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > 64
        || name.chars().any(char::is_control)
        || !name.chars().any(char::is_alphanumeric)
    {
        return Err("请输入 1 至 64 个字符的同事姓名".into());
    }
    let prefix = escape(name);
    Ok(format!(
        "(&(objectCategory=person)(objectClass=user)(|(displayName={prefix}*)(cn={prefix}*)))"
    ))
}

pub fn share_allowed(path: &str, domain: &str) -> bool {
    let Some(tail) = path.strip_prefix(r"\\") else {
        return false;
    };
    let Some((server, share)) = tail.split_once('\\') else {
        return false;
    };
    let host = server.to_ascii_lowercase();
    let fqdn = if host.contains('.') {
        host
    } else {
        format!("{host}.{domain}")
    };
    dns_name(&fqdn)
        && (fqdn == domain || fqdn.ends_with(&format!(".{domain}")))
        && server.bytes().any(|b| b.is_ascii_alphabetic())
        && !share
            .chars()
            .any(|c| c.is_control() || r#"/:"*?<>|"#.contains(c))
        && share
            .trim_end_matches('\\')
            .split('\\')
            .all(|s| !s.trim().is_empty() && !s.ends_with(['.', ' ']))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(items: &[(&'static str, &str)]) -> Entry {
        Entry(
            items
                .iter()
                .map(|&(name, value)| (name, vec![value.to_string()]))
                .collect(),
        )
    }

    #[test]
    fn expiry_and_elapsed_days() {
        let mut me = entry(&[("msDS-UserPasswordExpiryTimeComputed", "116444736010000000")]);
        assert_eq!(me.expiry(), Expiry::At(1));
        assert_eq!(days_left(86401, 0), 2);
        assert_eq!(days_left(1, 0), 1);
        assert_eq!(days_left(0, 0), 0);
        assert_eq!(days_left(0, 3 * 86400), -3);
        me.0.insert("pwdLastSet", vec!["0".into()]);
        assert_eq!(me.expiry(), Expiry::MustChange);
        me.0.insert("userAccountControl", vec!["65536".into()]);
        assert_eq!(me.expiry(), Expiry::Never);
        assert_eq!(
            entry(&[("msDS-UserPasswordExpiryTimeComputed", "9223372036854775807")]).expiry(),
            Expiry::Never
        );
        assert_eq!(Entry::default().expiry(), Expiry::Unknown);
    }

    #[test]
    fn account_and_password_expiry_are_separate() {
        let me = entry(&[
            ("userAccountControl", "514"),
            ("accountExpires", "116444736100000000"),
            ("msDS-User-Account-Control-Computed", "16"),
            ("pwdLastSet", "0"),
        ]);
        let status = me.status(15);
        for s in ["已禁用", "已锁定", "账户已过期", "必须改密"] {
            assert!(status.contains(s));
        }
        assert!(!me.status(1).contains("账户已过期"));
        assert!(Entry::default().status(0).contains("不可读"));
    }

    #[test]
    fn policy_names_and_intervals() {
        let row = entry(&[
            ("minPwdLength", "8"),
            ("pwdProperties", "1"),
            ("minPwdAge", "-864000000000"),
            ("maxPwdAge", "-9223372036854775808"),
            ("pwdHistoryLength", "20"),
            ("msDS-MinimumPasswordLength", "16"),
            ("msDS-PasswordComplexityEnabled", "FALSE"),
            ("msDS-MaximumPasswordAge", "-77760000000000"),
        ]);
        let p = Policy::read(&row, false);
        assert_eq!(p.complexity, Some(true));
        assert_eq!(p.length, Some(8));
        assert_eq!(p.history, Some(20));
        assert_eq!(Policy::age(p.min_age, false), "1 天");
        assert_eq!(Policy::age(p.max_age, true), "不限制");
        let fine = Policy::read(&row, true);
        assert_eq!(fine.length, Some(16));
        assert_eq!(fine.complexity, Some(false));
        assert_eq!(fine.history, None);
        assert_eq!(Policy::age(fine.max_age, true), "90 天");
    }

    #[test]
    fn password_hints_never_include_password() {
        let p = Policy {
            complexity: Some(true),
            length: Some(12),
            ..Default::default()
        };
        let msg = p.preview("alice", "Li Zhang", "aLiCe10");
        assert!(msg.contains("长度不足") && msg.contains("账户") && !msg.contains("aLiCe10"));
        assert!(p.preview("u", "Li Zhang", "xxZHANGxx").contains("姓名"));
        assert!(
            p.preview("user", "李小明", "acbdefg12345")
                .contains("类别不足")
        );
        assert!(
            p.preview("user", "李小明", "abc字12345678")
                .contains("类别 ✓")
        );
    }

    #[test]
    fn names_are_literal_and_search_is_bounded() {
        assert!(contact_filter("").is_err());
        assert!(contact_filter("*").is_err());
        assert!(contact_filter(&"张".repeat(65)).is_err());
        assert!(
            contact_filter("张(三)")
                .unwrap()
                .contains(r"displayName=张\28三\29*")
        );
        assert_eq!(escape("a*()\\\0"), r"a\2a\28\29\5c\00");
    }

    #[test]
    fn published_folders_are_domain_scoped() {
        for path in [
            r"\\files\资料",
            r"\\FILES.corp.test\Data\HR",
            r"\\corp.test\共享",
        ] {
            assert!(share_allowed(path, "corp.test"));
        }
        for path in [
            r"\\files.evilcorp.test\x",
            r"\\files\..\x",
            r"C:\Windows",
            r"\\.\pipe\test",
            r"\\127.0.0.1\x",
            r"\\?\unc\files\x",
            r"\\server\",
            r"\\files\x:stream",
        ] {
            assert!(!share_allowed(path, "corp.test"));
        }
    }

    #[test]
    fn editing_requires_effective_permissions() {
        let row = entry(&[("allowedAttributesEffective", "telephoneNumber")]);
        assert!(row.writable("telephoneNumber"));
        assert!(!row.writable("physicalDeliveryOfficeName"));
        assert!(!Entry::default().writable("telephoneNumber"));
    }
}
