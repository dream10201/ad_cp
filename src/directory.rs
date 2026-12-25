use crate::account::{Entry, Policy, contact_filter, escape, share_allowed};
use crate::credentials::Login;
use crate::ldap::{Connection, Error, Result};

pub const PHONE: &str = "telephoneNumber";
pub const OFFICE: &str = "physicalDeliveryOfficeName";
const PROFILE: &[&str] = &[
    "distinguishedName",
    "sAMAccountName",
    "displayName",
    "name",
    "userPrincipalName",
    "department",
    "title",
    "mail",
    "employeeID",
    "manager",
    PHONE,
    OFFICE,
    "allowedAttributesEffective",
    "userAccountControl",
    "msDS-User-Account-Control-Computed",
    "accountExpires",
    "pwdLastSet",
    "msDS-UserPasswordExpiryTimeComputed",
    "msDS-ResultantPSO",
];
const DEFAULT_RULES: &[&str] = &[
    "minPwdLength",
    "pwdHistoryLength",
    "pwdProperties",
    "minPwdAge",
    "maxPwdAge",
    "lockoutThreshold",
];
const PERSONAL_RULES: &[&str] = &[
    "msDS-MinimumPasswordLength",
    "msDS-PasswordHistoryLength",
    "msDS-PasswordComplexityEnabled",
    "msDS-MinimumPasswordAge",
    "msDS-MaximumPasswordAge",
    "msDS-LockoutThreshold",
];

pub enum Query {
    Refresh,
    Groups,
    Contacts(String),
    Shares,
    Update { phone: String, office: String },
}

impl Query {
    pub fn after_disconnect(self) -> Self {
        match self {
            Self::Update { .. } => Self::Refresh,
            read => read,
        }
    }
}

pub enum Reply {
    Profile,
    Groups(Vec<Entry>),
    Contacts(Vec<Entry>),
    Shares(Vec<Entry>),
    Updated,
}

pub struct Session {
    ldap: Connection,
    base: String,
    pub dns: String,
    pub user: String,
    pub me: Entry,
    pub manager: String,
    pub policy: Policy,
}

fn optional(rows: Result<Vec<Entry>>) -> Result<Option<Entry>> {
    match rows {
        Ok(rows) => Ok(rows.into_iter().next()),
        Err(Error::Other(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

impl Session {
    pub fn login(login: &Login) -> Result<Self> {
        let ldap = Connection::bind(login)?;
        let base = login
            .domain
            .dns
            .split('.')
            .map(|part| format!("DC={part}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut session = Self {
            ldap,
            base,
            dns: login.domain.dns.clone(),
            user: login.user.clone(),
            me: Entry::default(),
            manager: String::new(),
            policy: Policy::default(),
        };
        session.refresh()?;
        Ok(session)
    }

    fn refresh(&mut self) -> Result<()> {
        let filter = format!(
            "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
            escape(&self.user)
        );
        let mut rows = self.ldap.search(&self.base, Some(&filter), PROFILE, 2)?;
        if rows.len() != 1 {
            return Err("无法唯一确定当前账户".into());
        }
        let me = rows.remove(0);
        let dn = me.get("distinguishedName");
        if dn.is_empty() || !me.get("sAMAccountName").eq_ignore_ascii_case(&self.user) {
            return Err("目录账户与登录名不一致，请重新登录".into());
        }
        let manager = me.get("manager");
        let manager = if manager.is_empty() {
            String::new()
        } else {
            optional(self.ldap.search(manager, None, &["displayName", "name"], 1))?
                .map(|r| r.name().to_owned())
                .unwrap_or_default()
        };
        let pso = me.get("msDS-ResultantPSO");
        let (base, attrs) = if pso.is_empty() {
            (self.base.as_str(), DEFAULT_RULES)
        } else {
            (pso, PERSONAL_RULES)
        };
        self.policy = optional(self.ldap.search(base, None, attrs, 1))?
            .filter(|row| !row.0.is_empty())
            .map(|r| Policy::read(&r, !pso.is_empty()))
            .unwrap_or_else(|| Policy {
                source: "无权读取或策略不可用",
                ..Policy::default()
            });
        self.manager = manager;
        self.me = me;
        Ok(())
    }

    pub fn query(&mut self, request: &Query) -> Result<Reply> {
        match request {
            Query::Refresh => {
                self.refresh()?;
                Ok(Reply::Profile)
            }
            Query::Groups => {
                let filter = format!(
                    "(&(objectCategory=group)(member={}))",
                    escape(self.me.get("distinguishedName"))
                );
                let mut groups = self.ldap.search(
                    &self.base,
                    Some(&filter),
                    &["name", "groupType", "mail"],
                    500,
                )?;
                groups.sort_by(|a, b| a.name().cmp(b.name()));
                Ok(Reply::Groups(groups))
            }
            Query::Contacts(name) => {
                let filter = contact_filter(name)?;
                self.ldap
                    .search(
                        &self.base,
                        Some(&filter),
                        &[
                            "displayName",
                            "name",
                            "department",
                            "title",
                            "mail",
                            PHONE,
                            OFFICE,
                        ],
                        20,
                    )
                    .map(Reply::Contacts)
            }
            Query::Shares => {
                let mut shares = self.ldap.search(
                    &self.base,
                    Some("(&(objectClass=volume)(uNCName=*))"),
                    &["name", "uNCName"],
                    100,
                )?;
                shares.retain(|s| share_allowed(s.get("uNCName"), &self.dns));
                Ok(Reply::Shares(shares))
            }
            Query::Update { phone, office } => {
                let mut changes = Vec::new();
                for (key, value, limit) in [(PHONE, phone.trim(), 64), (OFFICE, office.trim(), 128)]
                {
                    if self.me.get(key) == value {
                        continue;
                    }
                    if !self.me.writable(key) {
                        return Err("该字段无修改权限".into());
                    }
                    if value.chars().any(char::is_control) || value.encode_utf16().count() > limit {
                        return Err(format!("字段含有控制字符或超过 {limit} 个字符").into());
                    }
                    changes.push((key, value));
                }
                if changes.is_empty() {
                    return Err("资料没有变化".into());
                }
                self.ldap
                    .replace(self.me.get("distinguishedName"), &changes)?;
                for (name, value) in changes {
                    self.me.0.insert(name, vec![value.to_owned()]);
                }
                Ok(Reply::Updated)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_retries_reads_without_replaying_writes() {
        let search = Query::Contacts("张".into());
        assert!(
            matches!(search.after_disconnect().after_disconnect(), Query::Contacts(name) if name == "张")
        );
        let write = Query::Update {
            phone: "123".into(),
            office: "A".into(),
        };
        assert!(matches!(write.after_disconnect(), Query::Refresh));
    }

    #[test]
    fn optional_lookups_do_not_hide_a_broken_session() {
        assert!(
            optional(Err(Error::Other("denied".into())))
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            optional(Err(Error::Offline("timeout".into()))),
            Err(Error::Offline(_))
        ));
        assert!(matches!(
            optional(Err(Error::Rejected("invalid".into()))),
            Err(Error::Rejected(_))
        ));
    }
}
