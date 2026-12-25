use crate::account::Entry;
use crate::credentials::Login;
use crate::native::{locate, string, wide};
use std::ptr::{from_ref, null, null_mut};
use windows_sys::Win32::Networking::Ldap::*;
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use zeroize::Zeroizing;

const NEGOTIATE: u32 = LDAP_AUTH_OTHERKIND as u32 | 0x0400;
pub struct Connection(*mut LDAP);

// Only the owner can issue requests. A connection is moved between worker threads, never shared.
unsafe impl Send for Connection {}

impl Drop for Connection {
    fn drop(&mut self) {
        unsafe {
            ldap_unbind(self.0);
        }
    }
}

struct Messages(*mut LDAPMessage);
impl Drop for Messages {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ldap_msgfree(self.0);
            }
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Offline(String),
    Rejected(String),
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<String> for Error {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Self::Other(message.into())
    }
}

impl Error {
    pub fn message(self) -> String {
        match self {
            Self::Offline(text) | Self::Rejected(text) | Self::Other(text) => text,
        }
    }
}

fn check(code: u32) -> Result<()> {
    let text = match code as i32 {
        LDAP_SUCCESS => return Ok(()),
        LDAP_INVALID_CREDENTIALS => {
            return Err(Error::Rejected(format!(
                "目录认证失败，请检查账户、密码或账户状态。已停止自动登录（LDAP {code}）"
            )));
        }
        LDAP_INSUFFICIENT_RIGHTS => "当前账户没有执行此操作的目录权限",
        LDAP_SERVER_DOWN | LDAP_CONNECT_ERROR | LDAP_TIMEOUT | LDAP_UNAVAILABLE | LDAP_BUSY => {
            return Err(Error::Offline(format!(
                "域控暂时不可用或连接超时（LDAP {code}）"
            )));
        }
        LDAP_NO_SUCH_OBJECT => "找不到目录对象，请刷新账户",
        LDAP_CONSTRAINT_VIOLATION | LDAP_INVALID_SYNTAX => "数据不符合域目录规则",
        _ => "域目录操作失败",
    };
    Err(Error::Other(format!("{text}（LDAP {code}）")))
}

fn timeout() -> LDAP_TIMEVAL {
    LDAP_TIMEVAL {
        tv_sec: 12,
        tv_usec: 0,
    }
}

impl Connection {
    pub fn bind(login: &Login) -> Result<Self> {
        let dc = locate(&login.domain)?;
        let host = wide(&dc.host);
        let ld = unsafe { ldap_initW(host.as_ptr(), LDAP_PORT) };
        if ld.is_null() {
            return Err("无法初始化 Windows LDAP".into());
        }
        let conn = Self(ld);
        for (option, value) in [
            (LDAP_OPT_PROTOCOL_VERSION, LDAP_VERSION3),
            (LDAP_OPT_REFERRALS, 0),
            (LDAP_OPT_AUTO_RECONNECT, 0),
            (LDAP_OPT_SEND_TIMEOUT, 12),
            (LDAP_OPT_SIGN, 1),
            (LDAP_OPT_ENCRYPT, 1),
        ] {
            check(unsafe { ldap_set_optionW(ld, option as i32, from_ref(&value).cast()) })?;
        }
        check(unsafe { ldap_connect(ld, &mut timeout()) })?;
        let mut user = wide(&login.user);
        let mut dns = wide(&login.domain.dns);
        let password = login.password()?;
        let mut secret = Zeroizing::new(Vec::with_capacity(password.len() + 1));
        secret.extend(password.encode_utf16().chain([0]));
        drop(password);
        let identity = SEC_WINNT_AUTH_IDENTITY_W {
            User: user.as_mut_ptr(),
            UserLength: (user.len() - 1) as u32,
            Domain: dns.as_mut_ptr(),
            DomainLength: (dns.len() - 1) as u32,
            Password: secret.as_mut_ptr(),
            PasswordLength: (secret.len() - 1) as u32,
            Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
        };
        check(unsafe { ldap_bind_sW(ld, null(), from_ref(&identity).cast(), NEGOTIATE) })?;
        drop(secret);
        for option in [LDAP_OPT_SIGN, LDAP_OPT_ENCRYPT] {
            let mut value = 0u32;
            check(unsafe {
                ldap_get_optionW(ld, option as i32, std::ptr::from_mut(&mut value).cast())
            })?;
            if value == 0 {
                return Err("目录会话未启用签名和加密，已断开连接".into());
            }
        }
        Ok(conn)
    }

    pub fn search(
        &mut self,
        base: &str,
        filter: Option<&str>,
        attrs: &[&'static str],
        limit: u32,
    ) -> Result<Vec<Entry>> {
        let scope = if filter.is_some() {
            LDAP_SCOPE_SUBTREE
        } else {
            LDAP_SCOPE_BASE
        };
        let names: Vec<_> = attrs.iter().map(|s| wide(s)).collect();
        let ptrs: Vec<_> = names.iter().map(|s| s.as_ptr()).chain([null()]).collect();
        let mut messages = Messages(null_mut());
        let code = unsafe {
            ldap_search_ext_sW(
                self.0,
                wide(base).as_ptr(),
                scope,
                wide(filter.unwrap_or("(objectClass=*)")).as_ptr(),
                ptrs.as_ptr(),
                0,
                null(),
                null(),
                &mut timeout(),
                limit,
                &mut messages.0,
            )
        };
        if code as i32 != LDAP_SIZELIMIT_EXCEEDED {
            check(code)?;
        }
        if messages.0.is_null() {
            return Err("目录没有返回结果".into());
        }
        let mut rows = Vec::new();
        unsafe {
            let mut current = ldap_first_entry(self.0, messages.0);
            while !current.is_null() && rows.len() < limit as usize {
                let mut entry = Entry::default();
                for (&name, attr) in attrs.iter().zip(&names) {
                    let values = ldap_get_valuesW(self.0, current, attr.as_ptr());
                    if values.is_null() {
                        continue;
                    }
                    let mut list = Vec::new();
                    let mut cursor = values;
                    while !(*cursor).is_null() {
                        list.push(string(*cursor));
                        cursor = cursor.add(1);
                    }
                    ldap_value_freeW(values.cast());
                    entry.0.insert(name, list);
                }
                rows.push(entry);
                current = ldap_next_entry(self.0, current);
            }
        }
        Ok(rows)
    }

    pub fn replace(&mut self, dn: &str, changes: &[(&str, &str)]) -> Result<()> {
        let mut data: Vec<_> = changes
            .iter()
            .map(|(name, value)| (wide(name), wide(value)))
            .collect();
        let mut values: Vec<_> = data
            .iter_mut()
            .map(|(_, v)| {
                [
                    if v.len() == 1 {
                        null_mut()
                    } else {
                        v.as_mut_ptr()
                    },
                    null_mut(),
                ]
            })
            .collect();
        let mut mods: Vec<_> = data
            .iter_mut()
            .zip(&mut values)
            .map(|((key, _), val)| LDAPModW {
                mod_op: LDAP_MOD_REPLACE,
                mod_type: key.as_mut_ptr(),
                mod_vals: LDAPModW_0 {
                    modv_strvals: val.as_mut_ptr(),
                },
            })
            .collect();
        let mut ptrs: Vec<_> = mods
            .iter_mut()
            .map(std::ptr::from_mut)
            .chain([null_mut()])
            .collect();
        check(unsafe { ldap_modify_sW(self.0, wide(dn).as_ptr(), ptrs.as_mut_ptr()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_transient_failures_trigger_reconnection() {
        for code in [
            LDAP_SERVER_DOWN,
            LDAP_CONNECT_ERROR,
            LDAP_TIMEOUT,
            LDAP_UNAVAILABLE,
            LDAP_BUSY,
        ] {
            assert!(matches!(check(code as u32), Err(Error::Offline(_))));
        }
        assert!(matches!(
            check(LDAP_INVALID_CREDENTIALS as u32),
            Err(Error::Rejected(_))
        ));
        for code in [
            LDAP_INSUFFICIENT_RIGHTS,
            LDAP_INVALID_SYNTAX,
            LDAP_STRONG_AUTH_REQUIRED,
            LDAP_OTHER,
        ] {
            assert!(matches!(check(code as u32), Err(Error::Other(_))));
        }
    }
}
