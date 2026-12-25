use crate::domain::{Controller, Domain, Passwords, Result};
use crate::ldap;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::NetManagement::*,
    Networking::ActiveDirectory::*,
    Security::Authentication::Identity::{
        ChangeAccountPasswordW, DOMAIN_PASSWORD_INFORMATION, FreeContextBuffer,
        MICROSOFT_KERBEROS_NAME_W, SECBUFFER_CHANGE_PASS_RESPONSE, SECBUFFER_VERSION, SecBuffer,
        SecBufferDesc,
    },
};

#[derive(Clone, Copy, PartialEq)]
pub enum Method {
    Windows,
    Kerberos,
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(crate) unsafe fn string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

pub fn local() -> Result<Domain> {
    let mut buf = null_mut();
    let code = unsafe {
        DsRoleGetPrimaryDomainInformation(null(), DsRolePrimaryDomainInfoBasic, &mut buf)
    };
    if code != 0 || buf.is_null() {
        return Err(format!("无法读取本机域信息（{code}）"));
    }
    let (dns, short) = unsafe {
        let info = &*buf.cast::<DSROLE_PRIMARY_DOMAIN_INFO_BASIC>();
        let names = (string(info.DomainNameDns), string(info.DomainNameFlat));
        DsRoleFreeMemory(buf.cast());
        names
    };
    if dns.is_empty() {
        return Err("本机未加入 AD 域，请导入配置或手动输入域名".into());
    }
    Domain {
        dns,
        netbios: (!short.is_empty()).then_some(short),
        controller: None,
    }
    .validate()
}

#[allow(non_upper_case_globals)]
pub fn locate(domain: &Domain) -> ldap::Result<Controller> {
    let mut buf = null_mut();
    let flags = DS_DIRECTORY_SERVICE_REQUIRED
        | DS_WRITABLE_REQUIRED
        | DS_RETURN_DNS_NAME
        | DS_IS_DNS_NAME
        | DS_FORCE_REDISCOVERY;
    let code = unsafe {
        DsGetDcNameW(
            null(),
            wide(&domain.dns).as_ptr(),
            null(),
            null(),
            flags,
            &mut buf,
        )
    };
    if code != 0 || buf.is_null() {
        let message = format!("未找到可写域控，请检查内网、VPN 和域 DNS（{code}）");
        return Err(match code {
            ERROR_NO_SUCH_DOMAIN
            | ERROR_NO_LOGON_SERVERS
            | ERROR_BAD_NETPATH
            | ERROR_NO_NETWORK
            | ERROR_NETWORK_UNREACHABLE
            | ERROR_HOST_UNREACHABLE
            | ERROR_SEM_TIMEOUT
            | ERROR_TIMEOUT
            | NERR_DCNotFound
            | 1722 => ldap::Error::Offline(message),
            _ => ldap::Error::Other(message),
        });
    }
    let (dns, host, address) = unsafe {
        let info = &*buf;
        let values = (
            string(info.DomainName),
            string(info.DomainControllerName),
            string(info.DomainControllerAddress),
        );
        NetApiBufferFree(buf.cast());
        values
    };
    if !domain.dns.eq_ignore_ascii_case(&dns) {
        return Err("Windows 返回的域与目标域不一致".into());
    }
    let host = host.trim_start_matches('\\').to_ascii_lowercase();
    let address = address
        .trim_start_matches('\\')
        .parse()
        .map_err(|_| "域控地址无效")?;
    if !crate::domain::dns_name(&host) || !host.ends_with(&format!(".{}", domain.dns)) {
        return Err("域控主机名与目标域不匹配".into());
    }
    Ok(Controller { host, address })
}

pub fn change(domain: Domain, account: String, passwords: Passwords, method: Method) -> Result<()> {
    let account = wide(&account);
    let code = match method {
        Method::Windows => unsafe {
            NetUserChangePassword(
                wide(&domain.dns).as_ptr(),
                account.as_ptr(),
                passwords.old.as_ptr(),
                passwords.new.as_ptr(),
            )
        },
        Method::Kerberos => {
            let mut policy = DOMAIN_PASSWORD_INFORMATION::default();
            let storage = std::ptr::from_mut(&mut policy).cast();
            let mut buffer = SecBuffer {
                BufferType: SECBUFFER_CHANGE_PASS_RESPONSE,
                cbBuffer: size_of::<DOMAIN_PASSWORD_INFORMATION>() as u32,
                pvBuffer: storage,
            };
            let mut output = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut buffer,
            };
            unsafe {
                let status = ChangeAccountPasswordW(
                    MICROSOFT_KERBEROS_NAME_W,
                    wide(&domain.dns).as_ptr(),
                    account.as_ptr(),
                    passwords.old.as_ptr(),
                    passwords.new.as_ptr(),
                    false,
                    0,
                    &mut output,
                );
                if !buffer.pvBuffer.is_null() && buffer.pvBuffer != storage {
                    FreeContextBuffer(buffer.pvBuffer);
                }
                status as u32
            }
        }
    };
    if code == 0 {
        Ok(())
    } else {
        Err(change_error(code))
    }
}

#[allow(non_upper_case_globals)]
fn change_error(code: u32) -> String {
    let message = match code {
        ERROR_INVALID_PASSWORD | NERR_BadPassword | ERROR_WRONG_PASSWORD => "原密码不正确",
        ERROR_LOGON_FAILURE | 0x8009030c => "身份验证失败，请核对账户和原密码",
        ERROR_NO_SUCH_USER | NERR_UserNotFound => "找不到该域账户",
        ERROR_ACCOUNT_LOCKED_OUT => "账户已锁定，请联系域管理员",
        ERROR_ACCOUNT_DISABLED => "账户已禁用，请联系域管理员",
        ERROR_PASSWORD_EXPIRED
        | ERROR_PASSWORD_MUST_CHANGE
        | NERR_PasswordExpired
        | NERR_PasswordMustChange => "密码已过期或必须更改，请通过域登录界面修改或联系管理员",
        ERROR_ACCESS_DENIED | NERR_PasswordCantChange => "访问被拒绝，请确认域策略允许用户自行改密",
        NERR_PasswordTooRecent => "距离上次改密时间太短，请稍后再试",
        NERR_PasswordHistConflict => "新密码与历史密码重复",
        ERROR_PASSWORD_RESTRICTION
        | NERR_PasswordTooShort
        | NERR_PasswordTooLong
        | NERR_PasswordNotComplexEnough
        | NERR_PasswordFilterError
        | 0xc000006c => "新密码不符合域策略，请检查长度、复杂度、历史密码和改密间隔",
        ERROR_BAD_NETPATH
        | ERROR_NO_SUCH_DOMAIN
        | ERROR_NO_LOGON_SERVERS
        | NERR_DCNotFound
        | 1722
        | 0x80090311 => "无法连接域控，请检查域 DNS、内网或 VPN",
        0x80090324 => "本机与域控时间不同步，请校准系统时钟",
        _ => "Windows 未确认改密成功，请核实账户状态后再操作",
    };
    if code > 0xffff {
        format!("{message}（0x{code:08X}）")
    } else {
        format!("{message}（{code}）")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_windows_and_kerberos_errors() {
        assert!(change_error(ERROR_INVALID_PASSWORD).contains("原密码"));
        assert!(change_error(NERR_PasswordTooShort).contains("域策略"));
        assert!(change_error(ERROR_ACCOUNT_LOCKED_OUT).contains("锁定"));
        assert!(change_error(SEC_E_NO_AUTHENTICATING_AUTHORITY as u32).contains("域控"));
        assert!(change_error(0x80000001).contains("0x80000001"));
    }

    #[test]
    fn wide_strings_stop_at_terminator() {
        let input = wide("域名\0suffix");
        assert_eq!(unsafe { string(input.as_ptr()) }, "域名");
        assert_eq!(unsafe { string(null()) }, "");
    }
}
