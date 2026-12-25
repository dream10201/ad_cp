use crate::domain::{Domain, Result};
use crate::settings::ClientFile;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

const LOGIN_FILE: &str = "ad_cp.login.dat";

#[derive(Clone)]
pub struct Login {
    pub domain: Domain,
    pub user: String,
    encrypted: Vec<u8>,
    pub saved: bool,
}

fn crypt(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_UI_FORBIDDEN;
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, null(), null(), null(), null(), flags, &mut output)
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                flags,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(format!(
                "登录凭据处理失败，{}",
                std::io::Error::last_os_error()
            ));
        }
        if output.pbData.is_null() {
            return Err("登录凭据为空".into());
        }
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = bytes.to_vec();
        bytes.zeroize();
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}

fn validate_password(password: &str) -> Result<()> {
    if password.is_empty() || password.contains('\0') || password.encode_utf16().count() > 256 {
        return Err("请输入有效的当前密码".into());
    }
    Ok(())
}

fn decode(data: &[u8]) -> Result<(&str, &str, &str)> {
    let invalid = "已保存的登录凭据无效";
    let text = std::str::from_utf8(data).map_err(|_| invalid)?;
    let (dns, rest) = text.split_once('\0').ok_or(invalid)?;
    let (user, password) = rest.split_once('\0').ok_or(invalid)?;
    validate_password(password)?;
    Ok((dns, user, password))
}

impl Login {
    pub fn new(domain: Domain, user: String, password: &str) -> Result<Self> {
        validate_password(password)?;
        let data = Zeroizing::new(format!("{}\0{user}\0{password}", domain.dns));
        Ok(Self {
            domain,
            user,
            encrypted: crypt(data.as_bytes(), true)?,
            saved: false,
        })
    }

    fn restore(encrypted: Vec<u8>) -> Result<Self> {
        let data = Zeroizing::new(crypt(&encrypted, false)?);
        let (dns, name, _) = decode(&data)?;
        let domain = Domain::manual(dns)?;
        let user = domain.account(name)?;
        Ok(Self {
            domain,
            user,
            encrypted,
            saved: true,
        })
    }

    pub fn load() -> Result<Option<Self>> {
        ClientFile::new(LOGIN_FILE)?
            .read()?
            .filter(|bytes| !bytes.is_empty())
            .map(Self::restore)
            .transpose()
    }

    pub fn password(&self) -> Result<Zeroizing<String>> {
        let data = Zeroizing::new(crypt(&self.encrypted, false)?);
        let (dns, user, password) = decode(&data)?;
        if !self.matches(dns, user) {
            return Err("保存的凭据与当前域账户不匹配".into());
        }
        Ok(Zeroizing::new(password.to_owned()))
    }

    pub fn matches(&self, dns: &str, user: &str) -> bool {
        self.domain.dns.eq_ignore_ascii_case(dns) && self.user.eq_ignore_ascii_case(user)
    }

    pub fn save(&mut self) -> Result<()> {
        if !self.saved {
            ClientFile::new(LOGIN_FILE)?.save(&self.encrypted)?;
            self.saved = true;
        }
        Ok(())
    }

    pub fn forget() -> Result<()> {
        ClientFile::new(LOGIN_FILE)?.clear()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_login_is_bound_to_the_original_account() {
        let password = " 保留空格🔐 ";
        let login = Login::new(
            Domain::manual("CORP.test").unwrap(),
            "alex".into(),
            password,
        )
        .unwrap();
        assert!(!login.saved);
        for field in ["corp.test", "alex", password] {
            assert!(
                !login
                    .encrypted
                    .windows(field.len())
                    .any(|part| part == field.as_bytes())
            );
        }
        let mut restored = Login::restore(login.encrypted).unwrap();
        assert!(restored.saved);
        assert!(restored.matches("CORP.test", "Alex"));
        assert_eq!(restored.password().unwrap().as_str(), password);
        restored.domain = Domain::manual("other.test").unwrap();
        assert!(restored.password().is_err());
        restored.domain = Domain::manual("corp.test").unwrap();
        restored.user = "other".into();
        assert!(restored.password().is_err());
    }

    #[test]
    fn invalid_credentials_cannot_be_restored() {
        assert!(Login::restore(vec![1, 2, 3]).is_err());
        for value in [
            "corp.test\0alex",
            "corp.test\0alex\0",
            "corp.test\0alex\0a\0b",
            "bad\0alex\0a",
            "corp.test\0a@b\0a",
        ] {
            assert!(Login::restore(crypt(value.as_bytes(), true).unwrap()).is_err());
        }
    }
}
