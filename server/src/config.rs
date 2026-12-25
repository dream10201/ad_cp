use crate::{
    ad,
    model::{Result, generated},
};
use axum_server::tls_rustls::RustlsConfig;
use serde::{Deserialize, Serialize};
use std::{
    env, fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Default, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct Config {
    pub admin: String,
    pub cert: String,
    key: String,
    ca: Option<String>,
}

pub struct Runtime {
    pub admin: Zeroizing<String>,
    pub https: RustlsConfig,
    pub tls: ad::Tls,
}

#[derive(Default)]
pub struct Imports(Vec<(PathBuf, fs::Metadata)>);

impl Imports {
    fn read(&mut self, keys: &Path, name: &str) -> Result<Option<String>> {
        let path = keys.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Ok(m) if m.is_file() => m,
            _ => return Err("请检查密钥卷中的配置文件及权限，导入仅支持普通文件"),
        };
        let text = fs::read_to_string(&path).map_err(|_| "无法读取待导入的配置文件")?;
        self.0.push((path, meta));
        Ok(Some(text))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn remove(self) -> Result<()> {
        for (path, old) in self.0 {
            let message = "配置已加密，原文件发生变化或无法删除，请检查密钥卷";
            let now = fs::symlink_metadata(&path).map_err(|_| message)?;
            if now.dev() != old.dev()
                || now.ino() != old.ino()
                || now.modified().ok() != old.modified().ok()
            {
                return Err(message);
            }
            fs::remove_file(path).map_err(|_| message)?;
        }
        Ok(())
    }
}

impl Config {
    pub fn import(keys: &Path, saved: Option<Self>) -> Result<(Self, Imports)> {
        let mut files = Imports::default();
        let first = saved.is_none();
        let mut config = saved.unwrap_or_default();
        if let Some(admin) = files.read(keys, "admin.token")? {
            config.admin.zeroize();
            config.admin.push_str(Zeroizing::new(admin).trim());
        } else if first {
            config.admin = generated(12)?;
        }
        let cert = files.read(keys, "web.crt")?;
        let key = files.read(keys, "web.key")?;
        if first && cert.is_none() && key.is_none() {
            let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
            if let Ok(host) = env::var("ADCP_HOST")
                && !host.is_empty()
            {
                names.push(host);
            }
            let pair =
                rcgen::generate_simple_self_signed(names).map_err(|_| "无法生成 HTTPS 证书")?;
            config.cert = pair.cert.pem();
            config.key = pair.signing_key.serialize_pem();
        } else {
            if let Some(cert) = cert {
                config.cert = cert;
            }
            if let Some(key) = key {
                config.key.zeroize();
                config.key = key;
            }
        }
        if let Some(ca) = files.read(keys, "domain-ca.pem")? {
            config.ca = (ca.trim() != "system").then_some(ca);
        }
        Ok((config, files))
    }

    pub fn validate_admin(admin: &str) -> Result<()> {
        if !(12..=256).contains(&admin.len()) || !admin.bytes().all(|v| v.is_ascii_graphic()) {
            return Err("管理口令应为 12 至 256 个可见 ASCII 字符");
        }
        Ok(())
    }

    pub async fn runtime(&self) -> Result<Runtime> {
        Self::validate_admin(&self.admin)?;
        if self.cert.contains("PRIVATE KEY") {
            return Err("web.crt 不应包含私钥");
        }
        let https =
            RustlsConfig::from_pem(self.cert.as_bytes().to_vec(), self.key.as_bytes().to_vec())
                .await
                .map_err(|_| "HTTPS 证书或私钥无效，或两者不匹配")?;
        Ok(Runtime {
            admin: Zeroizing::new(self.admin.clone()),
            https,
            tls: ad::tls(self.ca.as_deref())?,
        })
    }
}
