#[path = "../../src/account.rs"]
pub mod account;
mod ad;
#[path = "../../src/domain.rs"]
pub mod domain;
mod engine;
mod model;
mod vault;
mod web;

use axum_server::tls_rustls::{RustlsConfig, bind_rustls};
use engine::Engine;
use std::{env, fs, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

#[tokio::main(worker_threads = 2)]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let data = PathBuf::from(env::var_os("ADCP_DATA").unwrap_or_else(|| "data".into()));
    let keys = PathBuf::from(env::var_os("ADCP_KEYS").unwrap_or_else(|| "keys".into()));
    fs::create_dir_all(&data)?;
    fs::create_dir_all(&keys)?;
    if data.canonicalize()? == keys.canonicalize()? {
        return Err("数据卷和密钥卷不能相同".into());
    }
    let store = vault::Store::open(&data, &keys)?;
    let token = keys.join("admin.token");
    if !token.exists() {
        vault::create(&token, vault::token()?.as_bytes())?;
    }
    let admin = Zeroizing::new(fs::read_to_string(token)?.trim().to_string());
    if admin.len() < 32 || admin.len() > 256 || !admin.bytes().all(|v| v.is_ascii_graphic()) {
        return Err("admin.token 应为 32 至 256 个可见 ASCII 字符".into());
    }
    let cert = keys.join("web.crt");
    let key = keys.join("web.key");
    if !cert.exists() && !key.exists() {
        let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        if let Ok(host) = env::var("ADCP_HOST")
            && !host.is_empty()
        {
            names.push(host);
        }
        let pair = rcgen::generate_simple_self_signed(names)?;
        vault::create(&key, pair.signing_key.serialize_pem().as_bytes())?;
        vault::create(&cert, pair.cert.pem().as_bytes())?;
    }
    let https = RustlsConfig::from_pem_file(cert, key).await?;
    let engine = Arc::new(Engine {
        store,
        gate: Arc::new(Mutex::new(())),
        tls: ad::tls(&keys.join("domain-ca.pem"))?,
        client: reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?,
    });
    let addr: SocketAddr = env::var("ADCP_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:8443".into())
        .parse()?;
    let app = web::router(engine.clone(), admin);
    tokio::spawn(engine.schedule());
    println!("域账户助手 HTTPS {addr}");
    bind_rustls(addr, https)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
