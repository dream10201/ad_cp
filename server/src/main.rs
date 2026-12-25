#[path = "../../src/account.rs"]
pub mod account;
mod ad;
mod config;
#[path = "../../src/domain.rs"]
pub mod domain;
mod engine;
mod model;
mod vault;
mod web;
mod wifi;

use axum_server::tls_rustls::bind_rustls;
use engine::Engine;
use std::{env, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Mutex;

#[tokio::main(worker_threads = 2)]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let data = PathBuf::from(env::var_os("ADCP_DATA").unwrap_or_else(|| "data".into()));
    let keys = PathBuf::from(env::var_os("ADCP_KEYS").unwrap_or_else(|| "keys".into()));
    let args: Vec<_> = env::args().skip(1).collect();
    if !args.is_empty() {
        match args.as_slice() {
            [cmd] if cmd == "admin-token" => {
                println!("{}", vault::read_config(&data, &keys)?.admin)
            }
            [cmd] if cmd == "web-cert" => print!("{}", vault::read_config(&data, &keys)?.cert),
            [cmd] if cmd == "migrate-key" => vault::migrate_key(&data, &keys)?,
            _ => return Err("用法：ad_cp-server [admin-token | web-cert | migrate-key]".into()),
        }
        return Ok(());
    }
    let (store, config::Runtime { admin, https, tls }) = vault::Store::open(&data, &keys).await?;
    let engine = Arc::new(Engine {
        store,
        wifi: wifi::Wifi::load()?,
        gate: Arc::new(Mutex::new(())),
        tls,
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
