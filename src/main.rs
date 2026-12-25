#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(any(windows, test))]
pub mod account;
#[cfg(windows)]
mod credentials;
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod directory;
#[cfg(any(windows, test))]
mod domain;
#[cfg(windows)]
mod ldap;
#[cfg(windows)]
mod native;
#[cfg(any(windows, test))]
pub mod settings;
#[cfg(windows)]
mod ui;

#[cfg(windows)]
fn main() {
    if let Some(_instance) = desktop::acquire() {
        ui::run();
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("域密码助手仅支持 Windows。");
}
