#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(any(windows, test))]
mod domain;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod ui;

#[cfg(windows)]
fn main() {
    ui::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("域密码助手仅支持 Windows。");
}
