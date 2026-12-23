use crate::domain::Result;
use crate::native::wide;
use gpui_kit::Window;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::ptr::{null, null_mut};
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
};
use windows_registry::CURRENT_USER;
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE},
    System::Threading::CreateMutexW,
    UI::WindowsAndMessaging::*,
};
use windows_sys::core::w;

pub enum Command {
    Show,
    Settings,
    Quit,
}
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const APP: &str = "AD_CP";

pub struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn acquire() -> Option<Instance> {
    unsafe {
        let mutex = CreateMutexW(null(), 0, w!("Local\\AD_CP_7B99A13D"));
        if !mutex.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(mutex);
            let hwnd = FindWindowW(null(), w!("域账户助手"));
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            None
        } else {
            Some(Instance(mutex))
        }
    }
}

pub fn visible(window: &Window, show: bool) -> bool {
    let Some(RawWindowHandle::Win32(handle)) = HasWindowHandle::window_handle(window)
        .ok()
        .map(|h| h.as_raw())
    else {
        return false;
    };
    let hwnd = handle.hwnd.get() as _;
    unsafe {
        if show {
            ShowWindow(
                hwnd,
                if IsIconic(hwnd) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                },
            );
            SetForegroundWindow(hwnd);
        } else {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
    true
}

pub fn alert(text: &str) {
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(text).as_ptr(),
            w!("域账户助手 · 提醒"),
            MB_ICONINFORMATION | MB_SETFOREGROUND,
        );
    }
}

pub fn tray(
    tx: async_channel::Sender<Command>,
) -> std::result::Result<TrayIcon, Box<dyn std::error::Error>> {
    let open = MenuItem::new("打开域账户助手", true, None);
    let settings = MenuItem::new("设置", true, None);
    let quit = MenuItem::new("退出", true, None);
    let menu = Menu::with_items(&[&open, &settings, &PredefinedMenuItem::separator(), &quit])?;
    let ids = [open.id().clone(), settings.id().clone(), quit.id().clone()];
    let sender = tx.clone();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        let action = match ids.iter().position(|id| *id == e.id) {
            Some(0) => Command::Show,
            Some(1) => Command::Settings,
            Some(2) => Command::Quit,
            _ => return,
        };
        let _ = sender.try_send(action);
    }));
    TrayIconEvent::set_event_handler(Some(move |e| {
        if matches!(
            e,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
        ) {
            let _ = tx.try_send(Command::Show);
        }
    }));
    let px = unsafe { GetSystemMetrics(SM_CXSMICON) } as u32;
    Ok(TrayIconBuilder::new()
        .with_icon(Icon::from_resource(1, Some((px, px)))?)
        .with_tooltip("域账户助手")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()?)
}

fn command() -> Result<String> {
    let path = std::env::current_exe().map_err(|e| e.to_string())?;
    let path = path.to_str().ok_or("无法读取程序路径")?;
    let value = format!(r#""{path}" --tray"#);
    if value.encode_utf16().count() > 260 {
        return Err("程序路径过长，无法设置开机自启".into());
    }
    Ok(value)
}

pub fn autostart() -> bool {
    CURRENT_USER
        .open(RUN)
        .and_then(|k| k.get_string(APP))
        .ok()
        .zip(command().ok())
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(&b))
}

pub fn set_autostart(enabled: bool) -> Result<()> {
    let key = CURRENT_USER.create(RUN).map_err(|e| e.to_string())?;
    if enabled {
        key.set_string(APP, command()?)
    } else {
        key.remove_value(APP)
    }
    .map_err(|e| e.to_string())
}

pub fn open_folder(path: &str) -> Result<()> {
    if !std::path::Path::new(path).is_dir() {
        return Err("共享目录不可访问，请检查 Windows 登录凭据和共享权限".into());
    }
    let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("未找到系统目录")?)
        .join("explorer.exe");
    std::process::Command::new(shell)
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}
