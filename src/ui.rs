mod view;
use crate::domain::{CONFIG_FILE, Domain, Passwords, Result};
use crate::native::{self, Method};
use crate::{
    account::{Entry, Expiry, Policy, date},
    desktop::{self, Command},
    directory::{OFFICE, PHONE, Query, Reply, Session},
    settings::{self, Settings},
};
use chrono::Utc;
use gpui_kit::component::{
    Disableable, Icon, IconName, Sizable, Theme, ThemeMode,
    button::{Button, ButtonVariants},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    App, Bounds, ClickEvent, Context, Entity, PathPromptOptions, TitlebarOptions, Window,
    WindowBounds, WindowOptions, div, px, rgb, size,
};
use gpui_kit::{Div, FontWeight, SharedString};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const BLUE: u32 = 0x2059dc;
const MUTED: u32 = 0x576882;
const BORDER: u32 = 0xd9e1ec;

pub fn run() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            gpui_kit::component::set_locale("zh-CN");
            Theme::change(ThemeMode::Light, None, cx);
            Theme::update(cx, |theme| {
                theme.font_family = "Microsoft YaHei UI".into();
                theme.button_primary = rgb(BLUE).into();
                theme.button_primary_hover = rgb(0x174dc9).into();
                theme.button_primary_active = rgb(0x1342ae).into();
                theme.ring = rgb(0x5683ef).into();
                theme.input = rgb(0xcdd7e5).into();
                theme.radius = px(7.);
            });
            let (tx, rx) = async_channel::unbounded();
            let tray = desktop::tray(tx).ok();
            let installed = tray.is_some();
            let hidden = installed && std::env::args_os().any(|arg| arg == "--tray");
            let options = WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("域账户助手".into()),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(960.), px(672.)),
                    cx,
                ))),
                window_min_size: Some(size(px(854.), px(560.))),
                show: !hidden,
                focus: !hidden,
                ..Default::default()
            };
            let (handle, form) = match gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| Form::new(window, cx, installed))
            }) {
                Ok(pair) => pair,
                Err(err) => {
                    desktop::alert(&format!("无法创建窗口，{err}"));
                    cx.quit();
                    return;
                }
            };
            if let Some(tray) = tray {
                cx.spawn(async move |cx| {
                    let _tray = tray;
                    while let Ok(cmd) = rx.recv().await {
                        if matches!(cmd, Command::Quit) {
                            cx.update(|cx| cx.quit());
                            break;
                        }
                        let _ = handle.update(cx, |_, window, cx| {
                            desktop::visible(window, true);
                            window.activate_window();
                            if matches!(cmd, Command::Settings) {
                                form.update(cx, |f, cx| f.jump(Page::Options, window, cx));
                            }
                        });
                    }
                })
                .detach();
            }
        });
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Change,
    Me,
    Rules,
    Groups,
    People,
    Shares,
    Domains,
    Options,
}

enum Outcome {
    Startup(
        Result<Option<Domain>>,
        Result<Vec<Domain>>,
        Result<Settings>,
    ),
    Loaded(Domain),
    Checked(Domain, Result<()>),
    Saved,
    Changed(String, String),
    Directory(Box<Session>, Result<Reply>),
    Disconnected(String),
    List(Vec<Domain>),
    Opened,
    Unchanged,
}

enum Status {
    Ready,
    Busy(&'static str),
    Success(&'static str),
    Error(String),
}

struct Form {
    dns: Entity<InputState>,
    fields: [Entity<InputState>; 4],
    phone: Entity<InputState>,
    office: Entity<InputState>,
    search: Entity<InputState>,
    profile: Option<Domain>,
    domains: Vec<Domain>,
    method: Method,
    status: Status,
    located: bool,
    page: Page,
    session: Option<Box<Session>>,
    groups: Option<Vec<Entry>>,
    contacts: Option<Vec<Entry>>,
    shares: Option<Vec<Entry>>,
    settings: Settings,
    tray: bool,
    autostart: bool,
    updated: Option<i64>,
    next_refresh: Instant,
    editing: bool,
    preview: String,
}

impl Form {
    fn new(window: &mut Window, cx: &mut Context<Self>, tray: bool) -> Self {
        let mut input = |name: &'static str, mask| {
            cx.new(|cx| InputState::new(window, cx).placeholder(name).masked(mask))
        };
        let dns = input("corp.example.com", false);
        let phone = input("办公电话", false);
        let office = input("办公地点", false);
        let search = input("输入同事姓名或姓名开头", false);
        let fields = [
            input("域登录名", false),
            input("当前密码", true),
            input("输入新密码", true),
            input("再次输入新密码", true),
        ];
        cx.subscribe_in(&dns, window, |this, _, event, window, cx| {
            if this.busy() {
                return;
            }
            match event {
                InputEvent::Change => {
                    if this.profile.is_some() || this.session.is_some() {
                        this.fields[0].update(cx, |field, cx| field.set_value("", window, cx));
                    }
                    this.profile = None;
                    this.located = false;
                    this.disconnect(window, cx);
                    this.status = Status::Ready;
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => this.check(window, cx),
                _ => {}
            }
        })
        .detach();
        for (i, field) in fields.iter().enumerate() {
            cx.subscribe_in(field, window, move |this, _, event, window, cx| {
                if this.busy() {
                    return;
                }
                match event {
                    InputEvent::PressEnter { .. } if i == 3 => this.submit(window, cx),
                    InputEvent::PressEnter { .. } if i == 1 && this.page != Page::Change => {
                        this.login(window, cx)
                    }
                    InputEvent::PressEnter { .. } => {
                        this.fields[i + 1].update(cx, |f, cx| f.focus(window, cx))
                    }
                    InputEvent::Change => {
                        if i == 0 && this.session.is_some() {
                            this.disconnect(window, cx);
                        }
                        if i == 0 || i == 2 {
                            this.precheck(cx);
                        }
                        this.status = Status::Ready;
                        cx.notify();
                    }
                    _ => {}
                }
            })
            .detach();
        }
        cx.subscribe_in(&search, window, |this, _, event, window, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.find_people(window, cx);
            }
            if matches!(event, InputEvent::Change) {
                this.contacts = None;
                cx.notify();
            }
        })
        .detach();
        if tray {
            let weak = cx.weak_entity();
            window.on_window_should_close(cx, move |window, cx| {
                let hide = weak
                    .update(cx, |f, cx| {
                        if !f.settings.close_to_tray {
                            return false;
                        }
                        f.editing = false;
                        f.clear_passwords(window, cx);
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                !(hide && desktop::visible(window, false))
            });
        }
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(30))
                    .await;
                if this.update_in(cx, |f, w, cx| f.tick(w, cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        let mut form = Self {
            dns,
            fields,
            phone,
            office,
            search,
            profile: None,
            domains: vec![],
            method: Method::Windows,
            status: Status::Ready,
            located: false,
            page: Page::Change,
            session: None,
            groups: None,
            contacts: None,
            shares: None,
            settings: Settings::default(),
            autostart: desktop::autostart(),
            tray,
            updated: None,
            next_refresh: Instant::now(),
            editing: false,
            preview: String::new(),
        };
        form.start("正在加载配置…", window, cx, async {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            Ok(Outcome::Startup(
                Domain::load_saved(&exe),
                settings::load_domains(),
                Settings::load(),
            ))
        });
        form
    }

    fn busy(&self) -> bool {
        matches!(self.status, Status::Busy(_))
    }

    fn domain(&self, cx: &App) -> Result<Domain> {
        self.profile
            .clone()
            .map_or_else(|| Domain::manual(&self.dns.read(cx).value()), Ok)
    }

    fn clear_passwords(&mut self, window: &mut Window, cx: &mut App) {
        for field in &self.fields[1..] {
            field.update(cx, |input, cx| {
                input.set_value("", window, cx);
                input.set_masked(true, window, cx);
            });
        }
        self.preview.clear();
    }

    fn disconnect(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.session = None;
        self.contacts = None;
        self.groups = None;
        self.shares = None;
        self.updated = None;
        self.editing = false;
        for field in [&self.phone, &self.office, &self.search] {
            field.update(cx, |v, cx| v.set_value("", w, cx));
        }
        self.clear_passwords(w, cx);
        self.status = Status::Ready;
        cx.notify();
    }

    fn jump(&mut self, page: Page, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() || self.page == page {
            return;
        }
        self.editing = false;
        self.page = page;
        self.clear_passwords(w, cx);
        self.status = Status::Ready;
        cx.notify();
    }

    fn fail(&mut self, error: String, cx: &mut Context<Self>) {
        self.status = Status::Error(error);
        cx.notify();
    }

    fn start(
        &mut self,
        label: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
        work: impl Future<Output = Result<Outcome>> + Send + 'static,
    ) {
        if self.busy() {
            return;
        }
        self.status = Status::Busy(label);
        cx.notify();
        let task = cx.background_spawn(work);
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, w, cx| {
                this.status = match result.and_then(|out| this.finish(out, w, cx)) {
                    Ok("") => Status::Ready,
                    Ok(text) => Status::Success(text),
                    Err(e) => Status::Error(e),
                };
                this.notices(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn finish(
        &mut self,
        out: Outcome,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<&'static str> {
        Ok(match out {
            Outcome::Startup(saved, list, settings) => {
                let mut errors = Vec::new();
                match settings {
                    Ok(v) => self.settings = v,
                    Err(e) => errors.push(format!("设置读取失败，{e}")),
                }
                match list {
                    Ok(v) => self.domains = v,
                    Err(e) => errors.push(format!("域列表读取失败，{e}")),
                }
                let initial = match saved {
                    Err(e) => {
                        errors.push(format!("无法读取 domain.json，{e}"));
                        None
                    }
                    Ok(d) => d.or_else(|| self.domains.first().cloned()),
                };
                if let Some(domain) = initial {
                    self.set_domain(domain, w, cx);
                }
                if !self.tray {
                    errors.push("托盘不可用，关闭窗口将退出程序".into());
                }
                if !errors.is_empty() {
                    return Err(errors.join(" · "));
                }
                if self.profile.is_some() {
                    "域配置已加载，请核对域名"
                } else {
                    ""
                }
            }
            Outcome::Unchanged => "",
            Outcome::Saved => "域配置已导出，文件不含账户和密码",
            Outcome::Opened => "已打开共享目录",
            Outcome::List(list) => {
                self.domains = list;
                "域列表已保存"
            }
            Outcome::Loaded(profile) => {
                self.set_domain(profile, w, cx);
                "已切换域配置，请核对域名"
            }
            Outcome::Checked(domain, result) => {
                self.set_domain(domain, w, cx);
                self.located = result.is_ok();
                result?;
                "已找到可写域控制器"
            }
            Outcome::Changed(dns, user) => {
                self.disconnect(w, cx);
                if self.settings.after_change(&dns, &user) {
                    if self.settings.save().is_err() {
                        return Ok("改密成功，但未能清除原到期提醒，请检查本机设置");
                    }
                    "改密成功。请用新密码登录目录以更新提醒日期"
                } else {
                    "域密码已修改，请使用新密码登录"
                }
            }
            Outcome::Disconnected(error) => {
                self.disconnect(w, cx);
                return Err(format!("刷新失败，目录会话已结束。{error}"));
            }
            Outcome::Directory(session, response) => {
                self.session = Some(session);
                match response? {
                    Reply::Profile => {
                        self.precheck(cx);
                        self.updated = Some(Utc::now().timestamp());
                        self.schedule();
                        let session = self.session.as_ref().unwrap();
                        if self.tracked(&session.dns, &session.user)
                            && self
                                .settings
                                .track(&session.dns, &session.user, session.me.expiry())
                        {
                            self.settings.save()?;
                        }
                        "已更新账户资料和密码策略"
                    }
                    Reply::Groups(rows) => {
                        self.groups = Some(rows);
                        "已读取直接加入的组"
                    }
                    Reply::Shares(rows) => {
                        self.shares = Some(rows);
                        "已读取域内发布的共享目录"
                    }
                    Reply::Contacts(rows) => {
                        self.contacts = Some(rows);
                        "查询完成"
                    }
                    Reply::Updated => {
                        self.editing = false;
                        "已将资料更新到域目录"
                    }
                }
            }
        })
    }

    fn set_domain(&mut self, domain: Domain, window: &mut Window, cx: &mut Context<Self>) {
        if !domain.dns.eq_ignore_ascii_case(&self.dns.read(cx).value()) {
            self.disconnect(window, cx);
            self.fields[0].update(cx, |f, cx| f.set_value("", window, cx));
        }
        self.located = false;
        self.dns
            .update(cx, |v, cx| v.set_value(domain.dns.clone(), window, cx));
        self.profile = Some(domain);
    }
    fn check(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let domain = self.domain(cx);
        self.start("正在查找可写域控…", window, cx, async move {
            Self::discover(domain?)
        });
    }

    fn discover(mut domain: Domain) -> Result<Outcome> {
        let result = native::locate(&domain).map(|dc| domain.controller = Some(dc));
        Ok(Outcome::Checked(domain, result))
    }

    fn import(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        let dialog = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("导入域配置".into()),
        });
        self.start("正在导入配置…", window, cx, async move {
            let paths = dialog
                .await
                .map_err(|_| "无法打开文件选择器")?
                .map_err(|e| e.to_string())?;
            match paths.and_then(|mut paths| paths.pop()) {
                Some(path) => Domain::load(&path).map(Outcome::Loaded),
                None => Ok(Outcome::Unchanged),
            }
        });
    }

    fn export(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        let domain = match self.domain(cx) {
            Ok(domain) => domain,
            Err(e) => return self.fail(e, cx),
        };
        let mut directory = std::env::current_exe().unwrap_or_default();
        directory.pop();
        let dialog = cx.prompt_for_new_path(&directory, Some(CONFIG_FILE));
        self.start("正在导出配置…", window, cx, async move {
            let path = dialog
                .await
                .map_err(|_| "无法打开保存对话框")?
                .map_err(|e| e.to_string())?;
            if let Some(path) = path {
                if !path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                {
                    return Err("请将域配置保存为 .json 文件".into());
                }
                domain.save(&path)?;
                Ok(Outcome::Saved)
            } else {
                Ok(Outcome::Unchanged)
            }
        });
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        let request = (|| {
            let domain = self.domain(cx)?;
            let account = domain.account(&self.fields[0].read(cx).value())?;
            let secret = |i: usize| Zeroizing::new(self.fields[i].read(cx).text().to_string());
            let passwords = Passwords::new(&secret(1), &secret(2), &secret(3))?;
            Ok((domain, account, passwords))
        })();
        let (domain, account, passwords) = match request {
            Ok(args) => args,
            Err(e) => return self.fail(e, cx),
        };
        self.clear_passwords(window, cx);
        let method = self.method;
        self.start("正在修改域密码…", window, cx, async move {
            native::change(domain.clone(), account.clone(), passwords, method)?;
            Ok(Outcome::Changed(domain.dns, account))
        });
    }

    fn login(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() || self.session.is_some() {
            return;
        }
        let (domain, user) = match self.domain(cx).and_then(|d| {
            d.account(&self.fields[0].read(cx).value())
                .map(|user| (d, user))
        }) {
            Ok(pair) => pair,
            Err(e) => return self.fail(e, cx),
        };
        let secret = Zeroizing::new(self.fields[1].read(cx).text().to_string());
        if secret.is_empty() {
            return self.fail("请输入当前密码".into(), cx);
        }
        self.clear_passwords(w, cx);
        self.start("正在建立加密目录会话…", w, cx, async move {
            Ok(Outcome::Directory(
                Box::new(Session::login(domain, user, secret)?),
                Ok(Reply::Profile),
            ))
        });
    }

    fn query(&mut self, q: Query, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        let Some(mut session) = self.session.take() else {
            return;
        };
        self.start("正在访问域目录…", w, cx, async move {
            let refresh = matches!(q, Query::Refresh);
            match session.query(q) {
                Err(error) if refresh => Ok(Outcome::Disconnected(error)),
                result => Ok(Outcome::Directory(session, result)),
            }
        });
    }

    fn find_people(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let name = self.search.read(cx).value().to_string();
        self.query(Query::Contacts(name), w, cx);
    }

    fn edit(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(s) = &self.session {
            self.phone
                .update(cx, |v, cx| v.set_value(s.me.get(PHONE).to_owned(), w, cx));
            self.office
                .update(cx, |v, cx| v.set_value(s.me.get(OFFICE).to_owned(), w, cx));
            self.editing = true;
            cx.notify();
        }
    }

    fn precheck(&mut self, cx: &App) {
        let pwd = Zeroizing::new(self.fields[2].read(cx).text().to_string());
        self.preview = if pwd.is_empty() {
            String::new()
        } else if let Some(s) = &self.session {
            s.policy.preview(&s.user, s.me.get("displayName"), &pwd)
        } else {
            Policy::default().preview("", "", &pwd)
        };
    }

    fn list(&mut self, remove: Option<usize>, w: &mut Window, cx: &mut Context<Self>) {
        let mut list = self.domains.clone();
        if let Some(idx) = remove {
            list.remove(idx);
        } else {
            let current = match self.domain(cx) {
                Ok(d) => d,
                Err(e) => return self.fail(e, cx),
            };
            list.retain(|d| d.dns != current.dns);
            list.insert(0, current);
        }
        self.start("正在保存域列表…", w, cx, async move {
            settings::save_domains(&list)?;
            Ok(Outcome::List(list))
        });
    }

    fn configure(&mut self, apply: impl FnOnce(&mut Settings), cx: &mut Context<Self>) {
        let mut next = self.settings.clone();
        apply(&mut next);
        if let Err(e) = next.save() {
            return self.fail(e, cx);
        }
        let changed = next.refresh_minutes != self.settings.refresh_minutes;
        self.settings = next;
        if changed {
            self.schedule();
        }
        self.status = Status::Success("设置已保存");
        self.notices(cx);
        cx.notify();
    }

    fn schedule(&mut self) {
        self.next_refresh =
            Instant::now() + Duration::from_secs(u64::from(self.settings.refresh_minutes) * 60);
    }

    fn tracked(&self, dns: &str, user: &str) -> bool {
        self.settings.reminders.iter().any(|r| r.matches(dns, user))
    }

    fn notices(&mut self, cx: &mut Context<Self>) {
        let notices = self.settings.notices(Utc::now().timestamp());
        if !notices.is_empty() {
            if let Err(e) = self.settings.save() {
                self.fail(e, cx);
            }
            cx.background_spawn(async move {
                desktop::alert(&format!(
                    "{}\n\n日期取自上次查询，登录目录后可刷新。",
                    notices.join("\n")
                ));
            })
            .detach();
        }
    }

    fn tick(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        self.notices(cx);
        if self.session.is_some()
            && !self.editing
            && self.settings.refresh_minutes != 0
            && Instant::now() >= self.next_refresh
            && self.fields[1..]
                .iter()
                .all(|field| field.read(cx).text().len_utf16() == 0)
        {
            self.query(Query::Refresh, w, cx);
        }
    }
}
