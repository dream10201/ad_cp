mod view;
use crate::domain::{CONFIG_FILE, Domain, Passwords, Result};
use crate::native::{self, Method};
use crate::{
    account::{Entry, Expiry, Policy, date},
    credentials::Login,
    desktop::{self, Command},
    directory::{OFFICE, PHONE, Query, Reply, Session},
    ldap,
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
        Result<Option<Login>>,
    ),
    Loaded(Domain),
    Checked(Domain, Result<()>),
    Saved,
    Changed(String, String, Option<Login>),
    Connected(ldap::Result<Box<Session>>),
    Directory(Box<Session>, Query, ldap::Result<Reply>),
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
    login: Option<Login>,
    retry: Option<Query>,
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
                    if this.profile.is_some() || this.login.is_some() {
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
                        if i == 0 && this.login.is_some() {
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
                if matches!(this.retry, Some(Query::Contacts(_))) {
                    this.retry = Some(Query::Refresh);
                }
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
            login: None,
            retry: None,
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
                Login::load(),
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
        self.login = None;
        self.retry = None;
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

    fn logout(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.disconnect(w, cx);
        self.fields[0].update(cx, |field, cx| field.set_value("", w, cx));
        if let Err(e) = Login::forget() {
            self.fail(format!("已退出，但未能清除登录凭据，{e}"), cx);
        }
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
            Outcome::Startup(saved, list, settings, login) => {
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
                let login = login.unwrap_or_else(|e| {
                    errors.push(format!("无法恢复登录，{e}"));
                    None
                });
                if let Some(login) = login {
                    let domain = initial
                        .filter(|d| d.dns == login.domain.dns)
                        .or_else(|| {
                            self.domains
                                .iter()
                                .find(|d| d.dns == login.domain.dns)
                                .cloned()
                        })
                        .unwrap_or_else(|| login.domain.clone());
                    self.set_domain(domain, w, cx);
                    self.fields[0]
                        .update(cx, |field, cx| field.set_value(login.user.clone(), w, cx));
                    self.login = Some(login);
                    cx.defer_in(w, Self::connect);
                } else if let Some(domain) = initial {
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
            Outcome::Changed(dns, user, login) => {
                self.disconnect(w, cx);
                let changed = self.settings.after_change(&dns, &user);
                if let Some(mut login) = login {
                    if let Err(e) = login.save() {
                        let _ = Login::forget();
                        self.login = Some(login);
                        self.retry = Some(Query::Refresh);
                        return Err(format!("改密成功，但保存新凭据失败，{e}"));
                    }
                    self.login = Some(login);
                    cx.defer_in(w, Self::connect);
                }
                if changed && self.settings.save().is_err() {
                    return Ok("改密成功，但未能清除原到期提醒，请检查本机设置");
                }
                "域密码已修改"
            }
            Outcome::Connected(result) => {
                let session = match result {
                    Ok(session) => session,
                    Err(error) => {
                        let query = self.retry.take().unwrap_or(Query::Refresh);
                        return Err(self.directory_error(error, query, true, w, cx));
                    }
                };
                self.session = Some(session);
                if let Some(query) = self.retry.take()
                    && !matches!(query, Query::Refresh)
                {
                    cx.defer_in(w, move |f, w, cx| f.query(query, w, cx));
                }
                let saved = self.login.as_mut().unwrap().save();
                self.profile_updated(cx)?;
                saved.map_err(|e| format!("目录已登录，但未能保存登录凭据，{e}"))?;
                "已登录并更新账户资料和密码策略"
            }
            Outcome::Directory(session, query, response) => {
                self.session = Some(session);
                match response {
                    Err(error) => return Err(self.directory_error(error, query, false, w, cx)),
                    Ok(Reply::Profile) => {
                        self.profile_updated(cx)?;
                        "已更新账户资料和密码策略"
                    }
                    Ok(Reply::Groups(rows)) => {
                        self.groups = Some(rows);
                        "已读取直接加入的组"
                    }
                    Ok(Reply::Shares(rows)) => {
                        self.shares = Some(rows);
                        "已读取域内发布的共享目录"
                    }
                    Ok(Reply::Contacts(rows)) => {
                        self.contacts = Some(rows);
                        "查询完成"
                    }
                    Ok(Reply::Updated) => {
                        self.editing = false;
                        "已将资料更新到域目录"
                    }
                }
            }
        })
    }

    fn profile_updated(&mut self, cx: &App) -> Result<()> {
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
        Ok(())
    }

    fn directory_error(
        &mut self,
        error: ldap::Error,
        query: Query,
        connecting: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> String {
        match error {
            ldap::Error::Offline(message) => {
                let writing = matches!(query, Query::Update { .. });
                self.retry = Some(query.after_disconnect());
                if writing {
                    format!("{message}。将自动重连，资料保存结果请在恢复后核实")
                } else {
                    format!("{message}。等待网络恢复，将自动重试")
                }
            }
            ldap::Error::Rejected(message) => {
                let saved = self.login.as_ref().is_some_and(|login| login.saved);
                self.disconnect(w, cx);
                if saved && let Err(e) = Login::forget() {
                    return format!("{message}。未能清除失效凭据，{e}");
                }
                message
            }
            ldap::Error::Other(message) => {
                if connecting {
                    self.disconnect(w, cx);
                } else if matches!(query, Query::Refresh) {
                    self.schedule();
                }
                message
            }
        }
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
        let result = native::locate(&domain)
            .map(|dc| domain.controller = Some(dc))
            .map_err(ldap::Error::message);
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
            let login = self.login.as_ref().filter(|login| {
                (login.saved || self.session.is_some()) && login.matches(&domain.dns, &account)
            });
            let mut old = secret(1);
            if old.is_empty()
                && let Some(login) = login
            {
                old = login.password()?;
            }
            let new = secret(2);
            let passwords = Passwords::new(&old, &new, &secret(3))?;
            let updated = login
                .map(|_| Login::new(domain.clone(), account.clone(), &new))
                .transpose()?;
            Ok((domain, account, passwords, updated))
        })();
        let (domain, account, passwords, updated) = match request {
            Ok(args) => args,
            Err(e) => return self.fail(e, cx),
        };
        self.clear_passwords(window, cx);
        let method = self.method;
        self.start("正在修改域密码…", window, cx, async move {
            native::change(domain.clone(), account.clone(), passwords, method)?;
            Ok(Outcome::Changed(domain.dns, account, updated))
        });
    }

    fn login(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() || self.session.is_some() {
            return;
        }
        let login = self.domain(cx).and_then(|domain| {
            let user = domain.account(&self.fields[0].read(cx).value())?;
            let secret = Zeroizing::new(self.fields[1].read(cx).text().to_string());
            Login::new(domain, user, &secret)
        });
        match login {
            Ok(login) => self.login = Some(login),
            Err(e) => return self.fail(e, cx),
        }
        self.clear_passwords(w, cx);
        self.retry = None;
        self.connect(w, cx);
    }

    fn connect(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(login) = self.login.clone() else {
            return;
        };
        self.start("正在连接域目录…", w, cx, async move {
            Ok(Outcome::Connected(Session::login(&login).map(Box::new)))
        });
    }

    fn query(&mut self, q: Query, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        if self.retry.is_some() {
            if matches!(q, Query::Update { .. }) {
                return self.fail("目录暂时离线，请在恢复连接后核对并保存资料".into(), cx);
            }
            if !matches!(q, Query::Refresh) {
                self.retry = Some(q);
            }
            return self.connect(w, cx);
        }
        let Some(mut session) = self.session.take() else {
            return;
        };
        self.start("正在访问域目录…", w, cx, async move {
            let result = session.query(&q);
            Ok(Outcome::Directory(session, q, result))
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
        if self.retry.is_some() {
            self.connect(w, cx);
        } else if self.session.is_some()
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
