use crate::domain::{CONFIG_FILE, Domain, Passwords, Result};
use crate::native::{self, Method};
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
            let options = WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("域密码助手".into()),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(778.), px(528.)),
                    cx,
                ))),
                is_resizable: false,
                ..Default::default()
            };
            if let Err(error) =
                gpui_kit::open_window(options, cx, |window, cx| cx.new(|cx| Form::new(window, cx)))
            {
                use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
                let text: Vec<u16> = format!("无法创建窗口，{error}\0").encode_utf16().collect();
                unsafe {
                    MessageBoxW(
                        std::ptr::null_mut(),
                        text.as_ptr(),
                        windows_sys::core::w!("域密码助手"),
                        MB_ICONERROR,
                    );
                }
                cx.quit();
            }
        });
}

enum Outcome {
    Loaded(Domain),
    Checked(Domain, Result<()>),
    Saved,
    Changed,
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
    profile: Option<Domain>,
    method: Method,
    status: Status,
    located: bool,
}

impl Form {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let dns = cx.new(|cx| InputState::new(window, cx).placeholder("corp.example.com"));
        let fields = [
            ("输入域登录名", false),
            ("输入当前密码", true),
            ("输入新密码", true),
            ("再次输入新密码", true),
        ]
        .map(|(label, secret)| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(label)
                    .masked(secret)
            })
        });
        cx.subscribe_in(&dns, window, |this, _, event, window, cx| {
            if this.busy() {
                return;
            }
            match event {
                InputEvent::Change => {
                    this.profile = None;
                    this.located = false;
                    this.status = Status::Ready;
                    this.clear_passwords(window, cx);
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
                    InputEvent::PressEnter { .. } => {
                        this.fields[i + 1].update(cx, |field, cx| field.focus(window, cx));
                    }
                    InputEvent::Change if !matches!(this.status, Status::Ready) => {
                        this.status = Status::Ready;
                        cx.notify();
                    }
                    _ => {}
                }
            })
            .detach();
        }
        let mut form = Self {
            dns,
            fields,
            profile: None,
            method: Method::Windows,
            status: Status::Ready,
            located: false,
        };
        form.start("正在读取域配置…", window, cx, async {
            let exe = std::env::current_exe().map_err(|e| format!("无法定位程序目录，{e}"))?;
            let saved = Domain::load_saved(&exe)
                .map_err(|e| format!("自动读取 {CONFIG_FILE} 失败，{e}"))?;
            Ok(saved.map_or(Outcome::Unchanged, Outcome::Loaded))
        });
        form
    }

    fn busy(&self) -> bool {
        matches!(self.status, Status::Busy(_))
    }

    fn domain(&self, cx: &App) -> Result<Domain> {
        match &self.profile {
            Some(config) => Ok(config.clone()),
            None => Domain::manual(&self.dns.read(cx).value()),
        }
    }

    fn clear_passwords(&self, window: &mut Window, cx: &mut App) {
        for field in &self.fields[1..] {
            field.update(cx, |input, cx| {
                input.set_value("", window, cx);
                input.set_masked(true, window, cx);
            });
        }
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
            let _ = this.update_in(cx, |this, window, cx| {
                this.status = match result {
                    Err(message) => Status::Error(message),
                    Ok(Outcome::Unchanged) => Status::Ready,
                    Ok(Outcome::Changed) => Status::Success("域密码已修改，请使用新密码登录"),
                    Ok(Outcome::Saved) => Status::Success("已导出域配置，文件中不含账户和密码"),
                    Ok(Outcome::Loaded(domain)) => {
                        this.set_domain(domain, window, cx);
                        this.located = false;
                        Status::Success("已加载域配置，请核对域名。点击“检测”可查看当前可写域控。")
                    }
                    Ok(Outcome::Checked(domain, result)) => {
                        this.set_domain(domain, window, cx);
                        this.located = result.is_ok();
                        match result {
                            Ok(()) => Status::Success("已找到可写域控制器"),
                            Err(e) => Status::Error(e),
                        }
                    }
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn set_domain(&mut self, domain: Domain, window: &mut Window, cx: &mut App) {
        if !domain.dns.eq_ignore_ascii_case(&self.dns.read(cx).value()) {
            self.clear_passwords(window, cx);
        }
        self.dns.update(cx, |input, cx| {
            input.set_value(domain.dns.clone(), window, cx)
        });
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
            native::change(domain, account, passwords, method)?;
            Ok(Outcome::Changed)
        });
    }
}

impl Render for Form {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy();
        let profile = self.profile.as_ref();
        let dc = profile.and_then(|p| p.controller.as_ref());
        let label = |text: &'static str| {
            div()
                .text_size(px(13.))
                .font_weight(gpui_kit::FontWeight::MEDIUM)
                .child(text)
        };
        let detail = |title: &'static str, value: Option<String>| {
            v_flex()
                .gap(px(3.))
                .child(div().text_color(rgb(MUTED)).text_size(px(12.)).child(title))
                .child(
                    div()
                        .text_ellipsis()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(value.unwrap_or_else(|| "—".into())),
                )
        };
        let (icon, color, message) = match &self.status {
            Status::Ready => (
                IconName::Info,
                MUTED,
                "请连接公司内网或 VPN，核对域名后再修改密码。",
            ),
            Status::Busy(text) => (IconName::Loader, BLUE, *text),
            Status::Success(text) => (IconName::CircleCheck, 0x087958, *text),
            Status::Error(text) => (IconName::CircleAlert, 0xba3026, text.as_str()),
        };
        let left = v_flex()
            .w(px(320.))
            .flex_shrink_0()
            .h_full()
            .bg(rgb(0xf3f6fc))
            .border_r_1()
            .border_color(rgb(BORDER))
            .px(px(26.))
            .py(px(26.))
            .justify_between()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Icon::new(IconName::Network)
                            .with_size(px(21.))
                            .text_color(rgb(BLUE)),
                    )
                    .child(
                        div()
                            .text_size(px(18.))
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .child("域配置"),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("local")
                            .flex_1()
                            .label("读取本机域")
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.start("正在读取本机域…", window, cx, async {
                                    Self::discover(native::local()?)
                                });
                            })),
                    )
                    .child(
                        Button::new("import")
                            .flex_1()
                            .icon(IconName::FolderOpen)
                            .label("导入配置")
                            .disabled(busy)
                            .on_click(cx.listener(Self::import)),
                    ),
            )
            .child(
                v_flex().gap(px(7.)).child(label("域名 (DNS)")).child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&self.dns).tab_index(1).disabled(busy)),
                        )
                        .child(
                            Button::new("check")
                                .label("检测")
                                .disabled(busy)
                                .on_click(cx.listener(|this, _, w, cx| this.check(w, cx))),
                        ),
                ),
            )
            .child(
                v_flex()
                    .p(px(15.))
                    .gap(px(12.))
                    .bg(rgb(0xffffff))
                    .rounded(px(10.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(detail("域简称", profile.and_then(|p| p.netbios.clone())))
                    .child(detail(
                        if self.located {
                            "可写域控制器"
                        } else if dc.is_some() {
                            "配置中的域控制器"
                        } else {
                            "域控制器"
                        },
                        dc.map(|dc| dc.host.clone()),
                    ))
                    .child(detail(
                        if dc.is_some() && !self.located {
                            "配置中的域控 IP"
                        } else {
                            "域控 IP 地址"
                        },
                        dc.map(|dc| dc.address.to_string()),
                    )),
            )
            .child(
                Button::new("save")
                    .w_full()
                    .icon(IconName::FileText)
                    .label("导出域配置")
                    .disabled(busy)
                    .on_click(cx.listener(Self::export)),
            );

        let right = v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .px(px(34.))
            .py(px(26.))
            .justify_between()
            .child(
                h_flex()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(20.))
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .child("修改域密码"),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .p(px(3.))
                            .rounded(px(8.))
                            .bg(rgb(0xeff3f9))
                            .children(
                                [("Windows", Method::Windows), ("Kerberos", Method::Kerberos)]
                                    .into_iter()
                                    .map(|(name, method)| {
                                        Button::new(name)
                                            .small()
                                            .label(name)
                                            .when(self.method != method, |b| b.ghost())
                                            .when(self.method == method, |b| {
                                                b.text_color(rgb(BLUE))
                                            })
                                            .disabled(busy)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.method = method;
                                                this.status = Status::Ready;
                                                cx.notify();
                                            }))
                                    }),
                            ),
                    ),
            )
            .children(
                ["域账户", "原密码", "新密码", "确认新密码"]
                    .into_iter()
                    .enumerate()
                    .map(|(i, name)| {
                        v_flex().gap(px(6.)).child(label(name)).child(
                            Input::new(&self.fields[i])
                                .large()
                                .disabled(busy)
                                .tab_index(i as isize + 2)
                                .when(i > 0, |input| input.mask_toggle()),
                        )
                    }),
            )
            .child(
                Button::new("change")
                    .primary()
                    .large()
                    .h(px(42.))
                    .w_full()
                    .label("修改密码")
                    .disabled(busy)
                    .tab_index(6)
                    .on_click(cx.listener(|this, _, w, cx| this.submit(w, cx))),
            );

        v_flex()
            .size_full()
            .bg(rgb(0xffffff))
            .text_size(px(14.))
            .text_color(rgb(0x172944))
            .child(h_flex().flex_1().w_full().child(left).child(right))
            .child(
                h_flex()
                    .flex_shrink_0()
                    .min_h(px(48.))
                    .px(px(26.))
                    .py_2()
                    .gap_2()
                    .border_t_1()
                    .border_color(rgb(BORDER))
                    .text_size(px(13.))
                    .text_color(rgb(color))
                    .child(Icon::new(icon).with_size(px(16.)))
                    .child(div().flex_1().child(message.to_owned())),
            )
    }
}
