use super::*;
use crate::account::filetime;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::switch::Switch;

fn label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(13.))
        .text_color(rgb(MUTED))
        .child(text.into())
}

fn headline(text: &'static str) -> Div {
    div()
        .text_size(px(16.))
        .font_weight(FontWeight::SEMIBOLD)
        .child(text)
}

fn panel() -> Div {
    v_flex()
        .w_full()
        .flex_shrink_0()
        .p(px(18.))
        .gap(px(13.))
        .rounded(px(11.))
        .border_1()
        .border_color(rgb(BORDER))
        .bg(rgb(0xffffff))
}

fn pair(key: &'static str, value: impl Into<String>) -> Div {
    let value = value.into();
    h_flex()
        .w_full()
        .gap_3()
        .child(label(key).w(px(106.)).flex_shrink_0())
        .child(div().min_w_0().flex_1().child(if value.is_empty() {
            "—".into()
        } else {
            value
        }))
}

fn line() -> Div {
    div().h(px(1.)).flex_shrink_0().w_full().bg(rgb(BORDER))
}

fn option(title: &'static str, subtitle: &'static str, button: impl IntoElement) -> Div {
    h_flex()
        .gap_3()
        .justify_between()
        .child(
            v_flex()
                .flex_1()
                .gap_1()
                .child(title)
                .child(label(subtitle)),
        )
        .child(button)
}

impl Page {
    fn title(self) -> &'static str {
        match self {
            Self::Change => "修改密码",
            Self::Me => "我的账户",
            Self::Rules => "密码策略",
            Self::Groups => "所属群组",
            Self::People => "同事通讯录",
            Self::Shares => "共享目录",
            Self::Domains => "域管理",
            Self::Options => "设置",
        }
    }
}

impl Form {
    fn navigation(&self, cx: &Context<Self>) -> Div {
        let entries = [
            (Page::Change, IconName::Asterisk),
            (Page::Me, IconName::CircleUser),
            (Page::Rules, IconName::FileText),
            (Page::Groups, IconName::Network),
            (Page::People, IconName::BookOpen),
            (Page::Shares, IconName::Folder),
            (Page::Domains, IconName::Globe),
            (Page::Options, IconName::Settings),
        ];
        v_flex()
            .h_full()
            .w(px(198.))
            .flex_shrink_0()
            .px(px(15.))
            .py(px(23.))
            .gap_1()
            .bg(rgb(0xf3f6fc))
            .border_r_1()
            .border_color(rgb(BORDER))
            .child(
                h_flex()
                    .gap_2()
                    .px_2()
                    .mb(px(22.))
                    .child(
                        h_flex()
                            .size(px(32.))
                            .rounded(px(9.))
                            .justify_center()
                            .bg(rgb(BLUE))
                            .child(
                                Icon::new(IconName::Network)
                                    .with_size(px(19.))
                                    .text_color(rgb(0xffffff)),
                            ),
                    )
                    .child(
                        div()
                            .font_weight(FontWeight::BOLD)
                            .text_size(px(18.))
                            .child("域账户助手"),
                    ),
            )
            .children(entries.into_iter().map(|(page, icon)| {
                let active = page == self.page;
                h_flex()
                    .id(page.title())
                    .gap_3()
                    .px_3()
                    .h(px(40.))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .when(active, |d| {
                        d.bg(rgb(0xdfeaff))
                            .text_color(rgb(0x164ec9))
                            .font_weight(FontWeight::SEMIBOLD)
                    })
                    .when(!active, |d| d.hover(|s| s.bg(rgb(0xe7edf7))))
                    .child(Icon::new(icon).with_size(px(17.)))
                    .child(page.title())
                    .on_click(cx.listener(move |this, _, w, cx| this.jump(page, w, cx)))
            }))
            .child(div().flex_1())
            .child(line())
            .child(
                h_flex()
                    .px_2()
                    .pt_3()
                    .gap_2()
                    .child(
                        div()
                            .size(px(8.))
                            .rounded_full()
                            .bg(rgb(if self.retry.is_some() {
                                0xd39015
                            } else if self.session.is_some() {
                                0x069872
                            } else {
                                0x93a2b9
                            })),
                    )
                    .child(label(if self.retry.is_some() {
                        "离线，等待重连"
                    } else if self.session.is_some() {
                        "目录已连接"
                    } else if self.busy() {
                        "处理中…"
                    } else {
                        "目录未登录"
                    })),
            )
            .when_some(self.login.as_ref(), |d, s| {
                d.child(
                    div()
                        .px_2()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child(s.user.clone()),
                )
            })
    }

    fn header(&self, cx: &Context<Self>) -> Div {
        let busy = self.busy();
        v_flex()
            .flex_shrink_0()
            .gap_4()
            .px(px(28.))
            .pt(px(22.))
            .pb(px(16.))
            .child(
                h_flex()
                    .h(px(34.))
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(21.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.page.title()),
                    )
                    .when(self.login.is_some(), |d| {
                        d.child(
                            h_flex()
                                .gap_2()
                                .when(self.updated.is_some(), |d| {
                                    d.child(label(format!("更新于 {}", date(self.updated))))
                                })
                                .child(
                                    Button::new("refresh")
                                        .label(if self.retry.is_some() {
                                            "立即重连"
                                        } else {
                                            "刷新账户"
                                        })
                                        .icon(IconName::RefreshCw)
                                        .small()
                                        .disabled(busy || (self.editing && self.retry.is_none()))
                                        .on_click(cx.listener(|f, _, w, cx| {
                                            f.query(Query::Refresh, w, cx)
                                        })),
                                )
                                .child(
                                    Button::new("logout")
                                        .small()
                                        .label("退出登录")
                                        .disabled(busy)
                                        .on_click(cx.listener(|f, _, w, cx| f.logout(w, cx))),
                                ),
                        )
                    }),
            )
            .when(self.page != Page::Options, |d| {
                d.child(
                    h_flex()
                        .gap_2()
                        .child(label("域名"))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&self.dns).disabled(busy).tab_index(1)),
                        )
                        .child(
                            Button::new("check")
                                .label("检测")
                                .disabled(busy)
                                .on_click(cx.listener(|f, _, w, cx| f.check(w, cx))),
                        )
                        .child(
                            Button::new("local")
                                .label("读取本机域")
                                .disabled(busy)
                                .on_click(cx.listener(|f, _, w, cx| {
                                    f.start("正在读取本机域…", w, cx, async {
                                        Self::discover(native::local()?)
                                    })
                                })),
                        )
                        .child(
                            Button::new("import")
                                .label("导入配置")
                                .disabled(busy)
                                .on_click(cx.listener(Self::import)),
                        )
                        .child(
                            Button::new("export")
                                .label("导出")
                                .disabled(busy)
                                .on_click(cx.listener(Self::export)),
                        ),
                )
            })
            .when(
                self.page != Page::Options && self.page != Page::Domains,
                |d| {
                    d.when_some(
                        self.profile.as_ref().and_then(|p| p.controller.as_ref()),
                        |d, dc| {
                            d.child(
                                label(format!(
                                    "{}     {}     {}",
                                    if self.located {
                                        "可写域控"
                                    } else {
                                        "已保存的域控"
                                    },
                                    dc.host,
                                    dc.address
                                ))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap(),
                            )
                        },
                    )
                },
            )
    }

    fn field(&self, i: usize, title: &'static str) -> Div {
        v_flex()
            .min_w_0()
            .flex_1()
            .gap_2()
            .child(label(title))
            .child(
                Input::new(&self.fields[i])
                    .large()
                    .tab_index(i as isize + 2)
                    .disabled(self.busy())
                    .when(i != 0, |input| input.mask_toggle()),
            )
    }

    fn login_panel(&self, cx: &Context<Self>, change: bool) -> Div {
        let connected = self.login.is_some();
        let remembered = self.session.is_some() || self.login.as_ref().is_some_and(|l| l.saved);
        panel()
            .gap_4()
            .child(
                h_flex()
                    .justify_between()
                    .child(headline(if change {
                        "域账户凭据"
                    } else {
                        "登录域目录"
                    }))
                    .when(change, |row| {
                        row.child(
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
                                                .disabled(self.busy())
                                                .when(method != self.method, |b| b.ghost())
                                                .when(method == self.method, |b| {
                                                    b.text_color(rgb(BLUE))
                                                })
                                                .on_click(cx.listener(move |f, _, _, cx| {
                                                    f.method = method;
                                                    cx.notify();
                                                }))
                                        }),
                                ),
                        )
                    }),
            )
            .child(
                h_flex()
                    .gap_4()
                    .child(self.field(0, "域登录名"))
                    .child(self.field(
                        1,
                        if remembered {
                            "当前密码（留空使用已记住的密码）"
                        } else {
                            "当前密码"
                        },
                    )),
            )
            .when(!connected, |d| {
                d.child(
                    h_flex()
                        .justify_between()
                        .gap_2()
                        .child(label(if change {
                            "可直接改密。登录后将记住账号和密码。"
                        } else {
                            "登录后将加密保存账号和密码，下次自动登录。"
                        }))
                        .child(
                            Button::new("login")
                                .label("登录目录")
                                .when(!change, |b| b.primary())
                                .disabled(self.busy())
                                .on_click(cx.listener(|f, _, w, cx| f.login(w, cx))),
                        ),
                )
            })
    }

    fn change_page(&self, cx: &Context<Self>) -> Div {
        let hint = if !self.preview.is_empty() {
            self.preview.clone()
        } else if let Some(s) = &self.session {
            let min = s
                .policy
                .length
                .map(|n| format!("最少 {n} 个字符"))
                .unwrap_or_else(|| "最短长度未知".into());
            format!("{min} · {}", s.policy.source)
        } else {
            "新密码须符合域密码策略".into()
        };
        v_flex().gap_4().child(self.login_panel(cx, true)).child(
            panel()
                .gap_4()
                .child(
                    h_flex()
                        .gap_4()
                        .child(self.field(2, "新密码"))
                        .child(self.field(3, "确认新密码")),
                )
                .child(label(hint).text_color(rgb(BLUE)))
                .child(
                    h_flex()
                        .justify_between()
                        .gap_2()
                        .child(label("历史密码和额外限制由域控校验"))
                        .child(
                            Button::new("change")
                                .primary()
                                .w(px(174.))
                                .h(px(40.))
                                .tab_index(6)
                                .label("修改密码")
                                .disabled(self.busy())
                                .on_click(cx.listener(|f, _, w, cx| f.submit(w, cx))),
                        ),
                ),
        )
    }

    fn account_page(&self, s: &Session, cx: &Context<Self>) -> Div {
        let me = &s.me;
        let now = Utc::now().timestamp();
        let tracked = self.tracked(&s.dns, &s.user);
        let editable = me.writable(PHONE) || me.writable(OFFICE);
        let account_end = match me.number("accountExpires") {
            Some(0 | i64::MAX) => "永不过期".into(),
            value => date(filetime(value)),
        };
        v_flex()
            .gap_4()
            .child(
                panel()
                    .child(
                        h_flex()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(19.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(me.name().to_string()),
                            )
                            .child(label(me.status(now))),
                    )
                    .child(
                        h_flex()
                            .justify_between()
                            .gap_2()
                            .child(div().text_color(rgb(BLUE)).child(me.expiry().label(now)))
                            .child(
                                Button::new("remind")
                                    .small()
                                    .label(if tracked {
                                        "关闭到期提醒"
                                    } else {
                                        "开启到期提醒"
                                    })
                                    .disabled(
                                        self.busy()
                                            || (!tracked && !matches!(me.expiry(), Expiry::At(_))),
                                    )
                                    .on_click(cx.listener(move |f, _, _, cx| {
                                        let Some(s) = &f.session else {
                                            return;
                                        };
                                        let (dns, user, exp) = (
                                            s.dns.clone(),
                                            s.user.clone(),
                                            if tracked {
                                                Expiry::Never
                                            } else {
                                                s.me.expiry()
                                            },
                                        );
                                        f.configure(
                                            |opt| {
                                                opt.track(&dns, &user, exp);
                                            },
                                            cx,
                                        );
                                    })),
                            ),
                    )
                    .child(pair("上次改密", date(filetime(me.number("pwdLastSet")))))
                    .child(pair("账户到期", account_end))
                    .child(label(
                        "开启后本机保存域名、登录名和到期时间，提前 7、3、1 天及到期时提醒。",
                    )),
            )
            .child(
                panel()
                    .child(h_flex().justify_between().child(headline("个人资料")).when(
                        !self.editing,
                        |d| {
                            d.child(
                                Button::new("edit")
                                    .label("编辑资料")
                                    .small()
                                    .disabled(self.busy() || !editable)
                                    .on_click(cx.listener(|f, _, w, cx| f.edit(w, cx))),
                            )
                        },
                    ))
                    .when(self.editing, |d| {
                        d.child(
                            h_flex()
                                .gap_3()
                                .child(
                                    v_flex().flex_1().gap_1().child(label("办公电话")).child(
                                        Input::new(&self.phone).disabled(!me.writable(PHONE)),
                                    ),
                                )
                                .child(v_flex().flex_1().gap_1().child(label("办公地点")).child(
                                    Input::new(&self.office).disabled(!me.writable(OFFICE)),
                                )),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .justify_end()
                                .child(label("留空将清除该字段"))
                                .child(Button::new("cancel-edit").label("取消").on_click(
                                    cx.listener(|f, _, _, cx| {
                                        f.editing = false;
                                        cx.notify();
                                    }),
                                ))
                                .child(
                                    Button::new("save-contact")
                                        .primary()
                                        .label("保存到域")
                                        .disabled(self.busy() || self.retry.is_some())
                                        .on_click(cx.listener(|f, _, w, cx| {
                                            f.query(
                                                Query::Update {
                                                    phone: f.phone.read(cx).value().to_string(),
                                                    office: f.office.read(cx).value().to_string(),
                                                },
                                                w,
                                                cx,
                                            );
                                        })),
                                ),
                        )
                    })
                    .when(!self.editing, |d| {
                        d.child(pair("办公电话", me.get(PHONE)))
                            .child(pair("办公地点", me.get(OFFICE)))
                    })
                    .when(!editable, |d| {
                        d.child(label("当前目录未授予可用的资料修改权限"))
                    })
                    .child(line())
                    .children(
                        [
                            ("登录名", "userPrincipalName"),
                            ("工号", "employeeID"),
                            ("部门", "department"),
                            ("职位", "title"),
                            ("邮箱", "mail"),
                        ]
                        .into_iter()
                        .map(|(name, key)| pair(name, me.get(key))),
                    )
                    .child(pair("直属领导", s.manager.clone())),
            )
    }

    fn rules_page(&self, s: &Session) -> Div {
        let p = &s.policy;
        let number =
            |n: Option<i64>, unit: &str| n.map_or_else(|| "未知".into(), |n| format!("{n} {unit}"));
        let earliest = filetime(s.me.number("pwdLastSet"))
            .zip(p.min_age)
            .and_then(|(t, age)| t.checked_add(age));
        panel()
            .child(headline(p.source))
            .child(line())
            .child(pair("最少长度", number(p.length, "个字符")))
            .child(pair(
                "复杂度",
                match p.complexity {
                    Some(true) => "启用，通常要求至少三种字符类别，并排除账户和姓名",
                    Some(false) => "未启用",
                    None => "未知",
                },
            ))
            .child(pair("密码有效期", Policy::age(p.max_age, true)))
            .child(pair("最短改密间隔", Policy::age(p.min_age, false)))
            .child(pair(
                "最早可改时间",
                match earliest {
                    Some(t) if t <= Utc::now().timestamp() => "已满足最短间隔".into(),
                    value => date(value),
                },
            ))
            .child(pair("密码历史", number(p.history, "个")))
            .child(pair(
                "锁定阈值",
                if p.lockout == Some(0) {
                    "不自动锁定".to_string()
                } else {
                    number(p.lockout, "次")
                },
            ))
            .child(label(
                "本地预检仅供参考。最终由域控制器按账户策略及企业附加规则判断。",
            ))
    }

    fn lookup_page(&self, cx: &Context<Self>) -> Div {
        let page = self.page;
        let (rows, help, button) = match page {
            Page::People => (&self.contacts, "按姓名前缀查找，最多显示 20 人", "查找"),
            Page::Groups => (
                &self.groups,
                "本域直接加入的安全组和通讯组，不含主组与嵌套组。最多显示 500 项。",
                "读取群组",
            ),
            _ => (
                &self.shares,
                "本域发布的共享文件夹，最多显示 100 项。打开时使用 Windows 当前的共享访问凭据。",
                "读取共享",
            ),
        };
        let busy = self.busy();
        v_flex()
            .gap_3()
            .child(
                panel()
                    .child(
                        h_flex()
                            .gap_3()
                            .when(page == Page::People, |d| {
                                d.child(
                                    div()
                                        .flex_1()
                                        .child(Input::new(&self.search).disabled(busy)),
                                )
                            })
                            .child(
                                Button::new("query")
                                    .primary()
                                    .label(button)
                                    .disabled(busy)
                                    .on_click(cx.listener(move |f, _, w, cx| match page {
                                        Page::People => f.find_people(w, cx),
                                        Page::Groups => f.query(Query::Groups, w, cx),
                                        _ => f.query(Query::Shares, w, cx),
                                    })),
                            ),
                    )
                    .child(label(help)),
            )
            .when_some(rows.as_ref(), |d, rows| {
                d.child(label(if rows.is_empty() {
                    "没有可显示的结果".to_string()
                } else {
                    format!("共显示 {} 项", rows.len())
                }))
                .children(rows.iter().enumerate().map(|(i, row)| {
                    let item = panel().gap_1().child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(row.name().to_owned()),
                    );
                    match page {
                        Page::People => item
                            .child(label(join(row, &["department", "title", OFFICE])))
                            .child(join(row, &["mail", PHONE])),
                        Page::Groups => item.child(label(format!(
                            "{}  {}",
                            match row.flag("groupType", 0x80000000) {
                                Some(true) => "安全组",
                                Some(false) => "通讯组",
                                None => "类型未知",
                            },
                            row.get("mail")
                        ))),
                        _ => {
                            let path = row.get("uNCName").to_string();
                            item.child(
                                h_flex().gap_2().child(label(path.clone()).flex_1()).child(
                                    Button::new(("folder", i))
                                        .small()
                                        .label("打开目录")
                                        .disabled(busy)
                                        .on_click(cx.listener(move |f, _, w, cx| {
                                            let path = path.clone();
                                            f.start("正在打开共享目录…", w, cx, async move {
                                                desktop::open_folder(&path)?;
                                                Ok(Outcome::Opened)
                                            });
                                        })),
                                ),
                            )
                        }
                    }
                }))
            })
    }

    fn domains_page(&self, cx: &Context<Self>) -> Div {
        let profile = self.profile.as_ref();
        let dc = profile.and_then(|p| p.controller.as_ref());
        let busy = self.busy();
        v_flex().gap_4().child(panel()
            .child(h_flex().justify_between().child(headline("当前域"))
                .child(Button::new("save-domain").label("保存到域列表").primary().disabled(busy)
                    .on_click(cx.listener(|f,_,w,cx|f.list(None,w,cx)))))
            .child(pair("域简称",profile.and_then(|d|d.netbios.clone()).unwrap_or_default()))
            .child(pair(if self.located{"可写域控制器"}else{"配置中的域控"},dc.map(|v|v.host.clone()).unwrap_or_default()))
            .child(pair("域控 IP 地址",dc.map(|v|v.address.to_string()).unwrap_or_default())))
            .child(panel().child(headline("已保存的域"))
                .child(label("已记住账户时启动后自动登录所属域。否则优先读取 domain.json，缺失时加载域列表首项。"))
                .when(self.domains.is_empty(),|d|d.child(label("还没有保存的域")))
                .children(self.domains.iter().enumerate().map(|(index,item)|{
                    let domain=item.clone();
                    h_flex().gap_2().child(div().flex_1().min_w_0().child(domain.dns.clone()))
                        .child(Button::new(("switch",index)).label("切换").small().disabled(busy)
                            .on_click(cx.listener(move |f,_,w,cx|{
                                f.set_domain(domain.clone(),w,cx);
                                f.status=Status::Success("域已切换");
                                cx.notify();
                            })))
                        .child(Button::new(("remove",index)).label("移除").ghost().small().disabled(busy)
                            .on_click(cx.listener(move|f,_,w,cx|f.list(Some(index),w,cx))))
                })))
    }

    fn options_page(&self, cx: &Context<Self>) -> Div {
        let busy = self.busy();
        v_flex().gap_4().child(panel()
            .child(headline("启动与后台"))
            .child(option("关闭时最小化到托盘","点击托盘图标可恢复窗口，右键菜单可退出。",
                Switch::new("close").color(rgb(BLUE)).checked(self.settings.close_to_tray && self.tray).disabled(!self.tray||busy)
                    .on_click(cx.listener(|f,value:&bool,_,cx|f.configure(|s|s.close_to_tray = *value,cx)))))
            .child(line())
            .child(option("开机自启","当前用户登录 Windows 后启动到托盘。",
                Switch::new("startup").color(rgb(BLUE)).checked(self.autostart).disabled(!self.tray||busy)
                    .on_click(cx.listener(|f,value:&bool,_,cx|{
                        match desktop::set_autostart(*value){
                            Ok(())=>{f.autostart=desktop::autostart();f.status=Status::Success("已更新启动设置");cx.notify();}
                            Err(e)=>f.fail(e,cx),
                        }
                    })))))
            .child(panel().child(headline("定时刷新"))
                .child(label("定时更新个人资料与密码策略。关闭定时刷新后，网络中断时客户端仍会自动重连。"))
                .child(h_flex().gap_2().children([0,5,15,30,60,180].into_iter().map(|minutes|{
                    Button::new(("interval",minutes as usize)).label(if minutes==0{"关闭".into()}else{format!("{minutes} 分钟")})
                        .when(self.settings.refresh_minutes==minutes,|b|b.primary()).disabled(busy)
                        .on_click(cx.listener(move|f,_,_,cx|f.configure(|s|s.refresh_minutes=minutes,cx)))
                }))))
            .child(panel().child(headline("密码到期提醒"))
                .child(label("在“我的账户”中开启。程序运行时，离线也可按上次查询的日期弹窗提醒。"))
                .when(self.settings.reminders.is_empty(),|d|d.child(label("暂无提醒")))
                .children(self.settings.reminders.iter().enumerate().map(|(index,r)|{
                    h_flex().gap_3().child(v_flex().flex_1().child(format!("{} @ {}",r.user,r.dns))
                        .child(label(r.expiry.map(|t|Expiry::At(t).label(Utc::now().timestamp())).unwrap_or_else(||"待登录后更新日期".into()))))
                        .child(Button::new(("cancel-reminder",index)).label("关闭提醒").small().disabled(busy)
                            .on_click(cx.listener(move|f,_,_,cx|f.configure(|s|{s.reminders.remove(index);},cx))))
                })))
    }
}

fn join(row: &Entry, keys: &[&str]) -> String {
    keys.iter()
        .map(|key| row.get(key))
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join("  ·  ")
}

impl Render for Form {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (icon, color, text) = match &self.status {
            Status::Ready if self.retry.is_some() => (
                IconName::Info,
                MUTED,
                "目录暂时离线，网络恢复后将自动重连。",
            ),
            Status::Ready if self.page == Page::Options => (
                IconName::Info,
                MUTED,
                "设置优先保存在程序目录。退出登录会清除已记住的凭据。",
            ),
            Status::Ready if self.session.is_some() => {
                (IconName::CircleCheck, 0x087958, "已登录域目录")
            }
            Status::Ready => (IconName::Info, MUTED, "请连接公司内网或 VPN，并确认域名。"),
            Status::Busy(text) => (IconName::Loader, BLUE, *text),
            Status::Success(text) => (IconName::CircleCheck, 0x087958, *text),
            Status::Error(text) => (IconName::CircleAlert, 0xba3026, text.as_str()),
        };
        let content = match (self.page, self.session.as_deref()) {
            (Page::Change, _) => self.change_page(cx),
            (Page::Domains, _) => self.domains_page(cx),
            (Page::Options, _) => self.options_page(cx),
            (_, None) if self.busy() => panel().child(label(text.to_owned())),
            (_, None) if self.retry.is_some() => {
                panel().child(label("正在等待域控恢复连接，可点击“立即重连”重试。"))
            }
            (_, None) => self.login_panel(cx, false),
            (Page::Me, Some(s)) => self.account_page(s, cx),
            (Page::Rules, Some(s)) => self.rules_page(s),
            _ => self.lookup_page(cx),
        };
        h_flex()
            .size_full()
            .bg(rgb(0xffffff))
            .text_size(px(14.))
            .text_color(rgb(0x172944))
            .child(self.navigation(cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(self.header(cx))
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scrollbar()
                            .id(("content", self.page as usize))
                            .px(px(28.))
                            .pb(px(18.))
                            .child(content),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .min_h(px(46.))
                            .px(px(28.))
                            .py_2()
                            .gap_2()
                            .border_t_1()
                            .border_color(rgb(BORDER))
                            .text_size(px(13.))
                            .text_color(rgb(color))
                            .child(Icon::new(icon).with_size(px(16.)))
                            .child(div().flex_1().child(text.to_owned())),
                    ),
            )
    }
}
