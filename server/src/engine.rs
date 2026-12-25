use crate::{
    ad::{self, Change, Failure, Session},
    model::{Record, Result},
    vault::Store,
};
use chrono::Utc;
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;
use zeroize::Zeroize;

pub struct Engine {
    pub store: Store,
    pub wifi: crate::wifi::Wifi,
    pub gate: Arc<Mutex<()>>,
    pub tls: ad::Tls,
    pub client: reqwest::Client,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Operation {
    Check,
    Scheduled,
    Change,
}

pub(crate) fn ticket_failure(r: &mut Record, err: libgssapi::error::Error, now: i64) {
    let code = err.minor as i32;
    let major = err.major.bits();
    // MIT Kerberos 的有符号错误码经 GSSAPI 的 OM_uint32 返回。
    let (description, temporary) = match code {
        -1765328228 => ("无法联系 KDC，请检查域控和 88 端口", true),
        -1765328164 | -1765328230 => ("无法定位 KDC，请检查域内 DNS 和域名", true),
        -1765328355 => ("KDC 暂时无法提供服务", true),
        -1765328347 | -1765328236 => ("与域控时间偏差过大，请检查时钟同步", false),
        -1765328360 | -1765328174 | -1765328353 => {
            ("预身份验证失败，请核实域账户和当前密码", false)
        }
        -1765328366 => ("账户已锁定、禁用或被撤销", false),
        -1765328378 => ("KDC 找不到该域账户", false),
        -1765328361 => ("域密码已过期", false),
        -1765328383 => ("域账户已过期", false),
        -1765328372 => ("域策略拒绝认证", false),
        -1765328370 => ("KDC 不支持所请求的加密类型", false),
        -1765328237 => ("KDC 响应与请求不匹配，请核实域名和登录名", false),
        _ => ("获取凭据失败，请核实 Kerberos 配置", false),
    };
    eprintln!("Kerberos 获取凭据失败 GSS={major} minor={code}");
    let message = format!("Kerberos {description}（GSS {major}，错误码 {code}）");
    if temporary {
        r.report.next = now + i64::from(r.plan.interval) * 3600;
        r.report.status = message;
    } else {
        r.pause(&message);
    }
}

impl Engine {
    async fn notify(&self, r: &mut Record) -> Result<()> {
        if r.secrets.webhook.is_empty() {
            return Ok(());
        }
        let url = format!(
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={}",
            r.secrets.webhook
        );
        let mut text = format!(
            "域账户助手\n{} @ {}\n{}\n已完成改密 {} 次，剩余预设 {} 组",
            r.plan.user,
            r.plan.domain,
            r.report.status,
            r.report.serial,
            r.secrets.queue.len()
        );
        if let Some(wifi) = &r.wifi
            && !wifi.error.is_empty()
        {
            text.push_str("\nWi-Fi 同步失败，将单独重试。");
            text.push_str(&wifi.error);
        }
        let sent = async {
            let rsp = self
                .client
                .post(url)
                .json(&json!({"msgtype":"text","text":{"content":text}}))
                .send()
                .await
                .ok()?
                .error_for_status()
                .ok()?;
            rsp.json::<serde_json::Value>()
                .await
                .ok()?
                .get("errcode")?
                .as_i64()
        }
        .await
            == Some(0);
        if r.report.notification_failed == sent {
            r.report.notification_failed = !sent;
            self.store.save(r)?;
        }
        Ok(())
    }

    async fn alert(&self, r: &mut Record) -> Result<()> {
        self.store.save(r)?;
        self.notify(r).await
    }

    pub async fn sync_wifi(&self, r: &mut Record, alert: bool) -> Result<()> {
        if r.pending() || r.report.needs_password {
            return Err("请先确认当前域密码");
        }
        let wifi = r.wifi.as_ref().ok_or("请先绑定 Wi-Fi")?;
        let result = self.wifi.request(r, &wifi.uuid, true).await;
        let now = Utc::now().timestamp();
        let target = r.wifi.as_mut().unwrap();
        let first_failure = target.error.is_empty() && result.is_err();
        match result {
            Ok(()) => {
                target.synced = Some(now);
                target.retry = None;
                target.error.clear();
            }
            Err(reason) => {
                target.retry = Some(now + 900);
                target.error = reason.into();
            }
        }
        self.store.save(r)?;
        if alert && first_failure {
            self.notify(r).await?;
        }
        Ok(())
    }

    pub async fn run(&self, r: &mut Record, op: Operation) -> Result<()> {
        if r.pending() {
            return Err("必须先核实上次改密结果");
        }
        if r.report.needs_password {
            return Err("请在设置中重新输入已确认的当前密码");
        }
        if op == Operation::Scheduled && (!r.plan.enabled || r.report.next > Utc::now().timestamp())
        {
            return Ok(());
        }
        let mut session = match Session::connect(r, self.tls.clone()).await {
            Ok(s) => s,
            Err(e) => {
                match e {
                    Failure::Login => {
                        r.report.needs_password = true;
                        r.pause("目录认证未成功，请核实账户状态及当前密码");
                    }
                    Failure::Network(message) => {
                        r.report.next = Utc::now().timestamp() + i64::from(r.plan.interval) * 3600;
                        r.report.status = message.into();
                    }
                    Failure::Ticket(error) => ticket_failure(r, error, Utc::now().timestamp()),
                    Failure::Kerberos(message) => r.pause(message),
                    Failure::Read => r.pause("无法读取本人的域账户或到期信息，请检查目录权限"),
                }
                return self.alert(r).await;
            }
        };
        let now = Utc::now().timestamp();
        let due = match r.inspect(&session.user, &session.policy, now, op == Operation::Change) {
            Ok(v) => v,
            Err(reason) => {
                r.pause(reason);
                return self.alert(r).await;
            }
        };
        if op == Operation::Check || !due {
            if due {
                r.report.status = "已进入改密窗口，本次仅检查".into();
                r.report.next = now;
            }
            return self.store.save(r);
        }
        if let Err(e) = r.prepare(&session.user, &session.policy) {
            r.pause(e);
            return self.alert(r).await;
        }
        // A crash after this commit leaves both secrets available for manual reconciliation.
        self.store.save(r)?;
        match session.change(r).await {
            Change::Success => {
                r.applied(Utc::now().timestamp());
                self.store.save(r)?;
                if r.wifi.is_some() {
                    self.sync_wifi(r, false).await?;
                }
                if let Some(user) = session.refresh().await {
                    let set = crate::account::filetime(user.number("pwdLastSet"));
                    if set > r.report.previous_set {
                        r.report.previous_set = None;
                        r.report.last_set = set;
                        if let crate::account::Expiry::At(exp) = user.expiry() {
                            r.report.expiry = Some(exp);
                            r.report.due = r.plan.scheduled(exp);
                        }
                        if r.plan.enabled
                            || !r.secrets.queue.is_empty()
                            || r.plan.mode == crate::model::Mode::Random
                        {
                            r.report.status = "改密成功".into();
                        }
                        self.store.save(r)?;
                    }
                }
                self.notify(r).await
            }
            Change::Rejected => {
                r.secrets.pending.zeroize();
                r.pause("改密未执行或被域策略拒绝，队列未消费");
                self.alert(r).await
            }
            Change::Unknown => {
                r.pause("未收到确定结果，已暂停。请核实新旧密码状态");
                self.alert(r).await
            }
        }
    }

    pub async fn scheduled(&self, r: &mut Record) -> Result<()> {
        if r.wifi_due(Utc::now().timestamp()) {
            self.sync_wifi(r, true).await
        } else {
            self.run(r, Operation::Scheduled).await
        }
    }

    pub async fn schedule(self: Arc<Self>) {
        loop {
            if let Ok(ids) = self.store.due(Utc::now().timestamp()) {
                for id in ids {
                    let _guard = self.gate.lock().await;
                    if let Ok(mut r) = self.store.get(&id)
                        && let Err(e) = self.scheduled(&mut r).await
                    {
                        eprintln!("定时检查未完成，{e}");
                    }
                }
            } else {
                eprintln!("读取本机数据库失败");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }
}
