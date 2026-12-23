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

impl Engine {
    async fn notify(&self, r: &mut Record) -> Result<()> {
        if r.secrets.webhook.is_empty() {
            return Ok(());
        }
        let url = format!(
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={}",
            r.secrets.webhook
        );
        let text = format!(
            "域账户助手\n{} @ {}\n{}\n已完成改密 {} 次，剩余预设 {} 组",
            r.plan.user,
            r.plan.domain,
            r.report.status,
            r.report.serial,
            r.secrets.queue.len()
        );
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
                    Failure::Network => {
                        r.report.next = Utc::now().timestamp() + i64::from(r.plan.interval) * 3600;
                        r.report.status = "无法建立 LDAPS 连接，请检查内网、域控和 CA 证书".into();
                    }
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

    pub async fn schedule(self: Arc<Self>) {
        loop {
            if let Ok(ids) = self.store.due(Utc::now().timestamp()) {
                for id in ids {
                    let _guard = self.gate.lock().await;
                    if let Ok(mut r) = self.store.get(&id)
                        && let Err(e) = self.run(&mut r, Operation::Scheduled).await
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
