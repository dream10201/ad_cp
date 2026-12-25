use crate::account::{Entry, Expiry, Policy, filetime};
use crate::domain::Domain;
use crate::vault::random;
use crate::wifi::Binding;
use chrono::{DateTime, Days, Local, NaiveTime, TimeZone};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Queue,
    Random,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Ldaps,
    Kerberos,
    Sasl,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub domain: String,
    pub host: String,
    pub user: String,
    pub mode: Mode,
    pub protocol: Protocol,
    pub enabled: bool,
    pub days: u32,
    pub interval: u32,
    pub time: String,
}

#[derive(Clone, Default, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct Secrets {
    pub current: String,
    pub queue: Vec<String>,
    pub webhook: String,
    pub pending: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum QueueEntry {
    Saved(usize),
    New(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub plan: Plan,
    #[serde(default)]
    pub revision: i64,
    pub current: Option<String>,
    pub queue: Option<Vec<QueueEntry>>,
    #[serde(default)]
    pub append: bool,
    pub webhook: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Report {
    pub checked: Option<i64>,
    pub expiry: Option<i64>,
    pub changed: Option<i64>,
    pub next: i64,
    pub due: Option<i64>,
    pub last_set: Option<i64>,
    pub serial: u32,
    pub status: String,
    pub policy: String,
    pub notification_failed: bool,
    pub needs_password: bool,
    pub previous_set: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub revision: i64,
    pub plan: Plan,
    pub report: Report,
    pub secrets: Secrets,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<Binding>,
}

#[derive(Serialize)]
pub struct View<'a> {
    id: &'a str,
    revision: i64,
    plan: &'a Plan,
    report: &'a Report,
    remaining: usize,
    pending: bool,
    webhook: bool,
    wifi: &'a Option<Binding>,
}

fn password(s: &str) -> Result<()> {
    if s.is_empty() || s.contains(['\0', '\n', '\r']) || s.encode_utf16().count() > 256 {
        return Err("密码不能为空，不能含换行或空字符，且最多 256 个 UTF-16 单元");
    }
    Ok(())
}

impl Plan {
    fn validate(&mut self) -> Result<()> {
        let domain = Domain::manual(&self.domain).map_err(|_| "请输入完整域名")?;
        self.user = domain
            .account(&self.user)
            .map_err(|_| "请输入域登录名，不含域前缀或邮箱后缀")?;
        self.domain = domain.dns;
        self.host = self.host.trim().to_ascii_lowercase();
        if !crate::domain::dns_name(&self.host)
            || !self.host.ends_with(&format!(".{}", self.domain))
        {
            return Err("请填写域内可写域控的完整 DNS 主机名");
        }
        if !(1..=90).contains(&self.days)
            || !(1..=24).contains(&self.interval)
            || self.time.len() != 5
            || NaiveTime::parse_from_str(&self.time, "%H:%M").is_err()
        {
            return Err("提前天数应为 1–90，检查间隔 1–24 小时，执行时间格式为 HH:MM");
        }
        Ok(())
    }

    pub fn scheduled(&self, expiry: i64) -> Option<i64> {
        let day = DateTime::from_timestamp(expiry, 0)?
            .with_timezone(&Local)
            .date_naive()
            .checked_sub_days(Days::new(self.days.into()))?;
        let time = NaiveTime::parse_from_str(&self.time, "%H:%M").ok()?;
        Local
            .from_local_datetime(&day.and_time(time))
            .earliest()
            .map(|v| v.timestamp())
    }
}

impl Record {
    pub fn view(&self) -> View<'_> {
        View {
            id: &self.id,
            revision: self.revision,
            plan: &self.plan,
            report: &self.report,
            remaining: self.secrets.queue.len(),
            pending: self.pending(),
            webhook: !self.secrets.webhook.is_empty(),
            wifi: &self.wifi,
        }
    }

    pub fn pending(&self) -> bool {
        !self.secrets.pending.is_empty()
    }

    pub fn edit(previous: Option<Self>, mut edit: Edit) -> Result<Self> {
        edit.plan.validate()?;
        let mut record = if let Some(mut old) = previous {
            old.check_revision(edit.revision)?;
            if old.pending() {
                return Err("请先核实上次改密结果");
            }
            if (old.plan.domain.as_str(), old.plan.user.as_str())
                != (edit.plan.domain.as_str(), edit.plan.user.as_str())
            {
                return Err("账户和域名不能修改，请新增账户");
            }
            if (old.plan.host != edit.plan.host || old.report.needs_password)
                && edit.current.is_none()
            {
                return Err("请重新输入已确认的当前密码");
            }
            if old.plan.host != edit.plan.host {
                old.report.checked = None;
                old.report.expiry = None;
                old.report.policy.clear();
            }
            old.plan = edit.plan;
            old
        } else {
            Self {
                id: crate::vault::token()?,
                revision: 0,
                plan: edit.plan,
                report: Report::default(),
                secrets: Secrets::default(),
                wifi: None,
            }
        };
        if let Some(current) = edit.current {
            if current != record.secrets.current
                && let Some(wifi) = &mut record.wifi
            {
                wifi.synced = None;
                wifi.retry = None;
                wifi.error.clear();
            }
            record.secrets.current.zeroize();
            record.secrets.current = current;
            record.report.needs_password = false;
        }
        password(&record.secrets.current)?;
        if let Some(queue) = edit.queue {
            let mut saved = Zeroizing::new(Vec::new());
            if !edit.append {
                std::mem::swap(&mut *saved, &mut record.secrets.queue);
            }
            for entry in queue {
                let value = match entry {
                    QueueEntry::New(password) => password,
                    QueueEntry::Saved(index) => {
                        std::mem::take(saved.get_mut(index).ok_or("待用密码已变化，请刷新后重试")?)
                    }
                };
                record.secrets.queue.push(value);
            }
        }
        if record.secrets.queue.len() > 100 {
            return Err("每个账户最多保存 100 组待用密码");
        }
        for (i, candidate) in record.secrets.queue.iter().enumerate() {
            password(candidate)?;
            if *candidate == record.secrets.current || record.secrets.queue[..i].contains(candidate)
            {
                return Err("待用密码不能与当前密码相同或在队列中重复");
            }
        }
        if record.plan.enabled && record.plan.mode == Mode::Queue && record.secrets.queue.is_empty()
        {
            return Err("自动改密需要待用密码，请添加队列或选择随机生成");
        }
        if let Some(key) = edit.webhook {
            let key = key
                .trim()
                .strip_prefix("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=")
                .unwrap_or(key.trim());
            if key.len() > 128
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err("企业微信机器人密钥格式无效");
            }
            record.secrets.webhook.zeroize();
            record.secrets.webhook = key.into();
        }
        record.report.next = 0;
        record.report.due = None;
        record.report.status = if record.plan.enabled {
            "已启用，等待检查"
        } else {
            "已保存，自动改密关闭"
        }
        .into();
        Ok(record)
    }

    pub fn check_revision(&self, rev: i64) -> Result<()> {
        if self.revision != rev {
            Err("账户已更新，请刷新后重试")
        } else {
            Ok(())
        }
    }

    pub fn pause(&mut self, why: &str) {
        self.plan.enabled = false;
        self.report.status = why.to_owned();
    }

    pub fn inspect(
        &mut self,
        user: &Entry,
        policy: &Policy,
        now: i64,
        manual: bool,
    ) -> Result<bool> {
        let r = &mut self.report;
        r.checked = Some(now);
        r.next = now + i64::from(self.plan.interval) * 3600;
        r.last_set = filetime(user.number("pwdLastSet"));
        r.expiry = None;
        r.due = None;
        r.policy = format!(
            "{} · 最短 {} 位 · 历史 {} 组 · 间隔 {}",
            policy.source,
            policy.length.map_or("未知".into(), |x| x.to_string()),
            policy.history.map_or("未知".into(), |x| x.to_string()),
            Policy::age(policy.min_age, false)
        );
        if user.flag("userAccountControl", 2) == Some(true)
            || user.flag("msDS-User-Account-Control-Computed", 16) == Some(true)
            || filetime(user.number("accountExpires")).is_some_and(|end| end <= now)
        {
            return Err("账户已锁定、禁用或过期，请核实账户状态");
        }
        if let Some(old) = r.previous_set {
            if r.last_set.is_none_or(|set| set <= old) {
                return Err("上次改密已成功，域控尚未返回新的改密时间，请稍后检查");
            }
            r.previous_set = None;
        }
        match user.expiry() {
            Expiry::At(end) if end > now => {
                r.expiry = Some(end);
                let due = self.plan.scheduled(end).ok_or("无法计算执行时间")?;
                r.due = Some(due);
                let last = r.last_set.ok_or("无法查询上次改密时间")?;
                if !manual && due <= last {
                    return Err("提前天数过大，执行时间不晚于上次改密，请调整计划");
                }
                if !manual && now < due {
                    r.next = r.next.min(due);
                    r.status = "检查正常".into();
                    return Ok(false);
                }
            }
            Expiry::Never if !manual => {
                r.status = "密码永不过期，跳过自动改密".into();
                return Ok(false);
            }
            Expiry::Never => {}
            Expiry::Unknown => return Err("无法读取密码到期时间，请核实目录权限"),
            _ => return Err("密码已过期或必须更改，请先人工处理"),
        }
        if let Some(earliest) = r
            .last_set
            .zip(policy.min_age)
            .and_then(|(set, age)| set.checked_add(age))
            && now < earliest
        {
            if manual || r.expiry.is_some_and(|end| earliest >= end) {
                return Err("尚未达到域策略的最短改密间隔");
            }
            r.next = earliest;
            r.status = "等待最短改密间隔".into();
            return Ok(false);
        }
        Ok(true)
    }

    pub fn prepare(&mut self, user: &Entry, policy: &Policy) -> Result<()> {
        if self.pending() {
            return Err("上次改密结果尚未确认");
        }
        let candidate = match self.plan.mode {
            Mode::Queue => self.secrets.queue.first().ok_or("待用队列已用完")?.clone(),
            Mode::Random => generated(policy.length.unwrap_or_default().max(24))?,
        };
        self.secrets.pending = candidate;
        let (_, valid) = policy.precheck(
            &self.plan.user,
            user.get("displayName"),
            &self.secrets.pending,
        );
        if self.secrets.pending == self.secrets.current || !valid {
            self.secrets.pending.zeroize();
            return Err("待用密码未通过本地策略预检，请调整队列");
        }
        self.report.status = "改密结果待核实，已暂停".into();
        Ok(())
    }

    pub fn wifi_due(&self, now: i64) -> bool {
        !self.pending()
            && !self.report.needs_password
            && self
                .wifi
                .as_ref()
                .and_then(|w| w.retry)
                .is_some_and(|t| t <= now)
    }

    pub fn applied(&mut self, now: i64) {
        if let Some(wifi) = &mut self.wifi {
            wifi.retry = Some(now);
            wifi.error.clear();
        }
        self.secrets.current.zeroize();
        self.secrets.current = std::mem::take(&mut self.secrets.pending);
        if self.plan.mode == Mode::Queue {
            self.secrets.queue.remove(0).zeroize();
        }
        let r = &mut self.report;
        r.serial += 1;
        r.changed = Some(now);
        r.previous_set = r.last_set;
        r.expiry = None;
        r.due = None;
        r.next = now + 300;
        r.status = "改密成功，等待刷新到期日".into();
        if self.plan.mode == Mode::Queue && self.secrets.queue.is_empty() {
            self.pause("改密成功，队列已用完，自动任务已暂停");
        }
    }
}

pub fn generated(min: i64) -> Result<String> {
    let length = min.max(12);
    if length > 128 {
        return Err("域要求的密码长度超过随机生成上限");
    }
    const ALPHABET: &[u8; 64] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!#$%+_-?";
    loop {
        let mut buf = [0u8; 128];
        random(&mut buf[..length as usize])?;
        let s: String = buf[..length as usize]
            .iter()
            .map(|b| ALPHABET[(b & 63) as usize] as char)
            .collect();
        buf.zeroize();
        if s.bytes().any(|b| b.is_ascii_uppercase())
            && s.bytes().any(|b| b.is_ascii_lowercase())
            && s.bytes().any(|b| b.is_ascii_digit())
            && s.bytes().any(|b| b.is_ascii_punctuation())
        {
            return Ok(s);
        }
    }
}
