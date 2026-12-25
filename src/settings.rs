use crate::account::{Expiry, days_left};
use crate::domain::{Domain, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub close_to_tray: bool,
    pub refresh_minutes: u32,
    pub reminders: Vec<Reminder>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            close_to_tray: true,
            refresh_minutes: 30,
            reminders: Vec::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reminder {
    pub dns: String,
    pub user: String,
    pub expiry: Option<i64>,
    last: Option<i64>,
}

impl Reminder {
    pub fn matches(&self, domain: &str, user: &str) -> bool {
        self.dns.eq_ignore_ascii_case(domain) && self.user.eq_ignore_ascii_case(user)
    }

    fn notice(&mut self, now: i64) -> Option<String> {
        let days = days_left(self.expiry?, now);
        let threshold = [0, 1, 3, 7].into_iter().find(|&n| days <= n)?;
        if self.last.is_some_and(|n| n <= threshold) {
            return None;
        }
        self.last = Some(threshold);
        let message = if days <= 0 {
            "密码到期时间已过".into()
        } else {
            format!("密码将在 {days} 天内到期")
        };
        Some(format!("{} @ {}  ·  {message}", self.user, self.dns))
    }
}

fn read_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut data = Vec::new();
    file.take(256 * 1024 + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > 256 * 1024 {
        return Err("配置文件过大".into());
    }
    Ok(Some(data))
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > 256 * 1024 {
        return Err("配置文件过大".into());
    }
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = File::create_new(&temp).map_err(|e| format!("保存失败，{e}"))?;
    let result = file.write_all(bytes);
    drop(file);
    result.and_then(|_| fs::rename(&temp, path)).map_err(|e| {
        let _ = fs::remove_file(temp);
        format!("保存失败，{e}")
    })
}

pub(crate) struct ClientFile {
    portable: PathBuf,
    local: Option<PathBuf>,
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("无法删除 {}，{e}", path.display())),
    }
}

impl ClientFile {
    pub fn new(name: &str) -> Result<Self> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let portable = exe.with_file_name(name);
        let local = std::env::var_os("LOCALAPPDATA")
            .map(|root| {
                PathBuf::from(root)
                    .join("ad_cp")
                    .join(name.trim_start_matches("ad_cp."))
            })
            .filter(|path| *path != portable);
        Ok(Self { portable, local })
    }

    pub fn read(&self) -> Result<Option<Vec<u8>>> {
        let modified = |path: &Path| path.metadata().and_then(|m| m.modified()).ok();
        if let Some(local) = &self.local
            && let Some(time) = modified(local)
            && Some(time) >= modified(&self.portable)
        {
            return read_bytes(local);
        }
        read_bytes(&self.portable)
    }

    fn save_local(local: &Path, bytes: &[u8]) -> Result<()> {
        fs::create_dir_all(local.parent().unwrap()).map_err(|e| e.to_string())?;
        write_bytes(local, bytes)
    }

    pub fn save(&self, bytes: &[u8]) -> Result<()> {
        match (write_bytes(&self.portable, bytes), &self.local) {
            (Ok(()), Some(local)) => remove(local),
            (Err(_), Some(local)) => Self::save_local(local, bytes),
            (result, None) => result,
        }
    }

    pub fn clear(&self) -> Result<()> {
        let result = remove(&self.portable);
        if let Some(local) = &self.local {
            if result.is_err() {
                Self::save_local(local, &[])?;
            } else {
                remove(local)?;
            }
        }
        result
    }

    fn load_json<T: DeserializeOwned + Default>(&self) -> Result<T> {
        match self.read()? {
            Some(data) => serde_json::from_slice(&data).map_err(|_| "配置文件格式无效".into()),
            None => Ok(T::default()),
        }
    }

    fn save_json<T: Serialize + ?Sized>(&self, value: &T) -> Result<()> {
        self.save(&serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?)
    }
}

impl Settings {
    pub fn load() -> Result<Self> {
        let value: Self = ClientFile::new("ad_cp.settings.json")?.load_json()?;
        if value.refresh_minutes > 1440 {
            return Err("刷新间隔超出范围".into());
        }
        for r in &value.reminders {
            Domain::manual(&r.dns)?.account(&r.user)?;
        }
        Ok(value)
    }

    pub fn save(&self) -> Result<()> {
        ClientFile::new("ad_cp.settings.json")?.save_json(self)
    }

    pub fn track(&mut self, dns: &str, user: &str, expiry: Expiry) -> bool {
        if expiry == Expiry::Unknown {
            return false;
        }
        let entry = self.reminders.iter().position(|r| r.matches(dns, user));
        if let Expiry::At(end) = expiry {
            let new = Reminder {
                dns: dns.into(),
                user: user.into(),
                expiry: Some(end),
                last: None,
            };
            match entry {
                Some(i) if self.reminders[i].expiry != Some(end) => self.reminders[i] = new,
                Some(_) => return false,
                None => self.reminders.push(new),
            }
        } else if let Some(i) = entry {
            self.reminders.remove(i);
        } else {
            return false;
        }
        true
    }

    pub fn after_change(&mut self, dns: &str, user: &str) -> bool {
        let Some(reminder) = self.reminders.iter_mut().find(|r| r.matches(dns, user)) else {
            return false;
        };
        reminder.expiry = None;
        reminder.last = None;
        true
    }

    pub fn notices(&mut self, now: i64) -> Vec<String> {
        self.reminders
            .iter_mut()
            .filter_map(|r| r.notice(now))
            .collect()
    }
}

pub fn load_domains() -> Result<Vec<Domain>> {
    let list: Vec<Domain> = ClientFile::new("domains.json")?.load_json()?;
    list.into_iter().map(Domain::validate).collect()
}

pub fn save_domains(domains: &[Domain]) -> Result<()> {
    ClientFile::new("domains.json")?.save_json(domains)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DAY: i64 = 86400;

    #[test]
    fn defaults_and_offline_reminder_schedule() {
        let mut settings = Settings::default();
        assert!(settings.close_to_tray);
        assert_eq!(settings.refresh_minutes, 30);
        settings.track("corp.test", "alex", Expiry::At(20 * DAY));
        assert!(settings.notices(DAY).is_empty());
        for day in [13, 17, 19, 20] {
            assert_eq!(settings.notices(day * DAY).len(), 1);
            settings = serde_json::from_slice(&serde_json::to_vec(&settings).unwrap()).unwrap();
            assert!(settings.notices(day * DAY + 60).is_empty());
        }
        assert!(settings.notices(22 * DAY).is_empty());
    }

    #[test]
    fn reminder_changes_are_account_specific() {
        let mut settings = Settings::default();
        for (domain, user) in [("a.test", "x"), ("a.test", "y"), ("b.test", "x")] {
            settings.track(domain, user, Expiry::At(7 * DAY));
        }
        assert_eq!(settings.notices(0).len(), 3);
        settings.track("a.test", "x", Expiry::At(7 * DAY));
        settings.track("A.TEST", "y", Expiry::Never);
        settings.track("b.test", "x", Expiry::Unknown);
        assert_eq!(settings.reminders.len(), 2);
        assert!(settings.notices(0).is_empty());
        settings.track("a.test", "X", Expiry::At(5 * DAY));
        assert_eq!(settings.notices(0).len(), 1);
    }

    #[test]
    fn password_change_suspends_notifications_until_refresh() {
        let mut s = Settings::default();
        s.track("corp.test", "user", Expiry::At(2 * DAY));
        assert!(s.after_change("CORP.TEST", "USER"));
        assert!(s.notices(DAY).is_empty());
        assert_eq!(s.reminders.len(), 1);
        assert_eq!(s.reminders[0].expiry, None);
        s.track("corp.test", "user", Expiry::At(32 * DAY));
        assert!(s.notices(2 * DAY).is_empty());
        assert_eq!(s.notices(25 * DAY).len(), 1);
    }

    #[test]
    fn fallback_and_portable_files_follow_directory_availability() {
        let root = std::env::temp_dir().join(format!("adcp-files-{}", std::process::id()));
        let portable = root.join("bin").join("ad_cp.login.dat");
        let local = root.join("local").join("login.dat");
        let file = ClientFile {
            portable: portable.clone(),
            local: Some(local.clone()),
        };
        assert!(file.read().unwrap().is_none());
        file.save(b"local").unwrap();
        assert_eq!(file.read().unwrap().unwrap(), b"local");
        assert!(!portable.exists());
        fs::create_dir(portable.parent().unwrap()).unwrap();
        file.save(b"portable").unwrap();
        assert!(!local.exists());
        assert_eq!(file.read().unwrap().unwrap(), b"portable");
        let temp = portable.with_extension(format!("{}.tmp", std::process::id()));
        fs::write(&temp, []).unwrap();
        file.save(b"new").unwrap();
        assert_eq!(fs::read(&portable).unwrap(), b"portable");
        assert_eq!(file.read().unwrap().unwrap(), b"new");
        file.clear().unwrap();
        assert!(file.read().unwrap().is_none());
        assert!(!portable.exists() && !local.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn read_only_portable_login_is_suppressed_after_logout() {
        let root = std::env::temp_dir().join(format!("adcp-readonly-{}", std::process::id()));
        let portable = root.join("ad_cp.login.dat");
        fs::create_dir_all(&portable).unwrap();
        let file = ClientFile {
            portable,
            local: Some(root.join("local").join("login.dat")),
        };
        assert!(file.clear().is_err());
        assert!(file.read().unwrap().unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn portable_domains_are_separate_from_local_preferences() {
        let dir = std::env::temp_dir().join(format!("adcp-list-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("domains.json");
        let file = ClientFile {
            portable: path.clone(),
            local: None,
        };
        let mut items = vec![Domain::manual("corp.example").unwrap()];
        file.save_json(&items).unwrap();
        items.push(Domain::manual("second.example").unwrap());
        file.save_json(&items).unwrap();
        let saved: Vec<Domain> = file.load_json().unwrap();
        assert_eq!(saved[1].dns, "second.example");
        assert!(!fs::read_to_string(&path).unwrap().contains("reminders"));
        file.clear().unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
