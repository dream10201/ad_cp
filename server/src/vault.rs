use crate::{
    config::{Config, Runtime},
    model::{Record, Result},
};
use ring::{
    aead, hkdf,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OpenFlags};
use rustix::{
    fs::{self as unix, CWD, Mode, OFlags, RenameFlags},
    process::geteuid,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

const IO_ERROR: &str = "本机存储失败，请检查数据卷权限及剩余空间";
const KEY_ERROR: &str = "数据无法解密，请检查主密钥和数据文件是否匹配";
const PRIVATE_DIR: &str = "密钥目录须由服务用户拥有，权限设为 0700，且与数据目录相互独立";
const PRIVATE_KEY: &str = "master.key 须为服务用户独占的普通文件，权限应为 0600 或 0400";
const SINGLE_VOLUME: &str = "检测到单卷数据或未完成的密钥迁移，请停服并执行 migrate-key";
const CONFIG: &str = "ad_cp/server/config/v1";
const ACCOUNTS: &str = "ad_cp/server/accounts/v1";

pub fn random(bytes: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| "无法获取系统随机数")
}

pub fn token() -> Result<String> {
    let mut value = Zeroizing::new([0; 32]);
    random(&mut value[..])?;
    Ok(value.iter().map(|b| format!("{b:02x}")).collect())
}

fn check_dirs(dir: &Path, keys: &Path) -> Result<()> {
    let data = dir.canonicalize().map_err(|_| IO_ERROR)?;
    let private = keys.canonicalize().map_err(|_| PRIVATE_DIR)?;
    let a = fs::metadata(&data).map_err(|_| IO_ERROR)?;
    let b = fs::symlink_metadata(keys).map_err(|_| PRIVATE_DIR)?;
    if !b.is_dir()
        || b.uid() != geteuid().as_raw()
        || b.mode() & 0o077 != 0
        || private.starts_with(&data)
        || data.starts_with(&private)
        || (a.dev(), a.ino()) == (b.dev(), b.ino())
    {
        return Err(PRIVATE_DIR);
    }
    Ok(())
}

fn lock_store(dir: &Path, keys: &Path) -> Result<File> {
    for path in [dir, keys] {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|_| IO_ERROR)?;
    }
    check_dirs(dir, keys)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join("server.lock"))
        .map_err(|_| IO_ERROR)?;
    lock.try_lock().map_err(|_| "数据卷已被其他实例占用")?;
    Ok(lock)
}

fn master(keys: &Path) -> Result<Zeroizing<[u8; 32]>> {
    read_key(&keys.join("master.key"))
}

fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut file = File::from(unix::open(path, flags, Mode::empty()).map_err(|_| PRIVATE_KEY)?);
    let meta = file.metadata().map_err(|_| PRIVATE_KEY)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != geteuid().as_raw()
        || !matches!(meta.mode() & 0o7777, 0o600 | 0o400)
    {
        return Err(PRIVATE_KEY);
    }
    if meta.len() != 32 {
        return Err(KEY_ERROR);
    }
    let mut bytes = Zeroizing::new([0; 32]);
    file.read_exact(&mut bytes[..]).map_err(|_| KEY_ERROR)?;
    Ok(bytes)
}

fn new_master() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    random(&mut bytes[..])?;
    Ok(bytes)
}

struct Cipher(aead::LessSafeKey);

impl Cipher {
    fn derive(master: &[u8], purpose: &str) -> Result<Self> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(master);
        let info = [purpose.as_bytes()];
        let key = prk
            .expand(&info, &aead::AES_256_GCM)
            .map_err(|_| KEY_ERROR)?;
        Ok(Self(aead::LessSafeKey::new(key.into())))
    }

    fn seal(&self, context: &str, value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
        let mut nonce = [0; aead::NONCE_LEN];
        random(&mut nonce)?;
        let mut data = Zeroizing::new(nonce.to_vec());
        serde_json::to_writer(&mut *data, value).map_err(|_| IO_ERROR)?;
        let tag = self
            .0
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(context.as_bytes()),
                &mut data[aead::NONCE_LEN..],
            )
            .map_err(|_| KEY_ERROR)?;
        data.extend_from_slice(tag.as_ref());
        Ok(data)
    }

    fn open<T: DeserializeOwned>(&self, context: &str, data: Vec<u8>) -> Result<T> {
        let mut data = Zeroizing::new(data);
        let (nonce, body) = data
            .split_at_mut_checked(aead::NONCE_LEN)
            .ok_or(KEY_ERROR)?;
        let bytes = self
            .0
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| KEY_ERROR)?,
                aead::Aad::from(context.as_bytes()),
                body,
            )
            .map_err(|_| KEY_ERROR)?;
        serde_json::from_slice(bytes).map_err(|_| KEY_ERROR)
    }

    fn read<T: DeserializeOwned>(&self, dir: &Path, name: &str) -> Result<T> {
        self.open(name, fs::read(dir.join(name)).map_err(|_| IO_ERROR)?)
    }

    fn write(&self, dir: &Path, name: &str, value: &impl Serialize) -> Result<()> {
        let data = self.seal(name, value)?;
        let file = stage(dir, &data)?;
        file.persist(dir.join(name)).map_err(|_| IO_ERROR)?;
        Ok(())
    }
}

fn stage(dir: &Path, data: &[u8]) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(dir).map_err(|_| IO_ERROR)?;
    file.write_all(data)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| IO_ERROR)?;
    Ok(file)
}

fn sync(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| IO_ERROR)
}

fn check_layout(dir: &Path, keys: &Path) -> Result<()> {
    if dir.join("master.key").try_exists().map_err(|_| IO_ERROR)?
        || keys
            .join("master.next")
            .try_exists()
            .map_err(|_| IO_ERROR)?
    {
        return Err(SINGLE_VOLUME);
    }
    Ok(())
}

pub fn read_config(dir: &Path, keys: &Path) -> Result<Config> {
    check_dirs(dir, keys)?;
    check_layout(dir, keys)?;
    Cipher::derive(&*master(keys)?, CONFIG)?.read(&dir.join("vault"), "config.enc")
}

struct Account {
    number: u64,
    record: Arc<Record>,
}

fn load_accounts(dir: &Path, key: &Cipher) -> Result<Vec<Account>> {
    let mut accounts = Vec::new();
    for item in fs::read_dir(dir).map_err(|_| IO_ERROR)? {
        let path = item.map_err(|_| IO_ERROR)?.path();
        if path.extension().is_none_or(|ext| ext != "enc") || path.ends_with("config.enc") {
            continue;
        }
        let name = path.file_name().and_then(|s| s.to_str()).ok_or(IO_ERROR)?;
        let number = name
            .trim_end_matches(".enc")
            .parse()
            .map_err(|_| IO_ERROR)?;
        let record = key.read(dir, name)?;
        accounts.push(Account {
            number,
            record: Arc::new(record),
        });
    }
    accounts.sort_unstable_by_key(|a| a.number);
    Ok(accounts)
}

fn legacy(
    path: &Path,
    secret: &[u8],
    config_key: &Cipher,
) -> Result<(Option<Config>, Vec<Account>)> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| IO_ERROR)?;
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|_| IO_ERROR)?;
    let (config, key) = match version {
        0 => (
            None,
            Cipher(aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, secret).map_err(|_| KEY_ERROR)?,
            )),
        ),
        1 => {
            let body = db
                .query_row("SELECT body FROM config WHERE id=1", [], |r| r.get(0))
                .map_err(|_| KEY_ERROR)?;
            (
                Some(config_key.open(CONFIG, body)?),
                Cipher::derive(secret, ACCOUNTS)?,
            )
        }
        _ => return Err("不支持的数据库版本"),
    };
    let mut stmt = db
        .prepare("SELECT id,revision,body FROM accounts ORDER BY rowid")
        .map_err(|_| IO_ERROR)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get(2)?))
        })
        .map_err(|_| IO_ERROR)?;
    let mut accounts = Vec::new();
    for row in rows {
        let (id, revision, body) = row.map_err(|_| IO_ERROR)?;
        let record: Record = key.open(&format!("{id}:{revision}"), body)?;
        if record.id != id || record.revision != revision {
            return Err(KEY_ERROR);
        }
        accounts.push(Account {
            number: accounts.len() as u64 + 1,
            record: Arc::new(record),
        });
    }
    Ok((config, accounts))
}

fn stage_vault(
    dir: &Path,
    config_key: &Cipher,
    key: &Cipher,
    config: &Config,
    accounts: &[Account],
) -> Result<tempfile::TempDir> {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)
        .map_err(|_| IO_ERROR)?;
    config_key.write(tmp.path(), "config.enc", config)?;
    for account in accounts {
        key.write(
            tmp.path(),
            &format!("{}.enc", account.number),
            &*account.record,
        )?;
    }
    sync(tmp.path())?;
    Ok(tmp)
}

pub fn migrate_key(dir: &Path, keys: &Path) -> Result<()> {
    let _lock = lock_store(dir, keys)?;
    let vault = dir.join("vault");
    let pending = keys.join("master.next");
    let target = keys.join("master.key");
    let source = dir.join("master.key");
    let resuming = pending.try_exists().map_err(|_| IO_ERROR)?;
    let fresh = if resuming {
        read_key(&pending)?
    } else {
        new_master()?
    };
    let config_key = Cipher::derive(&*fresh, CONFIG)?;
    let key = Cipher::derive(&*fresh, ACCOUNTS)?;
    if resuming && config_key.read::<Config>(&vault, "config.enc").is_ok() {
        load_accounts(&vault, &key)?;
    } else {
        let old = master(dir)?;
        if target.try_exists().map_err(|_| KEY_ERROR)? && *master(keys)? != *old {
            return Err("密钥卷已有其他主密钥，请核对挂载");
        }
        let config = Cipher::derive(&*old, CONFIG)?.read(&vault, "config.enc")?;
        let accounts = load_accounts(&vault, &Cipher::derive(&*old, ACCOUNTS)?)?;
        if fs::read_dir(&vault).map_err(|_| IO_ERROR)?.count() != accounts.len() + 1 {
            return Err("vault 存在额外文件，请核对后再迁移");
        }
        let tmp = stage_vault(dir, &config_key, &key, &config, &accounts)?;
        if !resuming {
            stage(keys, &*fresh)?
                .persist_noclobber(&pending)
                .map_err(|_| IO_ERROR)?;
            sync(keys)?;
        }
        unix::renameat_with(CWD, tmp.path(), CWD, &vault, RenameFlags::EXCHANGE)
            .map_err(|_| "无法原子交换配置目录，请检查文件系统支持并保留原数据卷")?;
        sync(dir)?;
        tmp.close().map_err(|_| IO_ERROR)?;
    }
    if source.try_exists().map_err(|_| IO_ERROR)? {
        fs::remove_file(source).map_err(|_| IO_ERROR)?;
        sync(dir)?;
    }
    fs::rename(pending, target).map_err(|_| IO_ERROR)?;
    sync(keys)
}

pub struct Store {
    accounts: Mutex<Vec<Account>>,
    dir: PathBuf,
    key: Cipher,
    config_key: Cipher,
    _lock: File,
}

impl Store {
    pub async fn open(dir: &Path, keys: &Path) -> Result<(Self, Runtime)> {
        let lock = lock_store(dir, keys)?;
        check_layout(dir, keys)?;
        let vault = dir.join("vault");
        let db = dir.join("accounts.db");
        let existing = vault.try_exists().map_err(|_| IO_ERROR)?;
        let migrate = db.try_exists().map_err(|_| IO_ERROR)?;
        if existing && migrate {
            return Err("同时发现新旧数据，请核对 vault 和 accounts.db 后移出旧数据库");
        }
        let keyfile = keys.join("master.key");
        let has_key = keyfile.try_exists().map_err(|_| KEY_ERROR)?;
        let secret = if has_key {
            master(keys)?
        } else if existing || migrate {
            return Err("缺少 master.key，请恢复原密钥卷");
        } else {
            new_master()?
        };
        let config_key = Cipher::derive(&*secret, CONFIG)?;
        let key = Cipher::derive(&*secret, ACCOUNTS)?;
        let (saved, accounts) = if existing {
            (
                Some(config_key.read(&vault, "config.enc")?),
                load_accounts(&vault, &key)?,
            )
        } else if migrate {
            legacy(&db, &*secret, &config_key)?
        } else {
            (None, Vec::new())
        };
        let (config, imports) = Config::import(keys, saved)?;
        let runtime = config.runtime().await?;
        if !has_key {
            stage(keys, &*secret)?
                .persist_noclobber(keyfile)
                .map_err(|_| IO_ERROR)?;
            sync(keys)?;
        }
        if !existing {
            let tmp = stage_vault(dir, &config_key, &key, &config, &accounts)?;
            fs::rename(tmp.path(), &vault).map_err(|_| IO_ERROR)?;
            sync(dir)?;
            if migrate {
                fs::remove_file(db).map_err(|_| IO_ERROR)?;
                sync(dir)?;
            }
        } else if !imports.is_empty() {
            config_key.write(&vault, "config.enc", &config)?;
            sync(&vault)?;
        }
        imports.remove()?;
        Ok((
            Self {
                accounts: Mutex::new(accounts),
                dir: vault,
                key,
                config_key,
                _lock: lock,
            },
            runtime,
        ))
    }

    pub fn set_admin(&self, admin: &str, on_commit: impl FnOnce()) -> Result<()> {
        Config::validate_admin(admin)?;
        let mut config: Config = self.config_key.read(&self.dir, "config.enc")?;
        config.admin.zeroize();
        config.admin.push_str(admin);
        self.config_key.write(&self.dir, "config.enc", &config)?;
        on_commit();
        sync(&self.dir).map_err(|_| "新管理口令已生效，但目录同步失败，请检查存储并重新登录")
    }

    pub fn all(&self) -> Result<Vec<Arc<Record>>> {
        Ok(self
            .accounts
            .lock()
            .map_err(|_| IO_ERROR)?
            .iter()
            .map(|a| a.record.clone())
            .collect())
    }

    pub fn due(&self, now: i64) -> Result<Vec<String>> {
        let accounts = self.accounts.lock().map_err(|_| IO_ERROR)?;
        let mut due: Vec<_> = accounts
            .iter()
            .map(|a| &a.record)
            .filter(|r| {
                r.wifi_due(now)
                    || (r.plan.enabled
                        && !r.pending()
                        && !r.report.needs_password
                        && r.report.next <= now)
            })
            .collect();
        due.sort_by_key(|r| r.report.next);
        Ok(due.into_iter().map(|r| r.id.clone()).collect())
    }

    pub fn get(&self, id: &str) -> Result<Record> {
        self.accounts
            .lock()
            .map_err(|_| IO_ERROR)?
            .iter()
            .find(|a| a.record.id == id)
            .map(|a| (*a.record).clone())
            .ok_or("找不到该账户")
    }

    pub fn save(&self, record: &mut Record) -> Result<()> {
        let mut accounts = self.accounts.lock().map_err(|_| IO_ERROR)?;
        if let Some(target) = &record.wifi
            && accounts.iter().any(|a| {
                a.record.id != record.id
                    && a.record
                        .wifi
                        .as_ref()
                        .is_some_and(|w| w.uuid == target.uuid)
            })
        {
            return Err("该 Wi-Fi 已绑定其他账户，请先解除绑定");
        }
        let index = accounts.iter().position(|a| a.record.id == record.id);
        let number = match index {
            Some(i) if accounts[i].record.revision == record.revision => accounts[i].number,
            None if record.revision == 0 => accounts
                .last()
                .map_or(0, |a| a.number)
                .checked_add(1)
                .ok_or(IO_ERROR)?,
            _ => return Err("状态已变化，请刷新后重试"),
        };
        let mut next = record.clone();
        next.revision = next.revision.checked_add(1).ok_or(IO_ERROR)?;
        self.key.write(&self.dir, &format!("{number}.enc"), &next)?;
        record.revision = next.revision;
        let account = Account {
            number,
            record: Arc::new(next),
        };
        match index {
            Some(i) => accounts[i] = account,
            None => accounts.push(account),
        }
        sync(&self.dir)
    }

    pub fn delete(&self, record: &Record) -> Result<()> {
        let mut accounts = self.accounts.lock().map_err(|_| IO_ERROR)?;
        let index = accounts
            .iter()
            .position(|a| a.record.id == record.id && a.record.revision == record.revision)
            .ok_or("账户已变化，请刷新")?;
        fs::remove_file(self.dir.join(format!("{}.enc", accounts[index].number)))
            .map_err(|_| IO_ERROR)?;
        accounts.remove(index);
        sync(&self.dir)
    }
}
