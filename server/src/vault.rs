use crate::model::{Record, Result};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, params};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use zeroize::Zeroizing;

const IO_ERROR: &str = "本机存储失败，请检查数据卷权限及剩余空间";
const KEY_ERROR: &str = "数据无法解密，请检查主密钥与数据库是否匹配";

pub fn random(bytes: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| "无法获取系统随机数")
}

pub fn token() -> Result<String> {
    let mut value = [0; 32];
    random(&mut value)?;
    Ok(value.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| IO_ERROR)?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|_| IO_ERROR)
}

pub struct Store {
    db: Mutex<Connection>,
    key: aead::LessSafeKey,
    _lock: File,
}

impl Store {
    pub fn open(dir: &Path, keys: &Path) -> Result<Self> {
        let lock = File::create(dir.join("server.lock")).map_err(|_| IO_ERROR)?;
        lock.try_lock().map_err(|_| "数据卷已被其他实例占用")?;
        let path = dir.join("accounts.db");
        let keyfile = keys.join("master.key");
        if !keyfile.exists() {
            if path.exists() {
                return Err(KEY_ERROR);
            }
            let mut key = Zeroizing::new([0; 32]);
            random(&mut key[..])?;
            create(&keyfile, &key[..])?;
        }
        let secret = Zeroizing::new(std::fs::read(keyfile).map_err(|_| KEY_ERROR)?);
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &secret).map_err(|_| KEY_ERROR)?,
        );
        let db = Connection::open(path).map_err(|_| IO_ERROR)?;
        db.execute_batch("PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, revision INTEGER NOT NULL, body BLOB NOT NULL, run_at INTEGER);").map_err(|_|IO_ERROR)?;
        let store = Self {
            db: Mutex::new(db),
            key,
            _lock: lock,
        };
        store.all()?;
        Ok(store)
    }

    fn decode(&self, id: &str, revision: i64, data: Vec<u8>) -> Result<Record> {
        let nonce = data
            .get(..12)
            .ok_or(KEY_ERROR)?
            .try_into()
            .map_err(|_| KEY_ERROR)?;
        let mut data = Zeroizing::new(data);
        let bytes = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(format!("{id}:{revision}").as_bytes()),
                &mut data[12..],
            )
            .map_err(|_| KEY_ERROR)?;
        serde_json::from_slice(bytes).map_err(|_| KEY_ERROR)
    }

    pub fn all(&self) -> Result<Vec<Record>> {
        let db = self.db.lock().map_err(|_| IO_ERROR)?;
        let mut stmt = db
            .prepare("SELECT id,revision,body FROM accounts ORDER BY rowid")
            .map_err(|_| IO_ERROR)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(|_| IO_ERROR)?;
        rows.map(|r| {
            let (id, revision, body) = r.map_err(|_| IO_ERROR)?;
            self.decode(&id, revision, body)
        })
        .collect()
    }

    pub fn due(&self, now: i64) -> Result<Vec<String>> {
        let db = self.db.lock().map_err(|_| IO_ERROR)?;
        let mut stmt = db
            .prepare("SELECT id FROM accounts WHERE run_at<=?1 ORDER BY run_at")
            .map_err(|_| IO_ERROR)?;
        stmt.query_map([now], |r| r.get(0))
            .map_err(|_| IO_ERROR)?
            .collect::<rusqlite::Result<_>>()
            .map_err(|_| IO_ERROR)
    }

    pub fn get(&self, id: &str) -> Result<Record> {
        let (rev, bytes) = self
            .db
            .lock()
            .map_err(|_| IO_ERROR)?
            .query_row(
                "SELECT revision,body FROM accounts WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| "找不到该账户")?;
        self.decode(id, rev, bytes)
    }

    pub fn save(&self, record: &mut Record) -> Result<()> {
        let next = (record.plan.enabled && !record.pending() && !record.report.needs_password)
            .then_some(record.report.next);
        let old = record.revision;
        record.revision += 1;
        let mut nonce = [0; 12];
        random(&mut nonce)?;
        let mut body = Zeroizing::new(serde_json::to_vec(record).map_err(|_| IO_ERROR)?);
        self.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(format!("{}:{}", record.id, record.revision).as_bytes()),
                &mut *body,
            )
            .map_err(|_| KEY_ERROR)?;
        let encoded = [&nonce[..], &body[..]].concat();
        let db = self.db.lock().map_err(|_| IO_ERROR)?;
        let changed = if old == 0 {
            db.execute(
                "INSERT INTO accounts(id,revision,body,run_at) VALUES(?1,?2,?3,?4)",
                params![record.id, record.revision, encoded, next],
            )
        } else {
            db.execute(
                "UPDATE accounts SET revision=?2,body=?3,run_at=?5 WHERE id=?1 AND revision=?4",
                params![record.id, record.revision, encoded, old, next],
            )
        }
        .map_err(|_| IO_ERROR)?;
        if changed != 1 {
            return Err("状态已变化，请刷新后重试");
        }
        Ok(())
    }

    pub fn delete(&self, record: &Record) -> Result<()> {
        let changed = self
            .db
            .lock()
            .map_err(|_| IO_ERROR)?
            .execute(
                "DELETE FROM accounts WHERE id=?1 AND revision=?2",
                params![record.id, record.revision],
            )
            .map_err(|_| IO_ERROR)?;
        if changed != 1 {
            return Err("账户已变化，请刷新");
        }
        Ok(())
    }
}
