use crate::account::{Entry, Policy};
use crate::model::{Edit, Mode, Plan, Protocol, QueueEntry, Record};
use crate::vault::Store;
use std::{fs, os::unix::fs::PermissionsExt};
use tempfile::TempDir;

fn tempdir() -> std::io::Result<TempDir> {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
}

fn edit() -> Edit {
    Edit {
        plan: Plan {
            domain: "corp.example".into(),
            host: "dc01.corp.example".into(),
            user: "alice".into(),
            mode: Mode::Queue,
            protocol: Protocol::Ldaps,
            enabled: true,
            days: 3,
            interval: 6,
            time: "09:00".into(),
        },
        revision: 0,
        current: Some("current-test-only".into()),
        queue: Some(vec![
            QueueEntry::New("First-Sample-123".into()),
            QueueEntry::New("Second-Sample-123".into()),
        ]),
        append: false,
        webhook: None,
    }
}

const DAY: i64 = 86400;
const END: i64 = 1_900_000_000;

fn info() -> Entry {
    let mut entry = Entry::default();
    for (name, t) in [
        ("pwdLastSet", END - 90 * DAY),
        ("msDS-UserPasswordExpiryTimeComputed", END),
    ] {
        entry
            .0
            .insert(name, vec![((t + 11644473600) * 10_000_000).to_string()]);
    }
    entry
}

#[test]
fn reaches_the_daily_window_even_with_a_long_poll_interval() {
    let mut r = Record::edit(None, edit()).unwrap();
    let due = r.plan.scheduled(END).unwrap();
    let p = Policy::default();
    assert!(!r.inspect(&info(), &p, due - 30, false).unwrap());
    assert_eq!(r.report.next, due);
    assert!(r.inspect(&info(), &p, due, false).unwrap());
    assert!(r.inspect(&info(), &p, due - 60, true).unwrap());
    assert!(r.inspect(&info(), &p, END, false).is_err());
}

#[tokio::test]
async fn uncertain_write_survives_restart_and_blocks_other_actions() {
    let temp = tempdir().unwrap();
    let data = temp.path().join("data");
    let keys = temp.path().join("keys");
    let (store, _) = Store::open(&data, &keys).await.unwrap();
    assert!(Store::open(&data, &keys).await.is_err());
    let mut r = Record::edit(None, edit()).unwrap();
    store.save(&mut r).unwrap();
    assert_eq!(store.due(END).unwrap(), [r.id.clone()]);
    let mut stale = store.get(&r.id).unwrap();
    r.prepare(&info(), &Policy::default()).unwrap();
    store.save(&mut r).unwrap();
    assert!(store.save(&mut stale).is_err());
    drop(store);
    let (store, _) = Store::open(&data, &keys).await.unwrap();
    assert!(store.due(END).unwrap().is_empty());
    let mut loaded = store.get(&r.id).unwrap();
    assert!(loaded.pending());
    assert_eq!(loaded.secrets.queue.len(), 2);
    assert!(loaded.prepare(&info(), &Policy::default()).is_err());
    let view = serde_json::to_string(&loaded.view()).unwrap();
    let raw = fs::read(data.join("vault/1.enc")).unwrap();
    for value in ["current-test-only", "First-Sample-123", "Second-Sample-123"] {
        assert!(!view.contains(value));
        assert!(!raw.windows(value.len()).any(|w| w == value.as_bytes()));
    }
    let mut e = edit();
    e.revision = loaded.revision;
    assert!(Record::edit(Some(loaded), e).is_err());
    drop(store);
    fs::write(keys.join("master.key"), [0; 32]).unwrap();
    assert!(Store::open(&data, &keys).await.is_err());
    fs::remove_file(keys.join("master.key")).unwrap();
    assert!(Store::open(&data, &keys).await.is_err());
}

#[test]
fn successful_change_consumes_once_and_rejects_stale_expiry() {
    let mut r = Record::edit(None, edit()).unwrap();
    let p = Policy::default();
    assert!(r.inspect(&info(), &p, END - 1, false).unwrap());
    r.prepare(&info(), &p).unwrap();
    assert_eq!(r.secrets.current, "current-test-only");
    r.applied(END - 1);
    assert_eq!(r.secrets.current, "First-Sample-123");
    assert_eq!(r.secrets.queue.len(), 1);
    assert!(r.inspect(&info(), &p, END - 1, false).is_err());
    r.prepare(&info(), &p).unwrap();
    r.applied(END + 1);
    assert!(!r.plan.enabled);
    assert!(!r.pending());
}

#[test]
fn switching_to_sasl_preserves_the_account_and_password_queue() {
    for previous in [Protocol::Ldaps, Protocol::Kerberos] {
        let mut original = edit();
        original.plan.protocol = previous;
        let saved = Record::edit(None, original).unwrap();
        let mut update = edit();
        update.plan.protocol = serde_json::from_str(r#""sasl""#).unwrap();
        update.current = None;
        update.queue = None;
        let updated = Record::edit(Some(saved.clone()), update).unwrap();
        assert!(updated.plan.protocol == Protocol::Sasl);
        assert_eq!(updated.id, saved.id);
        assert_eq!(updated.secrets.current, saved.secrets.current);
        assert_eq!(updated.secrets.queue, saved.secrets.queue);
    }
}

#[test]
fn editing_saved_passwords_preserves_order_and_rejects_stale_references() {
    let mut r = Record::edit(None, edit()).unwrap();
    r.revision = 2;
    let update = |revision, queue| Edit {
        current: None,
        revision,
        queue: Some(serde_json::from_str(queue).unwrap()),
        ..edit()
    };
    for (revision, queue) in [(1, "[0]"), (2, "[2]"), (2, "[1,1]"), (2, "[]")] {
        assert!(Record::edit(Some(r.clone()), update(revision, queue)).is_err());
    }
    let saved = Record::edit(Some(r.clone()), update(2, "[0,1]")).unwrap();
    assert_eq!(saved.secrets.queue, r.secrets.queue);
    let edited = Record::edit(Some(saved), update(2, r#"["first",1,"last"]"#)).unwrap();
    assert_eq!(edited.secrets.queue, ["first", "Second-Sample-123", "last"]);
    let mut clear = update(2, "[]");
    clear.plan.enabled = false;
    assert!(
        Record::edit(Some(edited), clear)
            .unwrap()
            .secrets
            .queue
            .is_empty()
    );
}

#[test]
fn invalid_plans_and_credential_redirects_are_rejected() {
    let mut e = edit();
    e.plan.host = "unrelated.example".into();
    assert!(Record::edit(None, e).is_err());
    let mut e = edit();
    e.queue = Some(vec![QueueEntry::New("current-test-only".into())]);
    assert!(Record::edit(None, e).is_err());
    let r = Record::edit(None, edit()).unwrap();
    let mut e = edit();
    e.plan.host = "other.corp.example".into();
    e.current = None;
    assert!(Record::edit(Some(r), e).is_err());
}

#[test]
fn no_rotation_for_unreadable_or_permanent_passwords() {
    let mut r = Record::edit(None, edit()).unwrap();
    let mut me = Entry::default();
    assert!(r.inspect(&me, &Policy::default(), END, false).is_err());
    me.0.insert("userAccountControl", vec!["65536".into()]);
    assert!(!r.inspect(&me, &Policy::default(), END, false).unwrap());
    me.0.insert("userAccountControl", vec!["2".into()]);
    assert!(r.inspect(&me, &Policy::default(), END, true).is_err());
}

#[test]
fn random_and_queue_follow_known_rules() {
    let mut r = Record::edit(None, edit()).unwrap();
    let p = Policy {
        length: Some(33),
        complexity: Some(true),
        ..Default::default()
    };
    assert!(r.prepare(&info(), &p).is_err());
    assert!(!r.pending());
    r.plan.mode = Mode::Random;
    r.prepare(&info(), &p).unwrap();
    assert_eq!(r.secrets.pending.len(), 33);
    r.applied(END);
    assert_eq!(r.secrets.queue.len(), 2);
}

#[test]
fn minimum_age_and_short_validity_cannot_create_a_loop() {
    let mut r = Record::edit(None, edit()).unwrap();
    let policy = Policy {
        min_age: Some(89 * DAY),
        ..Default::default()
    };
    assert!(!r.inspect(&info(), &policy, END - 2 * DAY, false).unwrap());
    assert_eq!(r.report.next, END - DAY);
    r.plan.days = 90;
    let mut me = info();
    me.0.insert(
        "pwdLastSet",
        vec![((END - 10 * DAY + 11644473600) * 10_000_000).to_string()],
    );
    assert!(r.inspect(&me, &policy, END - DAY, false).is_err());
}

#[tokio::test]
async fn only_the_master_key_remains_after_import() {
    use crate::vault::{read_config, token};

    let data = tempdir().unwrap();
    let keys = tempdir().unwrap();
    let (dir, keys) = (data.path(), keys.path());
    let admin = token().unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = pair.cert.pem();
    let key = pair.signing_key.serialize_pem();
    let ca = rcgen::generate_simple_self_signed(vec!["ca.example".into()])
        .unwrap()
        .cert
        .pem();
    fs::write(keys.join("admin.token"), format!("{admin}\n")).unwrap();
    fs::write(keys.join("web.crt"), &cert).unwrap();
    fs::write(keys.join("web.key"), &key).unwrap();
    fs::write(keys.join("domain-ca.pem"), &ca).unwrap();
    let (store, runtime) = Store::open(dir, keys).await.unwrap();
    assert_eq!(&*runtime.admin, &admin);
    assert_eq!(fs::read_dir(keys).unwrap().count(), 1);
    let meta = fs::metadata(keys.join("master.key")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.len(), 32);
    let file = dir.join("vault/config.enc");
    let raw = fs::read(&file).unwrap();
    for value in [&admin, &cert, &key, &ca] {
        for line in value.lines().filter(|s| s.len() >= 16) {
            assert!(!raw.windows(line.len()).any(|v| v == line.as_bytes()));
        }
    }
    let saved = read_config(dir, keys).unwrap();
    assert_eq!(saved.cert, cert);
    assert_eq!(saved.admin, admin);
    assert!(serde_json::to_value(&saved).unwrap()["ca"] == ca);
    drop(store);
    let (_store, runtime) = Store::open(dir, keys).await.unwrap();
    assert_eq!(&*runtime.admin, &admin);
    assert_eq!(fs::read(file).unwrap(), raw);
}

#[tokio::test]
async fn invalid_import_preserves_both_existing_config_and_sources() {
    let data = tempdir().unwrap();
    let keys = tempdir().unwrap();
    let (dir, keys) = (data.path(), keys.path());
    let (store, runtime) = Store::open(dir, keys).await.unwrap();
    drop(store);
    let new = crate::vault::token().unwrap();
    let admin = keys.join("admin.token");
    let key = keys.join("web.key");
    fs::write(&admin, &new).unwrap();
    fs::write(&key, "invalid").unwrap();
    assert!(Store::open(dir, keys).await.is_err());
    assert_eq!(fs::read_to_string(&admin).unwrap(), new);
    assert!(key.exists());
    assert_eq!(
        crate::vault::read_config(dir, keys).unwrap().admin,
        *runtime.admin
    );
    fs::remove_file(key).unwrap();
    let (_store, runtime) = Store::open(dir, keys).await.unwrap();
    assert!(!admin.exists());
    assert_eq!(*runtime.admin, new);
}

#[tokio::test]
async fn missing_or_tampered_config_cannot_be_replaced_by_plaintext() {
    let data = tempdir().unwrap();
    let keys = tempdir().unwrap();
    let (dir, keys) = (data.path(), keys.path());
    drop(Store::open(dir, keys).await.unwrap());
    let master = keys.join("master.key");
    let original = fs::read(&master).unwrap();
    fs::write(&master, [1; 32]).unwrap();
    assert!(Store::open(dir, keys).await.is_err());
    fs::write(master, original).unwrap();
    let token = keys.join("admin.token");
    fs::write(&token, crate::vault::token().unwrap()).unwrap();
    let file = dir.join("vault/config.enc");
    let mut body = fs::read(&file).unwrap();
    *body.last_mut().unwrap() ^= 1;
    fs::write(&file, &body).unwrap();
    assert!(Store::open(dir, keys).await.is_err());
    assert!(crate::vault::read_config(dir, keys).is_err());
    fs::remove_file(file).unwrap();
    assert!(Store::open(dir, keys).await.is_err());
    assert!(token.exists());
}

#[tokio::test]
async fn legacy_migration_is_atomic_and_rebuilds_schedule_from_authenticated_records() {
    use ring::aead;
    use rusqlite::{Connection, params};

    let data = tempdir().unwrap();
    let keys = tempdir().unwrap();
    let (dir, keys) = (data.path(), keys.path());
    let mut master = [0; 32];
    crate::vault::random(&mut master).unwrap();
    fs::write(keys.join("master.key"), master).unwrap();
    fs::set_permissions(keys.join("master.key"), fs::Permissions::from_mode(0o600)).unwrap();
    let token = keys.join("admin.token");
    fs::write(&token, crate::vault::token().unwrap()).unwrap();
    let mut r = Record::edit(None, edit()).unwrap();
    r.revision = 7;
    r.report.next = END;
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &master).unwrap());
    let mut body = serde_json::to_vec(&r).unwrap();
    let nonce = [0; 12];
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(format!("{}:{}", r.id, r.revision).as_bytes()),
        &mut body,
    )
    .unwrap();
    let old = [&nonce[..], &body].concat();
    let db = Connection::open(dir.join("accounts.db")).unwrap();
    db.execute_batch("CREATE TABLE accounts(id TEXT PRIMARY KEY, revision INTEGER NOT NULL, body BLOB NOT NULL, run_at INTEGER);").unwrap();
    db.execute(
        "INSERT INTO accounts VALUES(?1,?2,?3,0)",
        params![r.id, r.revision, old],
    )
    .unwrap();
    db.execute("INSERT INTO accounts VALUES('broken',1,x'00',NULL)", [])
        .unwrap();
    drop(db);
    assert!(Store::open(dir, keys).await.is_err());
    let db = Connection::open(dir.join("accounts.db")).unwrap();
    assert!(!dir.join("vault").exists());
    assert!(token.exists());
    db.execute("DELETE FROM accounts WHERE id='broken'", [])
        .unwrap();
    drop(db);
    let (store, _) = Store::open(dir, keys).await.unwrap();
    assert!(!token.exists());
    assert!(!dir.join("accounts.db").exists());
    let migrated = fs::read(dir.join("vault/1.enc")).unwrap();
    assert_ne!(old, migrated);
    assert!(store.due(END - 1).unwrap().is_empty());
    assert_eq!(store.due(END).unwrap(), [r.id.clone()]);
    drop(store);
    let (store, _) = Store::open(dir, keys).await.unwrap();
    assert_eq!(store.get(&r.id).unwrap().secrets.current, r.secrets.current);
    assert_eq!(store.due(END).unwrap(), [r.id.clone()]);
    store.delete(&r).unwrap();
    assert!(store.due(END).unwrap().is_empty());
}

#[tokio::test]
async fn reads_use_memory_and_failed_writes_preserve_the_last_commit() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let keys = tempdir().unwrap();
    let (store, runtime) = Store::open(dir, keys.path()).await.unwrap();
    let mut a = Record::edit(None, edit()).unwrap();
    let mut b = Record::edit(None, edit()).unwrap();
    store.save(&mut a).unwrap();
    store.save(&mut b).unwrap();
    let vault = dir.join("vault");
    let old = dir.join("unavailable");
    let second = fs::read(vault.join("2.enc")).unwrap();
    fs::rename(&vault, &old).unwrap();
    a.pause("test");
    assert!(store.save(&mut a).is_err());
    assert_eq!(a.revision, 1);
    assert!(store.get(&a.id).unwrap().plan.enabled);
    assert_eq!(store.all().unwrap().len(), 2);
    assert_eq!(store.due(END).unwrap(), [a.id.clone(), b.id.clone()]);
    assert!(store.delete(&b).is_err());
    fs::rename(&old, &vault).unwrap();
    store.save(&mut a).unwrap();
    assert_eq!(fs::read(vault.join("2.enc")).unwrap(), second);
    drop(store);
    let (store, restored) = Store::open(dir, keys.path()).await.unwrap();
    assert_eq!(runtime.admin, restored.admin);
    assert_eq!(store.due(END).unwrap(), [b.id.clone()]);
    assert!(!store.get(&a.id).unwrap().plan.enabled);
    drop(store);
    fs::write(vault.join("1.enc"), second).unwrap();
    assert!(Store::open(dir, keys.path()).await.is_err());
}

#[tokio::test]
async fn a_copy_of_the_data_volume_cannot_start_or_export_credentials() {
    let temp = tempdir().unwrap();
    let data = temp.path().join("data");
    let keys = temp.path().join("keys");
    let other = temp.path().join("other");
    let (store, _) = Store::open(&data, &keys).await.unwrap();
    let mut r = Record::edit(None, edit()).unwrap();
    store.save(&mut r).unwrap();
    drop(store);
    assert!(!data.join("master.key").exists());
    assert_eq!(
        fs::metadata(&keys).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(Store::open(&data, &other).await.is_err());
    assert!(!other.join("master.key").exists());
    assert!(crate::vault::read_config(&data, &other).is_err());
    drop(
        Store::open(&temp.path().join("empty"), &other)
            .await
            .unwrap(),
    );
    assert!(Store::open(&data, &other).await.is_err());
    assert!(crate::vault::read_config(&data, &other).is_err());
    assert!(Store::open(&data, &keys).await.is_ok());
}

#[tokio::test]
async fn shared_or_linked_keys_are_rejected() {
    use std::os::unix::fs::symlink;
    let temp = tempdir().unwrap();
    let data = temp.path().join("data");
    let keys = temp.path().join("keys");
    assert!(Store::open(&data, &data).await.is_err());
    assert!(Store::open(&data, &data.join("keys")).await.is_err());
    drop(Store::open(&data, &keys).await.unwrap());
    let key = keys.join("master.key");
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open(&data, &keys).await.is_err());
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(crate::vault::read_config(&data, &keys).is_err());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let link = data.join("linked");
    fs::hard_link(&key, &link).unwrap();
    assert!(Store::open(&data, &keys).await.is_err());
    fs::remove_file(&key).unwrap();
    symlink(link, &key).unwrap();
    assert!(Store::open(&data, &keys).await.is_err());
}

#[tokio::test]
async fn single_volume_upgrade_rekeys_every_file() {
    let data = tempdir().unwrap();
    let keys = tempdir().unwrap();
    let (dir, keys) = (data.path(), keys.path());
    let (store, runtime) = Store::open(dir, keys).await.unwrap();
    let mut r = Record::edit(None, edit()).unwrap();
    store.save(&mut r).unwrap();
    drop(store);
    let key = keys.join("master.key");
    let old = dir.join("master.key");
    fs::rename(&key, &old).unwrap();
    let original = fs::read(&old).unwrap();
    let file = dir.join("vault/1.enc");
    let ciphertext = fs::read(&file).unwrap();
    assert!(Store::open(dir, keys).await.is_err());
    assert!(crate::vault::read_config(dir, dir).is_err());
    fs::write(&file, b"broken").unwrap();
    assert!(crate::vault::migrate_key(dir, keys).is_err());
    assert!(!key.exists() && old.exists());
    fs::write(&file, &ciphertext).unwrap();
    crate::vault::migrate_key(dir, keys).unwrap();
    assert!(!old.exists());
    assert_ne!(original, fs::read(&key).unwrap());
    assert_ne!(ciphertext, fs::read(&file).unwrap());
    let (store, restored) = Store::open(dir, keys).await.unwrap();
    assert_eq!(restored.admin, runtime.admin);
    assert_eq!(store.get(&r.id).unwrap().secrets.current, r.secrets.current);
    drop(store);
    fs::write(key, original).unwrap();
    assert!(Store::open(dir, keys).await.is_err());
}

#[tokio::test]
async fn interrupted_key_migration_resumes_after_the_vault_swap() {
    let data = tempdir().unwrap();
    let keys = tempdir().unwrap();
    let (dir, keys) = (data.path(), keys.path());
    let (store, runtime) = Store::open(dir, keys).await.unwrap();
    drop(store);
    fs::rename(keys.join("master.key"), keys.join("master.next")).unwrap();
    assert!(Store::open(dir, keys).await.is_err());
    crate::vault::migrate_key(dir, keys).unwrap();
    let (_store, restored) = Store::open(dir, keys).await.unwrap();
    assert_eq!(restored.admin, runtime.admin);
}

#[tokio::test]
async fn wifi_binding_is_unique_and_old_records_remain_readable() {
    use crate::wifi::Binding;
    let temp = tempdir().unwrap();
    let (store, _) = Store::open(&temp.path().join("data"), &temp.path().join("keys"))
        .await
        .unwrap();
    let mut first = Record::edit(None, edit()).unwrap();
    let old = serde_json::to_value(&first).unwrap();
    assert!(old.get("wifi").is_none());
    assert!(
        serde_json::from_value::<Record>(old)
            .unwrap()
            .wifi
            .is_none()
    );
    first.wifi = Some(Binding {
        uuid: "office".into(),
        ..Binding::default()
    });
    store.save(&mut first).unwrap();
    let mut second = Record::edit(None, edit()).unwrap();
    second.plan.user = "bob".into();
    second.wifi = first.wifi.clone();
    assert!(store.save(&mut second).is_err());
    first.wifi = None;
    store.save(&mut first).unwrap();
    store.save(&mut second).unwrap();
}

#[tokio::test]
async fn wifi_retries_only_confirmed_password_even_when_rotation_is_paused() {
    use crate::{
        engine::Engine,
        wifi::{Binding, Wifi},
    };
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
        sync::Mutex,
    };

    let temp = tempdir().unwrap();
    let data = temp.path().join("data");
    let keys = temp.path().join("keys");
    let (store, _) = Store::open(&data, &keys).await.unwrap();
    let mut r = Record::edit(None, edit()).unwrap();
    r.wifi = Some(Binding {
        uuid: "office".into(),
        ..Binding::default()
    });
    r.prepare(&info(), &Policy::default()).unwrap();
    assert!(!r.wifi_due(END));
    r.applied(1);
    r.pause("已确认");
    store.save(&mut r).unwrap();
    drop(store);
    let (store, config) = Store::open(&data, &keys).await.unwrap();
    let engine = Engine {
        store,
        tls: config.tls,
        client: reqwest::Client::new(),
        gate: Arc::new(Mutex::new(())),
        wifi: Wifi {
            profiles: [("office".into(), "Test".into())].into(),
            socket: temp.path().join("test.sock"),
        },
    };
    let mut r = engine.store.get(&r.id).unwrap();
    assert_eq!(engine.store.due(1).unwrap(), [r.id.clone()]);
    engine.scheduled(&mut r).await.unwrap();
    let failed = engine.store.get(&r.id).unwrap();
    let w = failed.wifi.as_ref().unwrap();
    assert!(!w.error.is_empty());
    assert!(!failed.wifi_due(w.retry.unwrap() - 1));
    assert!(failed.wifi_due(w.retry.unwrap()));
    let mut new = edit();
    new.revision = failed.revision;
    new.queue = None;
    new.current = Some("corrected".into());
    assert!(
        !Record::edit(Some(failed.clone()), new)
            .unwrap()
            .wifi_due(i64::MAX)
    );

    let listener = UnixListener::bind(&engine.wifi.socket).unwrap();
    let server = tokio::spawn(async move {
        for write in [false, true] {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut msg = Vec::new();
            conn.read_to_end(&mut msg).await.unwrap();
            let obj: serde_json::Value = serde_json::from_slice(&msg).unwrap();
            assert_eq!(obj["uuid"], "office");
            assert_eq!(obj["user"], "alice");
            assert_eq!(obj["domain"], "corp.example");
            if write {
                assert_eq!(obj["password"], "First-Sample-123");
            } else {
                assert!(obj.get("password").is_none());
            }
            conn.write_all(b"ok\n").await.unwrap();
        }
    });
    assert!(engine.wifi.request(&r, "other", false).await.is_err());
    r.secrets.pending = "unconfirmed".into();
    assert!(engine.sync_wifi(&mut r, true).await.is_err());
    r.secrets.pending.clear();
    r.report.needs_password = true;
    assert!(engine.sync_wifi(&mut r, true).await.is_err());
    r.report.needs_password = false;
    engine.wifi.request(&r, "office", false).await.unwrap();
    r.wifi.as_mut().unwrap().retry = Some(1);
    engine.scheduled(&mut r).await.unwrap();
    server.await.unwrap();
    let r = engine.store.get(&r.id).unwrap();
    let w = r.wifi.as_ref().unwrap();
    assert!(w.synced.is_some() && w.retry.is_none() && w.error.is_empty());
    assert!(!r.plan.enabled);
    assert_eq!(r.report.serial, 1);
    assert_eq!(r.secrets.queue, ["Second-Sample-123"]);
    assert!(engine.store.due(i64::MAX).unwrap().is_empty());
    assert!(
        !serde_json::to_string(&r.view())
            .unwrap()
            .contains("First-Sample-123")
    );
}

#[test]
fn ticket_errors_distinguish_connectivity_from_authentication() {
    use libgssapi::error::{Error, MajorFlags};
    let err = |code: i32| Error {
        major: MajorFlags::GSS_S_FAILURE,
        minor: code as u32,
    };
    let mut record = Record::edit(None, edit()).unwrap();
    record.report.expiry = Some(END);
    for code in [-1765328228, -1765328164, -1765328230, -1765328355] {
        crate::engine::ticket_failure(&mut record, err(code), 42);
        assert!(record.plan.enabled);
        assert_eq!(record.report.next, 42 + 6 * 3600);
        assert_eq!(record.report.expiry, Some(END));
        assert!(record.report.status.contains(&code.to_string()));
        assert!(!record.report.status.contains("alice"));
        assert!(!record.pending());
    }
    record.plan.enabled = false;
    crate::engine::ticket_failure(&mut record, err(-1765328228), 42);
    assert!(!record.plan.enabled);
    for code in [-1765328360, -1765328366, -1765328347, -1765328361, 0] {
        record.plan.enabled = true;
        crate::engine::ticket_failure(&mut record, err(code), 42);
        assert!(!record.plan.enabled && !record.pending());
        assert_eq!(record.secrets.queue.len(), 2);
        assert_eq!(record.report.serial, 0);
    }
}
