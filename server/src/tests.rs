use crate::account::{Entry, Policy};
use crate::model::{Edit, Mode, Plan, Protocol, Record};
use crate::vault::Store;
use std::fs;
use tempfile::tempdir;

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
        queue: Some(vec!["First-Sample-123".into(), "Second-Sample-123".into()]),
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

#[test]
fn uncertain_write_survives_restart_and_blocks_other_actions() {
    let temp = tempdir().unwrap();
    let data = temp.path().join("data");
    fs::create_dir(&data).unwrap();
    let store = Store::open(&data, temp.path()).unwrap();
    assert!(Store::open(&data, temp.path()).is_err());
    let mut r = Record::edit(None, edit()).unwrap();
    store.save(&mut r).unwrap();
    assert_eq!(store.due(END).unwrap(), [r.id.clone()]);
    let mut stale = store.get(&r.id).unwrap();
    r.prepare(&info(), &Policy::default()).unwrap();
    store.save(&mut r).unwrap();
    assert!(store.save(&mut stale).is_err());
    drop(store);
    let store = Store::open(&data, temp.path()).unwrap();
    assert!(store.due(END).unwrap().is_empty());
    let mut loaded = store.get(&r.id).unwrap();
    assert!(loaded.pending());
    assert_eq!(loaded.secrets.queue.len(), 2);
    assert!(loaded.prepare(&info(), &Policy::default()).is_err());
    let view = serde_json::to_string(&loaded.view()).unwrap();
    let raw = fs::read(data.join("accounts.db")).unwrap();
    for value in ["current-test-only", "First-Sample-123", "Second-Sample-123"] {
        assert!(!view.contains(value));
        assert!(!raw.windows(value.len()).any(|w| w == value.as_bytes()));
    }
    let mut e = edit();
    e.revision = loaded.revision;
    assert!(Record::edit(Some(loaded), e).is_err());
    drop(store);
    fs::write(temp.path().join("master.key"), [0; 32]).unwrap();
    assert!(Store::open(&data, temp.path()).is_err());
    fs::remove_file(temp.path().join("master.key")).unwrap();
    assert!(Store::open(&data, temp.path()).is_err());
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
fn invalid_plans_and_credential_redirects_are_rejected() {
    let mut e = edit();
    e.plan.host = "unrelated.example".into();
    assert!(Record::edit(None, e).is_err());
    let mut e = edit();
    e.queue = Some(vec!["current-test-only".into()]);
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
