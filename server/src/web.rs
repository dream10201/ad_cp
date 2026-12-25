use crate::{
    engine::{Engine, Operation},
    model::{Edit, Record, Result},
    vault::{Store, token},
    wifi::Binding,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone)]
struct App {
    engine: Arc<Engine>,
    auth: Arc<Mutex<Auth>>,
}

struct Auth {
    admin: Zeroizing<String>,
    sessions: HashMap<String, Instant>,
}

type HttpResult<T> = std::result::Result<T, (StatusCode, &'static str)>;
fn bad(e: &'static str) -> (StatusCode, &'static str) {
    (StatusCode::BAD_REQUEST, e)
}
const SESSION_TTL: Duration = Duration::from_secs(30 * 60);
const UNAUTHORIZED: (StatusCode, &str) = (StatusCode::UNAUTHORIZED, "请登录或检查管理口令");

fn cookie(headers: &HeaderMap) -> &str {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| pair.trim().strip_prefix("__Host-adcp="))
        .unwrap_or_default()
}

impl Auth {
    fn authorized(&self, token: &str) -> bool {
        bool::from(token.as_bytes().ct_eq(self.admin.as_bytes()))
    }

    fn login(&mut self, supplied: &str) -> HttpResult<String> {
        if !self.authorized(supplied) {
            return Err(UNAUTHORIZED);
        }
        let session = token().map_err(bad)?;
        self.sessions.retain(|_, expiry| *expiry > Instant::now());
        if self.sessions.len() >= 8
            && let Some(old) = self
                .sessions
                .iter()
                .min_by_key(|(_, expiry)| *expiry)
                .map(|(s, _)| s.clone())
        {
            self.sessions.remove(&old);
        }
        self.sessions
            .insert(session.clone(), Instant::now() + SESSION_TTL);
        Ok(session)
    }

    fn deadline(&self, session: &str) -> HttpResult<Instant> {
        self.sessions
            .get(session)
            .copied()
            .filter(|expiry| *expiry > Instant::now())
            .ok_or(UNAUTHORIZED)
    }

    fn change_password(&mut self, store: &Store, input: PasswordChange) -> Result<()> {
        if self.authorized(&input.new_token) {
            return Err("新管理口令不能与当前口令相同");
        }
        store.set_admin(&input.new_token, || {
            self.admin.zeroize();
            self.admin.push_str(&input.new_token);
            self.sessions.clear();
        })
    }
}

async fn guard(State(app): State<App>, request: Request, next: Next) -> HttpResult<Response> {
    if !request.headers().get("x-adcp").is_some_and(|v| v == "1") {
        return Err(UNAUTHORIZED);
    }
    if request.uri().path() == "/api/login" {
        return Ok(next.run(request).await);
    }
    let deadline = app
        .auth
        .lock()
        .unwrap()
        .deadline(cookie(request.headers()))?;
    let mut response = next.run(request).await;
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    if remaining == 0 {
        return Err(UNAUTHORIZED);
    }
    response
        .headers_mut()
        .insert("x-adcp-session-ms", remaining.to_string().parse().unwrap());
    Ok(response)
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct Credentials {
    token: String,
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct PasswordChange {
    new_token: String,
}

async fn login(State(app): State<App>, body: Bytes) -> HttpResult<impl IntoResponse> {
    let input: Credentials = serde_json::from_slice(&body).map_err(|_| UNAUTHORIZED)?;
    let session = app.auth.lock().unwrap().login(&input.token);
    if session.is_err() {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let session = session?;
    Ok((
        [(
            header::SET_COOKIE,
            format!(
                "__Host-adcp={session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
                SESSION_TTL.as_secs()
            ),
        )],
        Json(json!({})),
    ))
}

fn signed_out() -> impl IntoResponse {
    (
        [(
            header::SET_COOKIE,
            "__Host-adcp=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
        )],
        Json(json!({})),
    )
}

async fn logout(State(app): State<App>, headers: HeaderMap) -> impl IntoResponse {
    app.auth.lock().unwrap().sessions.remove(cookie(&headers));
    signed_out()
}

async fn change_password(
    State(app): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResult<impl IntoResponse> {
    let input = serde_json::from_slice(&body).map_err(|_| bad("口令参数无效"))?;
    let mut auth = app.auth.lock().unwrap();
    auth.deadline(cookie(&headers))?;
    auth.change_password(&app.engine.store, input)
        .map_err(bad)?;
    Ok(signed_out())
}

async fn list(State(app): State<App>) -> HttpResult<Json<Value>> {
    let rows = app.engine.store.all().map_err(bad)?;
    Ok(Json(
        json!({"accounts":rows.iter().map(|r| r.view()).collect::<Vec<_>>(),
        "wifi_profiles": &app.engine.wifi.profiles,
        "offset":chrono::Local::now().offset().local_minus_utc(),
        "time":chrono::Local::now().format("%Y-%m-%d %H:%M %:z").to_string(),
        "version":env!("CARGO_PKG_VERSION")}),
    ))
}

fn edit(engine: &Engine, id: Option<&str>, body: &Bytes) -> Result<String> {
    let input: Edit = serde_json::from_slice(body).map_err(|_| "账户设置格式无效")?;
    let previous = id.map(|id| engine.store.get(id)).transpose()?;
    let mut record = Record::edit(previous, input)?;
    if id.is_none() {
        let saved = engine.store.all()?;
        if saved.iter().any(|r| {
            r.plan.domain == record.plan.domain
                && r.plan.user.to_lowercase() == record.plan.user.to_lowercase()
        }) {
            return Err("该域账户已存在");
        }
    }
    engine.store.save(&mut record)?;
    Ok(record.id)
}

const BUSY: (StatusCode, &str) = (StatusCode::CONFLICT, "有操作正在进行，请稍后刷新");
async fn create(State(app): State<App>, body: Bytes) -> HttpResult<Json<Value>> {
    let _lock = app.engine.gate.try_lock().map_err(|_| BUSY)?;
    let id = edit(&app.engine, None, &body).map_err(bad)?;
    Ok(Json(json!({"id":id})))
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct Action {
    revision: i64,
    wifi: Option<String>,
}

async fn action(
    State(app): State<App>,
    Path((id, command)): Path<(String, String)>,
    body: Bytes,
) -> HttpResult<Json<Value>> {
    let engine = app.engine.clone();
    let lock = engine.gate.clone().try_lock_owned().map_err(|_| BUSY)?;
    if command == "edit" {
        edit(&engine, Some(&id), &body).map_err(bad)?;
        return Ok(Json(json!({})));
    }
    let input: Action = serde_json::from_slice(&body).map_err(|_| bad("操作参数无效"))?;
    let mut r = engine.store.get(&id).map_err(bad)?;
    r.check_revision(input.revision).map_err(bad)?;
    match command.as_str() {
        "check" | "change" => {
            let op = if command == "change" {
                Operation::Change
            } else {
                Operation::Check
            };
            let status = tokio::spawn(async move {
                let _lock = lock;
                engine.run(&mut r, op).await?;
                Ok::<_, &'static str>(r.report.status)
            })
            .await
            .map_err(|_| bad("操作中断，请刷新确认结果"))?
            .map_err(bad)?;
            return Ok(Json(json!({"message":status})));
        }
        "bind-wifi" => {
            let uuid = input.wifi.as_deref().ok_or_else(|| bad("请选择 Wi-Fi"))?;
            if !uuid.is_empty() {
                engine.wifi.request(&r, uuid, false).await.map_err(bad)?;
            }
            if r.wifi.as_ref().map_or("", |w| &w.uuid) != uuid {
                r.wifi = (!uuid.is_empty()).then(|| Binding {
                    uuid: uuid.to_owned(),
                    ..Binding::default()
                });
                engine.store.save(&mut r).map_err(bad)?;
            }
        }
        "sync-wifi" => {
            engine.sync_wifi(&mut r, true).await.map_err(bad)?;
            let message = if r.wifi.as_ref().is_some_and(|w| w.retry.is_some()) {
                "Wi-Fi 同步失败，将单独重试"
            } else {
                "已更新 Wi-Fi 保存的密码"
            };
            return Ok(Json(json!({"message":message})));
        }
        "reveal-queue" if !r.pending() => return Ok(Json(json!({"queue":r.secrets.queue}))),
        "reveal" => {
            return Ok(Json(
                json!({"current":r.secrets.current,"pending":r.secrets.pending}),
            ));
        }
        "pause" if !r.pending() => {
            r.pause("已手动暂停");
            engine.store.save(&mut r).map_err(bad)?;
        }
        "applied" | "unchanged" if r.pending() => {
            if command == "applied" {
                r.applied(chrono::Utc::now().timestamp());
            } else {
                r.secrets.pending.zeroize();
            }
            r.pause("已人工确认，检查后可重新开启自动改密");
            engine.store.save(&mut r).map_err(bad)?;
            if command == "applied" && r.wifi.is_some() {
                engine.sync_wifi(&mut r, true).await.map_err(bad)?;
            }
        }
        "delete" if !r.pending() => {
            engine.store.delete(&r).map_err(bad)?;
        }
        _ => return Err(bad("操作不可用，请刷新确认状态")),
    }
    Ok(Json(json!({})))
}

pub fn router(engine: Arc<Engine>, admin: Zeroizing<String>) -> Router {
    let app = App {
        engine,
        auth: Arc::new(Mutex::new(Auth {
            admin,
            sessions: HashMap::new(),
        })),
    };
    Router::new()
        .route("/api/login",post(login))
        .route("/api/logout",post(logout))
        .route("/api/password",post(change_password))
        .route("/api/accounts",get(list).post(create))
        .route("/api/accounts/{id}/{command}",post(action))
        .route_layer(middleware::from_fn_with_state(app.clone(),guard))
        .route("/",get(||async{Html(include_str!("../web/index.html"))}))
        .route("/app.css",get(||async{([(header::CONTENT_TYPE,"text/css; charset=utf-8")],include_str!("../web/app.css"))}))
        .route("/app.js",get(||async{([(header::CONTENT_TYPE,"text/javascript; charset=utf-8")],include_str!("../web/app.js"))}))
        .route("/health",get(||async{StatusCode::NO_CONTENT}))
        .layer(DefaultBodyLimit::max(128*1024))
        .layer(middleware::map_response(|mut response:Response|async move{
            let h=response.headers_mut();
            h.insert(header::CACHE_CONTROL,"no-store".parse().unwrap());
            h.insert("content-security-policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'".parse().unwrap());
            h.insert("x-content-type-options","nosniff".parse().unwrap());
            h.insert("referrer-policy","no-referrer".parse().unwrap());
            response
        })).with_state(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::read_config;
    use std::fs;

    #[test]
    fn session_cookie_in_split_headers() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, "other=one".parse().unwrap());
        assert_eq!(cookie(&headers), "");
        headers.append(header::COOKIE, "lang=zh; __Host-adcp=abc".parse().unwrap());
        assert_eq!(cookie(&headers), "abc");
    }

    #[test]
    fn session_expires_without_sliding() {
        let mut auth = Auth {
            admin: Zeroizing::new("test".into()),
            sessions: HashMap::new(),
        };
        assert!(auth.login("wrong").is_err());
        let before = Instant::now();
        let token = auth.login("test").unwrap();
        let deadline = auth.deadline(&token).unwrap();
        assert!(deadline >= before + Duration::from_secs(1800));
        assert!(deadline <= Instant::now() + Duration::from_secs(1800));
        assert_eq!(auth.deadline(&token).unwrap(), deadline);
        assert!(auth.deadline("").is_err());
        auth.sessions.insert(token.clone(), Instant::now());
        assert!(auth.deadline(&token).is_err());
    }

    #[tokio::test]
    async fn password_change_revokes_sessions_only_after_commit() {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        let keys = temp.path().join("keys");
        let (store, runtime) = Store::open(&data, &keys).await.unwrap();
        let original = read_config(&data, &keys).unwrap();
        let old = &original.admin;
        assert_eq!(old.len(), 12);
        let new = token().unwrap()[..12].to_owned();
        let mut auth = Auth {
            admin: runtime.admin,
            sessions: HashMap::new(),
        };
        auth.login(old).unwrap();
        auth.login(old).unwrap();
        let change = |next: &str| PasswordChange {
            new_token: next.into(),
        };
        let file = data.join("vault/config.enc");
        let raw = fs::read(&file).unwrap();
        for input in [
            change(old),
            change(&new[..11]),
            change(&"a".repeat(257)),
            change(&format!("{new} ")),
        ] {
            assert!(auth.change_password(&store, input).is_err());
        }
        assert_eq!(fs::read(&file).unwrap(), raw);
        fs::remove_file(&file).unwrap();
        assert!(auth.change_password(&store, change(&new)).is_err());
        assert!(auth.authorized(old));
        assert_eq!(auth.sessions.len(), 2);
        fs::write(&file, raw).unwrap();

        auth.change_password(&store, change(&new)).unwrap();
        assert!(auth.sessions.is_empty());
        assert!(auth.login(old).is_err());
        assert!(auth.login(&new).is_ok());
        let bytes = fs::read(file).unwrap();
        assert!(!bytes.windows(new.len()).any(|v| v == new.as_bytes()));
        let saved = read_config(&data, &keys).unwrap();
        assert_eq!(saved.admin, new);
        assert_eq!(saved.cert, original.cert);
        drop(store);
        let (_, runtime) = Store::open(&data, &keys).await.unwrap();
        assert_eq!(*runtime.admin, new);
    }
}
