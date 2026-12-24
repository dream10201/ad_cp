use crate::{
    engine::{Engine, Operation},
    model::{Edit, Record, Result},
    vault::token,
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
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
struct App {
    engine: Arc<Engine>,
    admin: Arc<Zeroizing<String>>,
    sessions: Arc<Mutex<HashMap<String, Instant>>>,
}

type HttpResult<T> = std::result::Result<T, (StatusCode, &'static str)>;
fn bad(e: &'static str) -> (StatusCode, &'static str) {
    (StatusCode::BAD_REQUEST, e)
}
const UNAUTHORIZED: (StatusCode, &str) = (StatusCode::UNAUTHORIZED, "请登录或检查管理口令");

fn cookie(headers: &HeaderMap) -> &str {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.split(';')
                .find_map(|pair| pair.trim().strip_prefix("__Host-adcp="))
        })
        .unwrap_or_default()
}

impl App {
    fn authorized(&self, token: &str) -> bool {
        bool::from(token.as_bytes().ct_eq(self.admin.as_bytes()))
    }
}

async fn guard(State(app): State<App>, request: Request, next: Next) -> HttpResult<Response> {
    if !request.headers().get("x-adcp").is_some_and(|v| v == "1") {
        return Err(UNAUTHORIZED);
    }
    if request.uri().path() != "/api/login" {
        let sessions = app.sessions.lock().unwrap();
        if !sessions
            .get(cookie(request.headers()))
            .is_some_and(|expiry| *expiry > Instant::now())
        {
            return Err(UNAUTHORIZED);
        }
    }
    Ok(next.run(request).await)
}

#[derive(Deserialize)]
struct Credentials {
    token: String,
}

async fn login(State(app): State<App>, body: Bytes) -> HttpResult<impl IntoResponse> {
    let input: Credentials = serde_json::from_slice(&body).map_err(|_| UNAUTHORIZED)?;
    if !app.authorized(&input.token) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err(UNAUTHORIZED);
    }
    let session = token().map_err(bad)?;
    let mut sessions = app.sessions.lock().unwrap();
    sessions.retain(|_, expiry| *expiry > Instant::now());
    if sessions.len() >= 8
        && let Some(old) = sessions
            .iter()
            .min_by_key(|(_, expiry)| *expiry)
            .map(|(s, _)| s.clone())
    {
        sessions.remove(&old);
    }
    sessions.insert(session.clone(), Instant::now() + Duration::from_secs(1800));
    Ok((
        [(
            header::SET_COOKIE,
            format!(
                "__Host-adcp={session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=1800"
            ),
        )],
        Json(json!({})),
    ))
}

async fn logout(State(app): State<App>, headers: HeaderMap) -> impl IntoResponse {
    app.sessions.lock().unwrap().remove(cookie(&headers));
    (
        [(
            header::SET_COOKIE,
            "__Host-adcp=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
        )],
        Json(json!({})),
    )
}

async fn list(State(app): State<App>) -> HttpResult<Json<Value>> {
    let rows = app.engine.store.all().map_err(bad)?;
    Ok(Json(
        json!({"accounts":rows.iter().map(|r| r.view()).collect::<Vec<_>>(),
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

#[derive(Deserialize)]
struct Action {
    revision: i64,
    #[serde(default)]
    token: String,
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
    if matches!(
        command.as_str(),
        "change" | "reveal" | "applied" | "unchanged" | "delete"
    ) && !app.authorized(&input.token)
    {
        return Err(bad("管理口令不正确"));
    }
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
        admin: Arc::new(admin),
        sessions: Default::default(),
    };
    Router::new()
        .route("/api/login",post(login))
        .route("/api/logout",post(logout))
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
