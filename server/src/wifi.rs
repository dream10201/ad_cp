use crate::model::{Record, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Binding {
    pub uuid: String,
    pub synced: Option<i64>,
    pub retry: Option<i64>,
    pub error: String,
}

pub struct Wifi {
    pub profiles: BTreeMap<String, String>,
    pub socket: PathBuf,
}

#[derive(Serialize)]
struct Request<'a> {
    uuid: &'a str,
    user: &'a str,
    domain: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

impl Wifi {
    pub fn load() -> Result<Self> {
        let profiles = match fs::read("/etc/adcp-wifi.json") {
            Ok(data) => serde_json::from_slice(&data).map_err(|_| "Wi-Fi 连接列表格式无效")?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(_) => return Err("无法读取 Wi-Fi 连接列表"),
        };
        Ok(Self {
            profiles,
            socket: "/run/adcp-wifi/update.sock".into(),
        })
    }

    pub async fn request(&self, r: &Record, uuid: &str, write: bool) -> Result<()> {
        if !self.profiles.contains_key(uuid) {
            return Err("宿主机未授权此 Wi-Fi 连接");
        }
        let request = Request {
            uuid,
            user: &r.plan.user,
            domain: &r.plan.domain,
            password: write.then_some(r.secrets.current.as_str()),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(2048));
        serde_json::to_writer(&mut *bytes, &request).map_err(|_| "无法生成同步请求")?;
        bytes.push(b'\n');
        let send = async {
            let mut socket = UnixStream::connect(&self.socket).await?;
            if socket.peer_cred()?.uid() != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            socket.write_all(&bytes).await?;
            socket.shutdown().await?;
            let mut reply = Vec::new();
            socket.take(32).read_to_end(&mut reply).await?;
            Ok::<_, io::Error>(reply)
        };
        match tokio::time::timeout(Duration::from_secs(10), send).await {
            Ok(Ok(reply)) => match reply.as_slice() {
                b"ok\n" => Ok(()),
                b"identity\n" => Err("Wi-Fi 登录名与域账户不匹配"),
                b"profile\n" => Err("请检查宿主机授权的企业 Wi-Fi 连接和密码保存方式"),
                _ => Err("宿主机更新 Wi-Fi 配置失败"),
            },
            _ => Err("Wi-Fi 同步服务不可用或超时"),
        }
    }
}
