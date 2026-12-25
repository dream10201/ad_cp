# 域账户助手

适用于 Windows x64 的 Active Directory 域账户工具，支持已加域和未加域的电脑。

[下载便携版 ad_cp.exe](https://github.com/dream10201/ad_cp/releases/latest/download/ad_cp.exe)

## 功能

- 使用当前密码修改域密码，支持 Windows 原生接口和 Kerberos。改密可独立于目录登录使用。
- 查看个人资料、账户状态、密码到期时间和密码策略。按目录权限更新本人的办公电话和办公地点。
- 实时预检新密码。最终由域控制器校验密码历史和企业附加规则。
- 查看本域直接加入的安全组和通讯组，按姓名前缀查找同事，打开域内发布的共享目录。
- 管理多个域，支持系统托盘、开机自启、定时刷新和密码到期提醒。

## 连接与设置

通过内网或 VPN 连接域服务，确保本机能解析域内 DNS 记录。域配置可从已加域电脑导出，也可手动输入域名。改密使用域名，保存的域控地址仅供参考。

目录登录需要支持签名和加密的 Windows LDAP 会话。共享目录使用当前 Windows 共享访问凭据。

登录成功后记住最近一个域账户。退出程序或重启后，下次启动自动登录。使用该账户改密时，当前密码可留空，改密成功后自动更新保存的密码。点击“退出登录”清除登录凭据。

域控暂时不可用时保留已加载的资料，每 30 秒检查是否需要重连。重连后重试只读查询。修改密码和保存资料不会自动重复提交。凭据被拒绝时停止自动登录。

客户端优先写入程序目录，无法写入时使用 `%LOCALAPPDATA%\ad_cp`。登录凭据使用当前 Windows 用户的 DPAPI 加密，更换电脑或 Windows 用户后需重新登录。

| 程序目录 | 备用目录 | 内容 |
| --- | --- | --- |
| `ad_cp.login.dat` | `login.dat` | 加密的域名、登录名和密码 |
| `ad_cp.settings.json` | `settings.json` | 托盘和刷新设置，已开启提醒的域名、登录名、到期时间和提醒进度 |
| `domain.json` | — | 没有已记住的账户时优先加载的域配置 |
| `domains.json` | `domains.json` | 保存的域列表，没有已记住的账户和单域配置时加载首项 |

默认关闭窗口后保留托盘，右键托盘图标可退出。开机自启默认关闭，开启后在当前用户登录 Windows 时启动到托盘。定时刷新默认每 30 分钟更新本人资料和策略。程序运行期间按上次查询的日期在到期前 7、3、1 天和到期时提醒。

## 容器服务端

服务端支持 Linux ARM64 和 AMD64。默认镜像为 `ghcr.io/dream10201/ad-cp-server:latest`。可使用 Docker Compose 的 [compose.yaml](https://github.com/dream10201/ad_cp/releases/latest/download/compose.yaml) 或以 root 运行的 Podman Quadlet 文件 [ad-cp-server.container](https://github.com/dream10201/ad_cp/releases/latest/download/ad-cp-server.container) 部署。

```sh
docker compose up -d
docker compose exec server /ad_cp-server admin-token
docker compose exec -T server /ad_cp-server web-cert > web.crt
```

管理台使用 HTTPS，默认端口为 8443。首次启动生成 12 位随机管理口令和自签名证书。可在首次启动前将 `ADCP_HOST` 设为访问域名或 IP。请通过可信渠道核对导出的 `web.crt`。仅向受信任的管理网络开放。

管理台登录会话固定为 30 分钟，刷新页面不延长会话。有效会话可直接查看和操作账户。点击右上角“修改口令”并保存新口令后，所有设备都需重新登录。域账户密码和轮换计划不受影响。

服务端需要能解析可写域控的完整主机名。每个账户可单独选择连接与改密方式。

| 方式 | 查询到期日和密码策略 | 修改密码 |
| --- | --- | --- |
| LDAPS 636 | LDAPS | LDAPS |
| LDAP 389 + Kerberos | SASL GSSAPI 签名加密 | 同一加密会话 |
| LDAPS 查询 + Kerberos 改密 | LDAPS | Kerberos `kpasswd` |

LDAPS 需要受信任且与主机名匹配的域控证书。Kerberos 需要系统时间同步。容器的 LDAP 389 模式默认使用账户指定的可写域控作为 KDC，优先使用 TCP。挂载 `/etc/krb5.conf` 或设置自定义 `KRB5_CONFIG` 可覆盖此行为。独立二进制和 `kpasswd` 使用系统 Kerberos 配置。KDC 暂不可达时保留原计划，认证被拒绝或加密协商失败时暂停自动改密。

独立运行 Linux 服务端二进制文件需要 glibc 和 MIT Kerberos 的 `libgssapi_krb5.so.2`。容器已包含这些依赖。

Compose 自动创建两个持久卷。服务启动时解密到内存并恢复定时任务，无需登录管理台。

| 持久卷 | 内容 |
| --- | --- |
| `/data` | `vault/` 下的服务配置和账户文件，分别使用 AES-256-GCM 加密 |
| `/keys` | 自动生成的 32 字节主密钥 `master.key` |

请分别备份并保护两个卷，丢失密钥无法恢复数据。密钥目录须独立于数据目录，目录和密钥文件须归服务用户所有，权限分别为 `0700` 和 `0600`。请勿与其他用户共用服务账户或 Docker 管理权限。

从旧版升级前请停服备份。双卷部署沿用两个原始卷，首次启动成功后自动移除已迁移的 `accounts.db` 和导入文件。若旧数据卷内有 `/data/master.key`，请使用新版双卷配置在停服状态下执行 `docker compose run --rm server migrate-key`，以新密钥重新加密所有文件，再启动服务。

更新配置时，将下列普通文件放入 `/keys` 并重启。导入成功后会删除源文件。

| 导入文件 | 内容 |
| --- | --- |
| `admin.token` | 12 至 256 个可见 ASCII 字符的管理口令 |
| `web.crt`、`web.key` | 配套的 HTTPS 证书链和私钥，PEM 格式 |
| `domain-ca.pem` | LDAPS 使用的内部 CA 证书链，PEM 格式。写入 `system` 可恢复系统信任库 |

自动改密默认关闭。启用后按服务器时区在计划时间到达后的首次检查执行。预设密码按顺序使用，用完暂停。编辑账户时列出剩余待用密码。认证失败或改密结果不明时暂停，需人工核实。其他设备保存的域密码需要同步更新。

### 企业 Wi-Fi 密码同步（可选）

适用于使用 NetworkManager 和 root Podman Quadlet 的 Debian 13 宿主机。支持由系统保存密码的 PEAP、TTLS 和 EAP-PWD 连接。Wi-Fi 和域账户须使用相同的登录凭据。请先按组织要求配置认证服务器和 CA 证书。

从同一 [Release](https://github.com/dream10201/ad_cp/releases/latest) 下载并校验 `ad_cp-wifi.tar.gz`。安装参数为允许更新的连接 UUID，可指定多个。

```sh
apt-get update
apt-get install python3-dbus
tar -xzf ad_cp-wifi.tar.gz
nmcli -f NAME,UUID,TYPE connection show
wifi/install.sh "$(nmcli -g connection.uuid connection show id 公司WiFi)"
systemctl restart ad-cp-server.service
```

在管理台选择域账户，在「Wi-Fi 密码同步」中选择连接并保存绑定。每个连接只能绑定一个账户。绑定时核对登录名，不写入密码。「立即同步」仅更新 NetworkManager 保存的密码，不触发域改密或重连。

域改密成功或人工确认新密码生效后同步。失败时单独重试，间隔 15 分钟。解除绑定会取消重试，保留 Wi-Fi 已保存的密码。宿主机上的凭据由 NetworkManager 保存，不受容器密钥卷保护。
