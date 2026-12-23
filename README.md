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

目录登录需要支持签名和加密的 Windows LDAP 会话。共享目录使用当前 Windows 共享访问凭据。程序不保存密码，重启或会话失效后需重新登录目录。

| 文件 | 内容 |
| --- | --- |
| 程序目录下的 `domain.json` | 启动时优先读取的域配置 |
| 程序目录下的 `domains.json` | 保存的域列表，无单域配置时加载首项 |
| `%LOCALAPPDATA%\ad_cp\settings.json` | 托盘和刷新设置，已开启提醒的域名、登录名、到期时间和提醒进度 |

默认关闭窗口后保留托盘，右键托盘图标可退出。开机自启默认关闭，开启后在当前用户登录 Windows 时启动到托盘。定时刷新默认每 30 分钟更新本人资料和策略。程序运行期间按上次查询的日期在到期前 7、3、1 天和到期时提醒。

## 容器服务端

服务端支持 Linux ARM64 和 AMD64。默认镜像为 `ghcr.io/dream10201/ad-cp-server:latest`。使用 [compose.yaml](https://github.com/dream10201/ad_cp/releases/latest/download/compose.yaml) 部署。

```sh
docker compose up -d
docker compose exec server cat /keys/admin.token
```

管理台使用 HTTPS，默认端口为 8443。首次启动生成管理口令和自签名证书。可在首次启动前将 `ADCP_HOST` 设为访问域名或 IP。请通过可信渠道核对 `/keys/web.crt` 或使用自有证书和私钥 `/keys/web.crt`、`/keys/web.key`。仅向受信任的管理网络开放。

服务端需要能解析域控主机名。查询到期日和密码策略使用 LDAPS，域控证书须与主机名匹配。使用内部 CA 时将 PEM 证书链放入 `/keys/domain-ca.pem` 并重启。可选的 Kerberos 改密还需要域内 Kerberos DNS 记录或挂载 `/etc/krb5.conf`。

自动改密默认关闭。启用后按服务器时区在计划时间到达后的首次检查执行。预设密码按顺序使用，用完暂停。随机密码可在管理台再次验证管理口令后查看。认证失败或改密结果不明时暂停，需人工核实。其他设备保存的域密码需要同步更新。

| 持久卷 | 内容 |
| --- | --- |
| `/data` | SQLite 数据库，账户记录加密保存 |
| `/keys` | 主密钥、管理口令和证书 |

两个卷需分别保护并配套保留。丢失主密钥将无法恢复密码。
