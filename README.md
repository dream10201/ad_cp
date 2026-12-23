# 域密码助手

在已加域或未加域的 Windows x64 电脑上，使用原密码修改自己的 Active Directory 域账户密码。

[下载便携版 ad_cp.exe](https://github.com/dream10201/ad_cp/releases/latest/download/ad_cp.exe)

## 使用

1. 在已加域电脑上点击「读取本机域」，再点击「导出域配置」。
2. 将可信的 `domain.json` 放在 `ad_cp.exe` 同目录，启动时自动加载。也可以手动导入配置或直接填写域名。
3. 连接公司内网或 VPN，核对域名，点击「检测」查找可写域控制器。
4. 填写域登录名、原密码和新密码，确认新密码后点击「修改密码」。

默认使用 Windows 原生改密接口，也可手动选择 Kerberos。改密使用域名，电脑需要能解析域内 DNS 记录。配置中的域控制器和 IP 地址仅供参考。

配置文件不包含账户或密码。
