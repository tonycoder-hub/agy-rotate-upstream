# 配置参考

## 服务变量

| 变量 | 示例 | 说明 |
|---|---|---|
| `AGY_ROTATE_DATA` | `/data` | SQLite 和 CA 所在目录 |
| `AGY_ROTATE_WEB_LISTEN` | `0.0.0.0:18120` | Web 和网关监听地址 |
| `AGY_ROTATE_PROXY_LISTEN` | `0.0.0.0:18121` | Cloud Code 代理监听地址 |
| `AGY_ROTATE_PUBLIC_URL` | `https://gateway.example.test` | Web 地址和 OAuth 回调基址 |
| `AGY_ROTATE_PROXY_ADDR` | `localhost:18121` | 页面展示的代理地址 |
| `AGY_ROTATE_CLIENT_ID` | `<client-id>` | OAuth client ID |
| `AGY_ROTATE_CLIENT_SECRET` | `<client-secret>` | OAuth client secret |
| `AGY_ROTATE_REMOTE_ENABLED` | `true` | 开启中心网关 |
| `AGY_ROTATE_ADMIN_PASSWORD_HASH` | `pbkdf2-sha256$...` | 管理员密码哈希 |
| `AGY_ROTATE_BOOTSTRAP_TOKEN` | `<bootstrap-token>` | 首次机器注册 token |
| `AGY_ROTATE_SESSION_IDLE` | `30m` | 会话租约空闲时间 |
| `AGY_ROTATE_ALLOWED_TARGETS` | `daily-cloudcode-pa.googleapis.com` | 允许转发的主机列表 |
| `AGY_ROTATE_UPSTREAM_PROXY` | `http://127.0.0.1:19852` | 上游出网代理（支持 `http`/`https`/`socks5`/`socks5h`，空值或 `direct` 直连；仅写入 `0600` `.env`，不进 `compose.yaml`） |
| `AGY_ROTATE_FALLBACK_PROXY` | `socks5h://127.0.0.1:7890` | 备用上游出网代理（须与主代理同配；仅在主代理预写建连失败时回退） |

## 客户端变量

| 变量 | 说明 |
|---|---|
| `AGY_ROTATE_CLIENT_DIR` | 客户端配置目录 |
| `AGY_ROTATE_REMOTE_SERVER` | `client install` 默认中心地址 |
| `AGY_ROTATE_BYPASS` | 当前 agy 进程绕过 shim |
| `AGY_ROTATE_ALLOW_LOGOUT` | 设为 `1` 时允许执行 `agy logout`。默认由 shim 阻止，避免误清除本机 agy 的登录凭据；只拦命令行的 `agy logout`，不拦界面里的 `/logout` |
| `AGY_ROTATE_SESSION_ID` | 为 shim 指定会话 ID |
| `AGY_ROTATE_UPSTREAM_PROXY` | `client install`/`status` 和 `agent` 连接中心网关的上游代理（也可由 `client install --upstream-proxy` 写入 `0600` 客户端配置，`--upstream-proxy direct` 可覆盖） |
| `AGY_ROTATE_FALLBACK_PROXY` | 连接中心网关的备用上游代理（须与主代理同配，主代理预写建连失败时回退） |

## 可选的终端 endpoint

`shim install --endpoint` 和 `client install --endpoint` 仅为终端进程设置 `CLOUD_CODE_URL`，沿用调用方的代理环境。默认的本机代理和远程 agent 均监听回环地址。远程安装跳过 CA，运行时 agent 仍会在会话临时目录初始化 CA，不加载此前的客户端证书包。要恢复默认接入方式，请重新安装时省略 `--endpoint`。

从默认方式切换到 `--endpoint` 后，之前加入系统信任的 CA 不会自动删除，可以手动清理：

- macOS 本机安装：运行 `agy-rotate ca untrust`。
- macOS 远程安装：先运行 `sudo security remove-trusted-cert -d ~/.config/agy-rotate-client/ca.pem` 移除管理员信任，再到“钥匙串访问”的登录钥匙串里删除 `agy-rotate local CA`。`ca untrust` 不会移除管理员信任，还会删掉同一台机器上本机安装用的同名 CA。
- Debian/Ubuntu：本机安装删除 `/usr/local/share/ca-certificates/agy-rotate.crt`，远程安装删除 `/usr/local/share/ca-certificates/agy-rotate-client.crt`，然后运行 `sudo update-ca-certificates --fresh`。

## Compose

`agy-rotate setup` 生成 Compose 文件和 `.env`。默认宿主机绑定仅限本机。中心部署应显式设置 `--remote`、`--public-url` 和管理员密码，并由反向代理提供 TLS。

不要把 `.env`、数据库、CA 私钥或 machine token 提交到 Git。
