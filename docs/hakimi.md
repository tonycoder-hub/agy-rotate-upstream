# 哈基米兼容模式（Hakimi Compatibility Mode）

哈基米兼容模式（`--hakimi` / `AGY_ROTATE_HAKIMI=true`）是面向桌面端 `哈基米.app`（`antigravity-hakimi`）与新版 `agy` CLI 协同场景的一组可选兼容参数。

**默认行为零回归**：不启用 `--hakimi` 及相关可选参数时，代理、账号池、SQLite Schema（`user_version = 2`）、本机/远程 shim 脚本与 Docker Compose 产物与原版保持完全一致。

## 核心能力与参数矩阵

### 1. 预设与严格优先级

所有参数严格遵循优先级：**显式 CLI 参数 > 环境变量 > `--hakimi` 预设 > 原版默认值**。

| 参数 / 环境变量 | 原版默认 | `--hakimi` 预设 | 说明 |
|---|---|---|---|
| `--allow-free` / `AGY_ROTATE_ALLOW_FREE` | `false` | `true` | 允许已确认的 Free 档账号入池；Paid 优先、Free 仅兜底 Gemini，永不承接 Claude/GPT（3P），Trial 与未知档位仍拒绝 |
| `AGY_ROTATE_STRICT_NON_IDEMPOTENT` | `false` | `true` | 网络错误仅对只读白名单接口（`loadCodeAssist`、`retrieveUserQuotaSummary` 等）换号重放，禁止重放非幂等写/生成请求 |
| `--quota-mode` / `AGY_ROTATE_QUOTA_MODE` | `default` | `default`（需显式开启 `composite`） | `default` 原样透传上游 `retrieveUserQuotaSummary`；`composite` 仅对本机非租约请求合成当前活跃分组额度（远程中心网关租约请求始终透传） |
| `--aicode` / `AGY_ROTATE_AICODE_LISTEN` | 空（关闭） | 空（需显式开启） | 可选：单独监听一个仅支持明文 HTTP 的本地端点，专门转发 `AICODE_ENDPOINT_URL` 到 `aicode.googleapis.com` |
| `--upstream-proxy` / `AGY_ROTATE_UPSTREAM_PROXY` | 空（直连） | 空 | 可选：统一出网主代理（`http` / `https` / `socks5` / `socks5h`），覆盖 OAuth、Cloud Code 转发、额度轮询与 CONNECT 隧道；拒绝指向自身监听端口的自回环 |
| `--fallback-proxy` / `AGY_ROTATE_FALLBACK_PROXY` | 空 | 空 | 可选：上游备用代理，仅在主通道**尚未写出任何请求字节前**（建连/CONNECT/TLS 握手失败）回退，绝不静默直连、绝不重放已写出请求 |

### 2. Paid + Free 混池调度规则

启用 `--allow-free`（或 `--hakimi`）后：

- **严格准入**：仅接受 Paid 档或已确认的 Free 档（`PaidTierID == "" && TierID != "" && !IsTrial()`）；Trial 与未知档位继续拒绝。
- **Gemini 分组**：优先调度 Paid 账号；当全部 Paid 账号不可用或耗尽时，自动回落至 Free 账号兜底。
- **Claude / GPT（3P）分组**：始终只调度 Paid 账号；Free 账号永远不会被自动选中或手动固定到 3P 分组。
- **非生成接口（`loadCodeAssist` 等）**：优先选择可用 Paid 账号，避免桌面端/CLI 元数据被误判为 Free 能力集。

### 3. 零 MITM 接入与防误注销 Shim

安装面向哈基米 / 新版 `agy` 的本机 shim：

```bash
agy-rotate shim install --hakimi
```

与原版默认 shim 的差异：

- **默认独立安装目录**：`~/.local/share/agy-rotate/bin/agy`，不覆盖 `~/.local/bin/agy`（将其加入 `PATH` 前部即可生效，随时可无损卸载）。
- **零 MITM 端点模式**：通过 `CLOUD_CODE_URL=http://<proxy>` 接入代理，无需安装或信任系统根证书 CA。
- **防误操作 `agy logout`**：默认拦截 `agy logout`（退出码 `2`），防止误清本机登录态或吊销共享凭据；确实需要退出时设置 `AGY_ROTATE_ALLOW_LOGOUT=1` 或 `AGY_ROTATE_BYPASS=1`。
- **远程模式防死链**：`agy-rotate client install --hakimi` 要求配合常驻本地 agent（`agy-rotate agent --listen 127.0.0.1:18121`），避免 `agy` 共享后台进程继承临时随机端口导致后续请求断链。

### 4. 从 macOS 哈基米 Vault 内存导入账号

```bash
agy-rotate import --hakimi
# 或仅导入指定账号：
agy-rotate import --hakimi --only user@example.test
```

直接读取 macOS `~/Library/Application Support/AntigravityContextMeter/account-profiles-v1.json` 与钥匙串服务 `antigravity-hakimi-accounts`（自动解包 `go-keyring-base64:` 的 `legacy` / `unified` 槽位），全程仅在内存中传输至 `agy-rotate` 服务端，不在磁盘落地任何明文 token 文件。

### 5. 哈基米桌面端接入与沙盒隔离启动

打印桌面端接入环境变量（默认仅输出 `CLOUD_CODE_URL`）：

```bash
agy-rotate hakimi env --proxy 127.0.0.1:18121
```

以沙盒方式启动一个独立的 `哈基米.app` 测试实例，不影响正在运行的正式 `哈基米.app`：

```bash
agy-rotate hakimi launch \
  --app "/Applications/哈基米.app" \
  --proxy 127.0.0.1:18121 \
  --sandbox-dir /tmp/hakimi-sandbox
```

#### 沙盒隔离边界说明（macOS）

`hakimi launch --sandbox-dir <dir>` 会：

1. 拒绝使用正式 Antigravity / 哈基米目录或默认 `~` 作为沙盒目录，且拒绝启动官方 `/Applications/Antigravity.app`。
2. 为独立实例分配专属 `--user-data-dir`（绕开 Electron 单实例锁，不与主进程冲突），并隔离 `HOME`、`AG_DIR`、`AG_METER_STATE_DIR`、`XDG_CONFIG_HOME`、`XDG_DATA_HOME`、`XDG_CACHE_HOME` 与 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`。
3. 注入 `CLOUD_CODE_URL=http://<proxy>`（可选 `--aicode` 时注入 `AICODE_ENDPOINT_URL`），让该实例内嵌的 `language_server` 将 Cloud Code 流量全部路由至 `agy-rotate`。
4. **已知边界**：在 macOS 同 UID 会话下，系统登录钥匙串与 Electron `safeStorage` 仍隶属当前登录用户会话；本命令不会将真实钥匙串凭据导出为明文文件，测试账号建议在 `agy-rotate` 账号池内管理。
