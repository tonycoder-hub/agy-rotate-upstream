// agy-rotate：Google Antigravity CLI（agy）的多账号池。
//
// 服务端（serve）在一个进程里运行本地代理、Web 看板和后台额度轮询；
// 其余子命令在宿主机上运行，只通过看板 API 与服务交互。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/riba2534/agy-rotate/internal/auth"
	"github.com/riba2534/agy-rotate/internal/certs"
	"github.com/riba2534/agy-rotate/internal/gateway"
	"github.com/riba2534/agy-rotate/internal/googleapi"
	"github.com/riba2534/agy-rotate/internal/lease"
	"github.com/riba2534/agy-rotate/internal/pool"
	"github.com/riba2534/agy-rotate/internal/proxy"
	"github.com/riba2534/agy-rotate/internal/store"
	"github.com/riba2534/agy-rotate/internal/upstream"
	"github.com/riba2534/agy-rotate/internal/web"
)

// version 在构建时用 -ldflags "-X main.version=..." 注入。
var version = "dev"

const (
	defaultWebPort   = 18120
	defaultProxyPort = 18121
)

const usage = `agy-rotate：agy 多账号池（自动换号 + Web 看板）

服务端：
  serve                 运行代理、看板和额度轮询（Docker 镜像的默认命令）
  healthcheck           检查本机服务是否健康（容器健康检查用）

宿主机：
  setup                 生成 ~/.config/agy-rotate-docker（compose.yaml、.env、data/）
  import <目录>         从验证程序的数据目录导入账号（accounts/*.token.json）；加 --hakimi 可从 macOS 哈基米钥匙串导入
  login                 在浏览器里授权一个新账号
  status                列出账号状态和剩余额度
  ca trust|untrust      把本地 CA 加入/移出系统信任（macOS，会弹出系统密码框）
  shim install|uninstall  安装/卸载 agy 包装脚本（--hakimi 使用独立目录与零 MITM 模式）
  doctor                检查服务、代理、CA 信任和包装脚本
  client install|uninstall|status  安装、卸载或检查远程网关客户端
  agent                 运行远程网关本地 agent
  hakimi env|launch     哈基米桌面端接入与沙盒隔离启动工具
  version               打印版本

服务地址默认 http://127.0.0.1:18120（看板）和 127.0.0.1:18121（代理），
可用环境变量 AGY_ROTATE_SERVER、AGY_ROTATE_PROXY 覆盖。
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(ctx, args)
	case "healthcheck":
		err = cmdHealthcheck(ctx)
	case "setup":
		err = cmdSetup(ctx, args)
	case "import":
		err = cmdImport(ctx, args)
	case "login":
		err = cmdLogin(ctx, args)
	case "status":
		err = cmdStatus(ctx, args)
	case "ca":
		err = cmdCA(ctx, args)
	case "shim":
		err = cmdShim(ctx, args)
	case "doctor":
		err = cmdDoctor(ctx, args)
	case "client":
		err = cmdClient(ctx, args)
	case "agent":
		err = cmdAgent(ctx, args)
	case "hakimi":
		err = cmdHakimi(ctx, args)
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on", "enabled":
		return true
	case "0", "false", "no", "off", "disabled":
		return false
	default:
		return def
	}
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return def
	}
	return n
}

func envDuration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func envCSV(key string, def string) []string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		v = def
	}
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// ---------------------------------------------------------------- serve

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data", envOr("AGY_ROTATE_DATA", defaultDataDir()), "数据目录（账号库、CA）")
	webListen := fs.String("web", envOr("AGY_ROTATE_WEB_LISTEN", fmt.Sprintf("127.0.0.1:%d", defaultWebPort)), "看板监听地址")
	proxyListen := fs.String("proxy", envOr("AGY_ROTATE_PROXY_LISTEN", fmt.Sprintf("127.0.0.1:%d", defaultProxyPort)), "代理监听地址")
	publicURL := fs.String("public-url", envOr("AGY_ROTATE_PUBLIC_URL", fmt.Sprintf("http://127.0.0.1:%d", defaultWebPort)), "浏览器访问看板的地址（OAuth 回调基于它）")
	proxyAddr := fs.String("proxy-addr", envOr("AGY_ROTATE_PROXY_ADDR", fmt.Sprintf("127.0.0.1:%d", defaultProxyPort)), "agy 连接代理用的地址（只用于页面说明）")
	upstreamProxy := fs.String("upstream-proxy", "", "上游出网代理地址（支持 http/https/socks5/socks5h，direct 表示直连）")
	fallbackProxy := fs.String("fallback-proxy", "", "备用上游出网代理地址（主代理预写建连失败时回退，direct 清除）")
	hakimiMode := fs.Bool("hakimi", envBool("AGY_ROTATE_HAKIMI", false), "启用哈基米兼容模式（允许 Free 混池、严格非幂等保护等，可由细分参数覆盖）")
	allowFree := fs.Bool("allow-free", false, "允许已确认的免费档账号加入账号池（Paid 优先，Free 兜底 Gemini）")
	quotaMode := fs.String("quota-mode", "", "retrieveUserQuotaSummary 响应模式：default（默认透传）或 composite（本机合成活跃分组额度）")
	aicodeListen := fs.String("aicode", envOr("AGY_ROTATE_AICODE_LISTEN", ""), "可选：为 AICODE_ENDPOINT_URL 单独开启的本机回环监听地址（默认关闭）")
	_ = fs.Parse(args)
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	remoteEnabled := envBool("AGY_ROTATE_REMOTE_ENABLED", false)
	sessionIdle := envDuration("AGY_ROTATE_SESSION_IDLE", 30*time.Minute)
	allowedTargets := envCSV("AGY_ROTATE_ALLOWED_TARGETS", certs.DailyHost)

	// 严格优先级：显式 CLI 参数 > 环境变量 > --hakimi 预设 > 原始默认值
	effectiveAllowFree := *hakimiMode
	if _, ok := os.LookupEnv("AGY_ROTATE_ALLOW_FREE"); ok {
		effectiveAllowFree = envBool("AGY_ROTATE_ALLOW_FREE", effectiveAllowFree)
	}
	if visited["allow-free"] {
		effectiveAllowFree = *allowFree
	}
	effectiveQuotaMode := "default"
	if v := strings.TrimSpace(os.Getenv("AGY_ROTATE_QUOTA_MODE")); v != "" {
		effectiveQuotaMode = v
	}
	if visited["quota-mode"] {
		effectiveQuotaMode = strings.TrimSpace(*quotaMode)
	}
	switch strings.ToLower(effectiveQuotaMode) {
	case "", "default":
		effectiveQuotaMode = "default"
	case "composite":
		effectiveQuotaMode = "composite"
	default:
		return fmt.Errorf("无效的 --quota-mode %q（仅支持 default 或 composite）", effectiveQuotaMode)
	}
	effectiveStrictNonIdempotent := *hakimiMode
	if _, ok := os.LookupEnv("AGY_ROTATE_STRICT_NON_IDEMPOTENT"); ok {
		effectiveStrictNonIdempotent = envBool("AGY_ROTATE_STRICT_NON_IDEMPOTENT", effectiveStrictNonIdempotent)
	}

	if strings.TrimSpace(*aicodeListen) != "" {
		validated, err := validateLoopbackListenAddr(*aicodeListen, "--aicode")
		if err != nil {
			return err
		}
		*aicodeListen = validated
		hasAICode := false
		for _, h := range allowedTargets {
			if strings.EqualFold(h, "aicode.googleapis.com") {
				hasAICode = true
				break
			}
		}
		if !hasAICode {
			allowedTargets = append(allowedTargets, "aicode.googleapis.com")
		}
	}

	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	upstreamCfg := resolveUpstreamConfig(upstream.Config{}, fs, *upstreamProxy, *fallbackProxy)
	avoidListen := []string{*proxyListen, *webListen, *proxyAddr}
	if strings.TrimSpace(*aicodeListen) != "" {
		avoidListen = append(avoidListen, strings.TrimSpace(*aicodeListen))
	}
	primaryUpstream, fallbackUpstream, err := upstream.ParseConfig(upstreamCfg, avoidListen...)
	if err != nil {
		return fmt.Errorf("上游代理配置无效: %w", err)
	}

	secret := strings.TrimSpace(os.Getenv("AGY_ROTATE_CLIENT_SECRET"))
	if secret == "" {
		return errors.New("缺少 AGY_ROTATE_CLIENT_SECRET：先在宿主机运行 agy-rotate setup")
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(*dataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(*dataDir, "agy-rotate.db"))
	if err != nil {
		return fmt.Errorf("打开账号库: %w", err)
	}
	defer st.Close()
	bootstrapToken := strings.TrimSpace(os.Getenv("AGY_ROTATE_BOOTSTRAP_TOKEN"))
	if bootstrapToken != "" {
		initialized, settingErr := st.GetSetting(ctx, "gateway.bootstrap_initialized")
		if settingErr != nil {
			return fmt.Errorf("读取远程注册状态: %w", settingErr)
		}
		if initialized == "" {
			if err := st.SetSetting(ctx, "gateway.bootstrap_token", bootstrapToken); err != nil {
				return fmt.Errorf("保存远程注册 token: %w", err)
			}
			if err := st.SetSetting(ctx, "gateway.bootstrap_initialized", "1"); err != nil {
				return fmt.Errorf("保存远程注册状态: %w", err)
			}
		}
	}

	api := googleapi.NewWithOAuthProfile(strings.TrimSpace(os.Getenv("AGY_ROTATE_CLIENT_ID")), secret)
	var (
		upstreamTransport http.RoundTripper
		upstreamDial      func(ctx context.Context, network, addr string) (net.Conn, error)
	)
	if primaryUpstream != nil {
		apiHTTP, err := upstream.NewHTTPClient(upstreamCfg, 30*time.Second, avoidListen...)
		if err != nil {
			return fmt.Errorf("初始化上游 HTTP 客户端: %w", err)
		}
		api.HTTP = apiHTTP
		upstreamTransport, err = upstream.NewTransport(upstreamCfg, 10*time.Minute, avoidListen...)
		if err != nil {
			return fmt.Errorf("初始化上游代理 Transport: %w", err)
		}
		upstreamDial, err = upstream.NewDialer(upstreamCfg, avoidListen...)
		if err != nil {
			return fmt.Errorf("初始化上游代理拨号器: %w", err)
		}
		logAttrs := []any{"primary", primaryUpstream.Redacted()}
		if fallbackUpstream != nil {
			logAttrs = append(logAttrs, "fallback", fallbackUpstream.Redacted())
		}
		log.Info("已启用上游出网代理", logAttrs...)
	}
	p, err := pool.New(st, api, pool.Config{AllowFree: effectiveAllowFree}, log)
	if err != nil {
		return fmt.Errorf("初始化账号池: %w", err)
	}
	ca, err := certs.LoadOrCreate(*dataDir)
	if err != nil {
		return fmt.Errorf("加载本地 CA: %w", err)
	}
	var (
		adminAuth     *auth.Manager
		gatewayServer *gateway.Gateway
		gatewayAdmin  http.Handler
	)
	if remoteEnabled {
		passwordHash := strings.TrimSpace(os.Getenv("AGY_ROTATE_ADMIN_PASSWORD_HASH"))
		if passwordHash == "" {
			password := os.Getenv("AGY_ROTATE_ADMIN_PASSWORD")
			if strings.TrimSpace(password) == "" {
				return errors.New("远程网关已启用，但缺少 AGY_ROTATE_ADMIN_PASSWORD_HASH")
			}
			passwordHash, err = auth.HashPassword(password)
			if err != nil {
				return fmt.Errorf("生成管理员密码哈希: %w", err)
			}
		}
		adminAuth, err = auth.New(passwordHash)
		if err != nil {
			return fmt.Errorf("初始化管理员认证: %w", err)
		}
		adminAuth.CookieSecure = strings.HasPrefix(strings.ToLower(strings.TrimSpace(*publicURL)), "https://")
		sessions, err := lease.New(lease.Config{Base: p, Accounts: p, Store: st, Idle: sessionIdle, Log: log})
		if err != nil {
			return fmt.Errorf("初始化远程会话调度: %w", err)
		}
		gatewayServer, err = gateway.New(gateway.Config{
			Rotator:             p,
			Sessions:            sessions,
			Machines:            st,
			Settings:            st,
			BootstrapToken:      bootstrapToken,
			AllowedHosts:        allowedTargets,
			SessionIdle:         sessionIdle,
			PublicEnabled:       true,
			Transport:           upstreamTransport,
			Dial:                upstreamDial,
			StrictNonIdempotent: effectiveStrictNonIdempotent,
			CompatRouting:       *hakimiMode || effectiveAllowFree,
			Log:                 log,
		})
		if err != nil {
			return fmt.Errorf("初始化远程网关: %w", err)
		}
		gatewayAdmin = gateway.AdminHandler(gateway.AdminConfig{Registry: st, Settings: st, Sessions: sessions})
	}

	proxyCfg := proxy.Config{
		Rotator:             p,
		CA:                  ca,
		Transport:           upstreamTransport,
		Dial:                upstreamDial,
		StrictNonIdempotent: effectiveStrictNonIdempotent,
		CompatRouting:       *hakimiMode || effectiveAllowFree,
		Log:                 log,
	}
	if effectiveQuotaMode == "composite" {
		proxyCfg.CompositeQuota = p.CompositeQuotaSummary
	}
	proxyHandler := proxy.New(proxyCfg)
	proxySrv := &http.Server{
		Addr:              *proxyListen,
		Handler:           proxyHandler,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
	}
	webSrv := &http.Server{
		Addr: *webListen,
		Handler: web.New(web.Config{
			Ctl:          p,
			OAuth:        api,
			PublicURL:    *publicURL,
			CAPEM:        ca.CertPEM(),
			ProxyAddr:    *proxyAddr,
			AdminAuth:    adminAuth,
			GatewayAdmin: gatewayAdmin,
			Gateway: func() http.Handler {
				if gatewayServer == nil {
					return nil
				}
				return gatewayServer.Handler()
			}(),
			Log: log,
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	servers := []*http.Server{proxySrv, webSrv}
	if addr := strings.TrimSpace(*aicodeListen); addr != "" {
		aicodeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				http.Error(w, "aicode endpoint does not support CONNECT", http.StatusMethodNotAllowed)
				return
			}
			proxyHandler.ServeHTTP(w, r.WithContext(proxy.WithTargetHost(r.Context(), "aicode.googleapis.com")))
		})
		servers = append(servers, &http.Server{
			Addr:              addr,
			Handler:           aicodeHandler,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       5 * time.Minute,
		})
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, len(servers))
	for _, srv := range servers {
		ln, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			return err
		}
		go func(s *http.Server, l net.Listener) {
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(srv, ln)
	}
	runDone := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(runDone)
	}()
	log.Info("agy-rotate 已启动", "version", version, "web", *webListen, "proxy", *proxyListen,
		"aicode", strings.TrimSpace(*aicodeListen), "hakimi", *hakimiMode,
		"allow_free", effectiveAllowFree, "quota_mode", effectiveQuotaMode,
		"upstream_proxy", primaryUpstream != nil, "data", *dataDir)

	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	shutdownCtx, done := context.WithTimeout(context.Background(), 8*time.Second) // 短于 docker stop 默认的 10 秒，留时间关闭账号库
	defer done()
	for i := len(servers) - 1; i >= 0; i-- {
		if servers[i].Shutdown(shutdownCtx) != nil {
			_ = servers[i].Close() // 长流和隧道等不到结束，直接断开
		}
	}
	// 等账号池的后台任务写完再关库（deferred st.Close）。
	cancel()
	select {
	case <-runDone:
	case <-time.After(8 * time.Second): // docker stop 默认 10 秒后强杀
		log.Warn("等待后台任务结束超时，直接退出")
	}
	log.Info("agy-rotate 已停止")
	return err
}

func cmdHealthcheck(ctx context.Context) error {
	addr := envOr("AGY_ROTATE_WEB_LISTEN", fmt.Sprintf("127.0.0.1:%d", defaultWebPort))
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/healthz", nil)
	if u, parseErr := url.Parse(envOr("AGY_ROTATE_PUBLIC_URL", "")); parseErr == nil && u.Host != "" {
		req.Host = u.Host
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz HTTP %d", resp.StatusCode)
	}
	return nil
}

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "data"
	}
	return filepath.Join(home, ".config", "agy-rotate-docker", "data")
}

// resolveUpstreamConfig 按“命令行显式参数 > 环境变量 > 持久化配置”解析主/备上游代理。
// 当在更高优先级显式将主代理设为 direct/none/空串且同级未显式指定备用代理时，
// 自动清除从低优先级继承的备用代理，避免 --upstream-proxy direct 与环境变量里的备用代理冲突。
func resolveUpstreamConfig(persisted upstream.Config, fs *flag.FlagSet, primaryFlag, fallbackFlag string) upstream.Config {
	visited := map[string]bool{}
	if fs != nil {
		fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	}
	primary := strings.TrimSpace(persisted.Primary)
	fallback := strings.TrimSpace(persisted.Fallback)

	envPrimary, hasEnvPrimary := os.LookupEnv("AGY_ROTATE_UPSTREAM_PROXY")
	envFallback, hasEnvFallback := os.LookupEnv("AGY_ROTATE_FALLBACK_PROXY")
	envPrimarySet := hasEnvPrimary && strings.TrimSpace(envPrimary) != ""
	envFallbackSet := hasEnvFallback && strings.TrimSpace(envFallback) != ""
	if envPrimarySet {
		primary = envPrimary
	}
	if envFallbackSet {
		fallback = envFallback
	}
	if envPrimarySet && !envFallbackSet && upstream.IsDirectValue(primary) {
		fallback = ""
	}

	primaryFlagSet := visited["upstream-proxy"]
	fallbackFlagSet := visited["fallback-proxy"]
	if primaryFlagSet {
		primary = primaryFlag
	}
	if fallbackFlagSet {
		fallback = fallbackFlag
	}
	if primaryFlagSet && !fallbackFlagSet && upstream.IsDirectValue(primary) {
		fallback = ""
	}
	return upstream.Config{Primary: primary, Fallback: fallback}
}
