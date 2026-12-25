package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/riba2534/agy-rotate/deploy"
	"github.com/riba2534/agy-rotate/internal/auth"
	"github.com/riba2534/agy-rotate/internal/certs"
	"github.com/riba2534/agy-rotate/internal/fsutil"
	"github.com/riba2534/agy-rotate/internal/gateway"
	"github.com/riba2534/agy-rotate/internal/googleapi"
	"github.com/riba2534/agy-rotate/internal/oauthprofile"
	"github.com/riba2534/agy-rotate/internal/upstream"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func cmdSetup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	dir := fs.String("dir", filepath.Join(homeDir(), ".config", "agy-rotate-docker"), "部署目录")
	image := fs.String("image", "agy-rotate:local", "镜像名")
	tz := fs.String("tz", "Asia/Singapore", "容器时区")
	remote := fs.Bool("remote", envBool("AGY_ROTATE_REMOTE_ENABLED", false), "启用中心远程网关")
	publicURL := fs.String("public-url", envOr("AGY_ROTATE_PUBLIC_URL", ""), "中心网关公开 HTTPS 地址")
	adminPassword := fs.String("admin-password", "", "管理员初始密码（只用于生成哈希）")
	bootstrapToken := fs.String("bootstrap-token", "", "机器注册 token，省略时自动生成")
	webPort := fs.Int("web-port", envInt("AGY_ROTATE_WEB_PORT", defaultWebPort), "看板端口")
	proxyPort := fs.Int("proxy-port", envInt("AGY_ROTATE_PROXY_PORT", defaultProxyPort), "代理端口")
	webBind := fs.String("web-bind", envOr("AGY_ROTATE_WEB_BIND", "127.0.0.1"), "看板宿主机绑定地址")
	proxyBind := fs.String("proxy-bind", envOr("AGY_ROTATE_PROXY_BIND", "127.0.0.1"), "代理宿主机绑定地址")
	upstreamProxy := fs.String("upstream-proxy", "", "上游出网代理地址（写入 .env，支持 http/https/socks5/socks5h，direct 清除）")
	fallbackProxy := fs.String("fallback-proxy", "", "备用上游出网代理地址（写入 .env，主代理预写建连失败时回退，direct 清除）")
	hakimi := fs.Bool("hakimi", envBool("AGY_ROTATE_HAKIMI", false), "启用哈基米兼容模式")
	allowFree := fs.Bool("allow-free", false, "允许已确认的免费档账号入池（Paid 优先，Free 兜底 Gemini）")
	quotaMode := fs.String("quota-mode", envOr("AGY_ROTATE_QUOTA_MODE", ""), "retrieveUserQuotaSummary 响应模式：default 或 composite")
	_ = fs.Parse(args)
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if qm := strings.ToLower(strings.TrimSpace(*quotaMode)); qm != "" && qm != "default" && qm != "composite" {
		return fmt.Errorf("无效的 --quota-mode %q（仅支持 default 或 composite）", *quotaMode)
	}

	if err := os.MkdirAll(filepath.Join(*dir, "data"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(*dir, 0o700); err != nil {
		return err
	}
	envPath := filepath.Join(*dir, ".env")
	env := readEnvFile(envPath)
	upstreamCfg := resolveUpstreamConfig(
		upstream.Config{
			Primary:  env["AGY_ROTATE_UPSTREAM_PROXY"],
			Fallback: env["AGY_ROTATE_FALLBACK_PROXY"],
		},
		fs, *upstreamProxy, *fallbackProxy,
	)
	setupAvoid := []string{
		net.JoinHostPort(*proxyBind, strconv.Itoa(*proxyPort)),
		net.JoinHostPort(*webBind, strconv.Itoa(*webPort)),
		fmt.Sprintf("127.0.0.1:%d", *proxyPort),
		fmt.Sprintf("127.0.0.1:%d", *webPort),
	}
	primaryUpstream, fallbackUpstream, err := upstream.ParseConfig(upstreamCfg, setupAvoid...)
	if err != nil {
		return fmt.Errorf("上游代理配置无效: %w", err)
	}
	newSetupGoogleClient := func() (*googleapi.Client, error) {
		c := googleapi.New("")
		if primaryUpstream != nil {
			hc, err := upstream.NewHTTPClient(upstreamCfg, 30*time.Second, setupAvoid...)
			if err != nil {
				return nil, err
			}
			c.HTTP = hc
		}
		return c, nil
	}
	secret := env["AGY_ROTATE_CLIENT_SECRET"]
	clientID := strings.TrimSpace(env["AGY_ROTATE_CLIENT_ID"])
	switch {
	case secret != "":
		fmt.Println("沿用 .env 里已有的 client secret")
	case os.Getenv("AGY_ROTATE_CLIENT_SECRET") != "":
		secret = os.Getenv("AGY_ROTATE_CLIENT_SECRET")
		fmt.Println("使用环境变量 AGY_ROTATE_CLIENT_SECRET")
	default:
		// FindAgyBinary 会跳过本工具生成的 shim，保留位于 ~/.local/bin 等目录里的原版 agy，
		// 也不再改动进程级 PATH。
		bin, err := googleapi.FindAgyBinary()
		if err != nil {
			bin, err = oauthprofile.FindOAuthBinary()
		}
		if err != nil {
			return fmt.Errorf("找不到 agy，无法探测 client secret（也可以设置环境变量 AGY_ROTATE_CLIENT_SECRET）：%w", err)
		}
		fmt.Println("从 agy 二进制探测 OAuth client profile：", bin)
		c, err := newSetupGoogleClient()
		if err != nil {
			return err
		}
		profile, profileErr := oauthprofile.Discover(ctx, c.HTTP, c.TokenURL, bin)
		if profileErr == nil {
			secret, clientID = profile.ClientSecret, profile.ClientID
			fmt.Println("已找到新的 OAuth client profile")
		} else {
			secret, err = googleapi.DiscoverSecret(ctx, c.HTTP, c.TokenURL, bin)
			if err != nil {
				return fmt.Errorf("探测 OAuth client profile 失败：%v；探测旧 client secret 也失败：%w", profileErr, err)
			}
			fmt.Println("未找到新的 client ID，沿用默认 client ID")
		}
	}
	// 已有完整 profile 时必须保留它：账号库里的 refresh_token 与签发它的
	// OAuth client 绑定，静默切到当前 agy 的新 client 会让所有旧 token
	// 在 access token 过期后统一返回 unauthorized_client。只有缺少一半
	// profile 时才从当前 agy 补齐。
	if secret == "" || clientID == "" {
		bin, findErr := googleapi.FindAgyBinary()
		if findErr != nil {
			bin, findErr = oauthprofile.FindOAuthBinary()
		}
		if findErr == nil {
			c, err := newSetupGoogleClient()
			if err != nil {
				return err
			}
			if profile, profileErr := oauthprofile.Discover(ctx, c.HTTP, c.TokenURL, bin); profileErr == nil {
				secret, clientID = profile.ClientSecret, profile.ClientID
				fmt.Println("已根据当前 agy 更新 OAuth client profile")
			}
		}
	}
	env["AGY_ROTATE_CLIENT_SECRET"] = secret
	if clientID != "" {
		env["AGY_ROTATE_CLIENT_ID"] = clientID
	}
	env["AGY_ROTATE_UID"] = strconv.Itoa(os.Getuid())
	env["AGY_ROTATE_GID"] = strconv.Itoa(os.Getgid())
	if primaryUpstream != nil {
		env["AGY_ROTATE_UPSTREAM_PROXY"] = primaryUpstream.String()
		if fallbackUpstream != nil {
			env["AGY_ROTATE_FALLBACK_PROXY"] = fallbackUpstream.String()
		} else {
			delete(env, "AGY_ROTATE_FALLBACK_PROXY")
		}
	} else {
		delete(env, "AGY_ROTATE_UPSTREAM_PROXY")
		delete(env, "AGY_ROTATE_FALLBACK_PROXY")
	}
	if *remote {
		env["AGY_ROTATE_REMOTE_ENABLED"] = "true"
		if strings.TrimSpace(*publicURL) != "" {
			env["AGY_ROTATE_PUBLIC_URL"] = strings.TrimRight(strings.TrimSpace(*publicURL), "/")
		}
		if strings.TrimSpace(*adminPassword) != "" {
			h, err := auth.HashPassword(*adminPassword)
			if err != nil {
				return fmt.Errorf("生成管理员密码哈希: %w", err)
			}
			env["AGY_ROTATE_ADMIN_PASSWORD_HASH"] = h
			delete(env, "AGY_ROTATE_ADMIN_PASSWORD")
		}
		if strings.TrimSpace(env["AGY_ROTATE_ADMIN_PASSWORD_HASH"]) == "" {
			return errors.New("启用远程网关时需要 --admin-password 或已有 AGY_ROTATE_ADMIN_PASSWORD_HASH")
		}
		if strings.TrimSpace(*bootstrapToken) == "" {
			*bootstrapToken = strings.TrimSpace(env["AGY_ROTATE_BOOTSTRAP_TOKEN"])
		}
		if strings.TrimSpace(*bootstrapToken) == "" {
			generated, genErr := gateway.NewBootstrapToken()
			if genErr != nil {
				return fmt.Errorf("生成机器注册 token: %w", genErr)
			}
			*bootstrapToken = generated
		}
		env["AGY_ROTATE_BOOTSTRAP_TOKEN"] = strings.TrimSpace(*bootstrapToken)
	} else {
		env["AGY_ROTATE_REMOTE_ENABLED"] = "false"
	}
	if err := writeEnvFile(envPath, env); err != nil {
		return err
	}

	var composeAllowFree *bool
	if visited["allow-free"] {
		v := *allowFree
		composeAllowFree = &v
	} else if _, hasEnv := os.LookupEnv("AGY_ROTATE_ALLOW_FREE"); hasEnv {
		v := envBool("AGY_ROTATE_ALLOW_FREE", false)
		composeAllowFree = &v
	}
	compose, err := deploy.Compose(deploy.ComposeParams{
		Image: *image, WebPort: *webPort, ProxyPort: *proxyPort, WebBind: *webBind, ProxyBind: *proxyBind, TZ: *tz,
		PublicURL: env["AGY_ROTATE_PUBLIC_URL"], RemoteEnabled: *remote,
		SessionIdle: envOr("AGY_ROTATE_SESSION_IDLE", "30m"), AllowedTargets: envOr("AGY_ROTATE_ALLOWED_TARGETS", certs.DailyHost),
		HakimiMode: *hakimi, AllowFree: composeAllowFree, QuotaMode: strings.TrimSpace(*quotaMode),
	})
	if err != nil {
		return err
	}
	composePath := filepath.Join(*dir, "compose.yaml")
	if err := fsutil.WriteFile(composePath, []byte(compose), 0o644); err != nil {
		return err
	}
	if upstream.IsLoopbackURL(primaryUpstream) || upstream.IsLoopbackURL(fallbackUpstream) {
		fmt.Fprintf(os.Stderr, "提示：已配置指向本机回环地址的上游代理；若通过 Docker Compose 默认桥接网络运行容器，容器内的 127.0.0.1/localhost 指向容器自身，请按需改用 host.docker.internal 或宿主机可达地址（直接宿主机运行 agy-rotate serve 时可忽略）。\n")
	}
	if *remote {
		fmt.Printf("机器注册 token（只显示这一次）：%s\n", env["AGY_ROTATE_BOOTSTRAP_TOKEN"])
	}
	fmt.Printf(`已写入 %s
  compose.yaml、.env（0600）、data/（0700）
下一步：
  1. 在仓库里构建镜像：make image
  2. 启动服务：docker compose -f %s up -d
  3. 导入账号或在看板上添加账号：http://127.0.0.1:%d
  4. 安装 agy 包装脚本：agy-rotate shim install
`, *dir, composePath, *webPort)
	return nil
}
