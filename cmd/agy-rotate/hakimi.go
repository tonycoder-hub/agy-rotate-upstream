package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const defaultHakimiAppPath = "/Applications/哈基米.app"

func cmdHakimi(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("用法：agy-rotate hakimi env [--proxy 地址] [--aicode 地址] | hakimi launch [--app 路径] [--proxy 地址] [--aicode 地址] [--sandbox-dir 目录] [--wait]")
	}
	switch args[0] {
	case "env":
		return cmdHakimiEnv(args[1:])
	case "launch":
		return cmdHakimiLaunch(ctx, args[1:])
	default:
		return fmt.Errorf("未知 hakimi 操作 %q（支持 env、launch）", args[0])
	}
}

func validateLoopbackListenAddr(raw, label string) (string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("%s 地址 %q 格式无效（应为 127.0.0.1:端口）：%w", label, raw, err)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", fmt.Errorf("%s 端口无效：%q", label, port)
	}
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "localhost", "::1":
		return net.JoinHostPort(strings.ToLower(strings.TrimSpace(host)), strconv.FormatUint(p, 10)), nil
	default:
		return "", fmt.Errorf("%s 必须是本机回环地址（127.0.0.1、localhost 或 ::1），收到 %q", label, host)
	}
}

func cmdHakimiEnv(args []string) error {
	fs := flag.NewFlagSet("hakimi env", flag.ContinueOnError)
	proxy := fs.String("proxy", proxyAddr(), "本机 Cloud Code 代理回环地址")
	aicode := fs.String("aicode", "", "可选：本机 AICode 代理回环地址（默认不注入）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ccpa, err := validateLoopbackListenAddr(*proxy, "proxy")
	if err != nil {
		return err
	}
	ai, err := validateLoopbackListenAddr(*aicode, "aicode")
	if err != nil {
		return err
	}
	fmt.Printf("export CLOUD_CODE_URL='http://%s'\n", ccpa)
	if ai != "" {
		fmt.Printf("export AICODE_ENDPOINT_URL='http://%s'\n", ai)
	}
	return nil
}

// validateSandboxDir 严格校验沙盒目录绝不与真实 HOME、~/.gemini 或正式 Antigravity 数据目录重叠。
func validateSandboxDir(raw, realHome string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("sandbox-dir 不能为空")
	}
	abs, err := filepath.Abs(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if abs == "/" || abs == "/tmp" || abs == "/var" || abs == "/Users" {
		return "", fmt.Errorf("拒绝使用系统顶层目录作为沙盒：%s", abs)
	}
	if realHome != "" {
		homeClean := filepath.Clean(realHome)
		protected := []string{
			homeClean,
			filepath.Join(homeClean, ".gemini"),
			filepath.Join(homeClean, "Library"),
			filepath.Join(homeClean, "Library", "Application Support"),
			filepath.Join(homeClean, "Library", "Application Support", "Antigravity"),
			filepath.Join(homeClean, "Library", "Application Support", "AntigravityContextMeter"),
		}
		for _, p := range protected {
			if abs == p {
				return "", fmt.Errorf("拒绝使用受保护路径作为沙盒：%s", abs)
			}
			// 禁止把沙盒直接放在 ~/.gemini 或正式 Antigravity 数据目录内部
			if p != homeClean && p != filepath.Join(homeClean, "Library") && p != filepath.Join(homeClean, "Library", "Application Support") {
				if strings.HasPrefix(abs+string(os.PathSeparator), p+string(os.PathSeparator)) {
					return "", fmt.Errorf("沙盒目录 %s 不能位于受保护目录 %s 内", abs, p)
				}
			}
		}
	}
	return abs, nil
}

// buildHakimiLaunchSpec 构造启动哈基米.app 的可执行路径、参数与隔离环境变量（纯函数便于单测）。
// 注意：macOS 同用户下 --sandbox-dir 实现进程/单实例锁/用户数据目录/配置目录与文件令牌隔离，
// 不会影响正在运行的正式哈基米实例；但系统级 macOS Login Keychain 仍属于当前登录会话。
func buildHakimiLaunchSpec(appPath, ccpaAddr, aicodeAddr, sandboxDir, realHome string, baseEnv []string) (bin string, args []string, env []string, err error) {
	trimmedApp := strings.TrimSpace(appPath)
	if trimmedApp == "" {
		trimmedApp = defaultHakimiAppPath
	}
	appClean := filepath.Clean(trimmedApp)
	checkApp := appClean
	if resolved, rerr := filepath.EvalSymlinks(appClean); rerr == nil {
		checkApp = resolved
	}
	lowerApp := strings.ToLower(checkApp)
	if lowerApp == "/applications/antigravity.app" || strings.HasPrefix(lowerApp, "/applications/antigravity.app/") {
		return "", nil, nil, errors.New("拒绝直接对官方 /Applications/Antigravity.app 使用 hakimi launch，请指向 /Applications/哈基米.app")
	}
	bin = filepath.Join(appClean, "Contents", "MacOS", "Antigravity")

	envMap := map[string]string{}
	for _, kv := range baseEnv {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	// 移除可能污染子进程 Electron 行为的变量
	for _, drop := range []string{
		"ELECTRON_RUN_AS_NODE", "ELECTRON_NO_ASAR", "NODE_OPTIONS",
		"HAKIMI_NETWORK_ORIGINAL_ENV", "AICODE_ENDPOINT_URL",
	} {
		delete(envMap, drop)
	}
	envMap["CLOUD_CODE_URL"] = "http://" + ccpaAddr
	if aicodeAddr != "" {
		envMap["AICODE_ENDPOINT_URL"] = "http://" + aicodeAddr
	}

	if sandboxDir != "" {
		sb, serr := validateSandboxDir(sandboxDir, realHome)
		if serr != nil {
			return "", nil, nil, serr
		}
		sbHome := filepath.Join(sb, "home")
		sbUserData := filepath.Join(sb, "user-data")
		sbAgDir := filepath.Join(sbHome, ".gemini", "antigravity")
		sbMeterState := filepath.Join(sb, "meter-state")
		sbTmp := filepath.Join(sb, "tmp")

		args = append(args, "--user-data-dir="+sbUserData)
		envMap["HOME"] = sbHome
		envMap["AG_DIR"] = sbAgDir
		envMap["AG_METER_STATE_DIR"] = sbMeterState
		envMap["XDG_CONFIG_HOME"] = filepath.Join(sbHome, ".config")
		envMap["XDG_DATA_HOME"] = filepath.Join(sbHome, ".local", "share")
		envMap["XDG_CACHE_HOME"] = filepath.Join(sbHome, ".cache")
		envMap["TMPDIR"] = sbTmp
		// 强制 language_server 使用沙盒内文件令牌存储，不读写正式登录钥匙串槽位。
		envMap["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] = "1"
	}

	env = make([]string, 0, len(envMap))
	for k, v := range envMap {
		env = append(env, k+"="+v)
	}
	return bin, args, env, nil
}

func cmdHakimiLaunch(ctx context.Context, args []string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("hakimi launch 目前仅支持 macOS（/Applications/哈基米.app）")
	}
	fs := flag.NewFlagSet("hakimi launch", flag.ContinueOnError)
	appPath := fs.String("app", defaultHakimiAppPath, "哈基米.app 路径")
	proxy := fs.String("proxy", proxyAddr(), "本机 Cloud Code 代理回环地址")
	aicode := fs.String("aicode", "", "可选：本机 AICode 代理回环地址（默认不注入）")
	sandboxDir := fs.String("sandbox-dir", "", "可选：隔离沙盒根目录（不与正在运行的正式哈基米实例共享进程/锁/数据目录）")
	wait := fs.Bool("wait", false, "等待应用进程退出")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ccpa, err := validateLoopbackListenAddr(*proxy, "proxy")
	if err != nil {
		return err
	}
	ai, err := validateLoopbackListenAddr(*aicode, "aicode")
	if err != nil {
		return err
	}
	if err := probeProxyHealthAddr(ctx, ccpa); err != nil {
		return fmt.Errorf("本机代理 http://%s 未就绪（%w），请先启动 agy-rotate serve --hakimi 或常驻 agent", ccpa, err)
	}

	bin, cmdArgs, env, err := buildHakimiLaunchSpec(*appPath, ccpa, ai, *sandboxDir, homeDir(), os.Environ())
	if err != nil {
		return err
	}
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("找不到哈基米可执行文件 %s：%w", bin, err)
	}
	if *sandboxDir != "" {
		sb, err := validateSandboxDir(*sandboxDir, homeDir())
		if err != nil {
			return err
		}
		for _, sub := range []string{
			filepath.Join(sb, "home", ".gemini", "antigravity"),
			filepath.Join(sb, "home", ".config"),
			filepath.Join(sb, "home", ".local", "share"),
			filepath.Join(sb, "home", ".cache"),
			filepath.Join(sb, "user-data"),
			filepath.Join(sb, "meter-state"),
			filepath.Join(sb, "tmp"),
		} {
			if err := os.MkdirAll(sub, 0o700); err != nil {
				return fmt.Errorf("创建沙盒目录 %s 失败：%w", sub, err)
			}
		}
	}

	cmd := exec.Command(bin, cmdArgs...)
	cmd.Env = env
	if *wait {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动哈基米失败：%w", err)
	}
	fmt.Printf("已启动哈基米（PID=%d，CLOUD_CODE_URL=http://%s", cmd.Process.Pid, ccpa)
	if ai != "" {
		fmt.Printf("，AICODE_ENDPOINT_URL=http://%s", ai)
	}
	if *sandboxDir != "" {
		abs, _ := filepath.Abs(*sandboxDir)
		fmt.Printf("，sandbox=%s", abs)
	}
	fmt.Println("）")
	return nil
}

func probeProxyHealthAddr(ctx context.Context, addr string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := localHTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
