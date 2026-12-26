package deploy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposeRendersPortsOnLoopback(t *testing.T) {
	out, err := Compose(ComposeParams{Image: "agy-rotate:local", WebPort: 18120, ProxyPort: 18121, TZ: "Asia/Singapore"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"127.0.0.1:18120:18120"`, `"127.0.0.1:18121:18121"`, "AGY_ROTATE_PUBLIC_URL: http://127.0.0.1:18120", "image: agy-rotate:local", "./data:/data"} {
		if !strings.Contains(out, want) {
			t.Errorf("compose 缺少 %q", want)
		}
	}
}

func TestComposeRendersRemoteGatewaySettings(t *testing.T) {
	out, err := Compose(ComposeParams{Image: "agy-rotate:local", WebPort: 18130, ProxyPort: 18131, TZ: "Asia/Singapore", PublicURL: "https://agy.home.example:23333", RemoteEnabled: true, SessionIdle: "30m", AllowedTargets: "daily-cloudcode-pa.googleapis.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"AGY_ROTATE_PUBLIC_URL: https://agy.home.example:23333", "AGY_ROTATE_REMOTE_ENABLED: true", "AGY_ROTATE_SESSION_IDLE: 30m", "AGY_ROTATE_ALLOWED_TARGETS: daily-cloudcode-pa.googleapis.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("compose 缺少 %q", want)
		}
	}
}

// runShim 用假的原版 agy（打印参数和 HTTPS_PROXY）执行包装脚本。
func runShim(t *testing.T, proxyAddr, mode string, env []string, args ...string) string {
	t.Helper()
	dir := t.TempDir()
	fake := filepath.Join(dir, "real agy")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"proxy=$HTTPS_PROXY args=$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script, err := Shim(ShimParams{RealAgy: fake, ProxyAddr: proxyAddr, TerminalMode: mode})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ParseShim([]byte(script)); !ok {
		t.Fatal("生成的脚本无法通过 ParseShim 校验")
	}
	shim := filepath.Join(dir, "agy")
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shim, args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HTTPS_PROXY="}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shim 执行失败: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestShim(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("需要 curl")
	}
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer healthy.Close()
	up := strings.TrimPrefix(healthy.URL, "http://")

	// 找一个没人监听的端口模拟服务不在线
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	down := ln.Addr().String()
	ln.Close()

	cases := []struct {
		name, addr, mode string
		env              []string
		args             []string
		want             string
	}{
		{"终端模式走代理", up, "proxy", nil, []string{"-p", "hi"}, "proxy=http://" + up + " args=-p hi"},
		{"CA 未信任时终端直连", up, "direct", nil, []string{"-p", "hi"}, "proxy= args=-p hi"},
		{"ACP 加 endpoint", up, "direct", nil, []string{"acp", "--x"}, "proxy= args=acp --cloud_code_endpoint http://" + up + " --x"},
		{"ACP 已指定 endpoint 不重复加", up, "proxy", nil, []string{"acp", "--cloud_code_endpoint", "http://other"}, "proxy= args=acp --cloud_code_endpoint http://other"},
		{"服务不在线直连", down, "proxy", nil, []string{"acp"}, "proxy= args=acp"},
		{"BYPASS 直连", up, "proxy", []string{"AGY_ROTATE_BYPASS=1"}, []string{"-p", "hi"}, "proxy= args=-p hi"},
		{"环境代理不影响健康检查", up, "proxy", []string{"http_proxy=http://" + down, "HTTP_PROXY=http://" + down, "ALL_PROXY=http://" + down}, []string{"-p", "hi"}, "proxy=http://" + up + " args=-p hi"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := runShim(t, c.addr, c.mode, c.env, c.args...); got != c.want {
				t.Fatalf("got %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestShimQuotesPathsAndParsesBack(t *testing.T) {
	want := ShimParams{RealAgy: "/tmp/it's/a'g'y", ProxyAddr: "127.0.0.1:1", TerminalMode: "proxy"}
	out, err := Shim(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `REAL_AGY='/tmp/it'\''s/a'\''g'\''y'`) {
		t.Fatalf("路径没有正确转义:\n%s", out)
	}
	if got, ok := ParseShim([]byte(out)); !ok || got != want {
		t.Fatalf("ParseShim = %+v, %v; want %+v", got, ok, want)
	}
	// CRLF 换行仍可正确识别并回读参数
	crlf := strings.ReplaceAll(out, "\n", "\r\n")
	if got, ok := ParseShim([]byte(crlf)); !ok || got != want {
		t.Fatalf("ParseShim(CRLF) = %+v, %v; want %+v", got, ok, want)
	}
	// 远程与 endpoint 包装脚本均可回读
	remoteWant := ShimParams{
		RealAgy:         "/usr/local/bin/agy",
		TerminalMode:    TerminalModeEndpoint,
		RemoteMode:      true,
		ClientConfigDir: "/tmp/client cfg",
		AgentBinary:     "/usr/local/bin/agy-rotate",
	}
	remoteOut, err := Shim(remoteWant)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ParseShim([]byte(remoteOut)); !ok || got != remoteWant {
		t.Fatalf("ParseShim(remote) = %+v, %v; want %+v", got, ok, remoteWant)
	}
	// 合法 Unix 路径包含字面换行时，shq 保留换行，ParseShim 仍须正确识别并完整回读
	nlWant := ShimParams{
		RealAgy:      "/tmp/a\nb/agy",
		ProxyAddr:    "127.0.0.1:18121",
		TerminalMode: "direct",
	}
	nlOut, err := Shim(nlWant)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ParseShim([]byte(nlOut)); !ok || got != nlWant {
		t.Fatalf("ParseShim(newline path) = %+v, %v; want %+v", got, ok, nlWant)
	}
}

func TestParseShimRejectsForeignAndMalformed(t *testing.T) {
	rejects := []struct {
		name string
		data []byte
	}{
		{"缺少标记", []byte("#!/bin/sh\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"第三方包装脚本在后续注释提及标记", []byte("#!/bin/sh\n# third-party wrapper\n# mentions # agy-rotate shim\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\nexec /usr/local/bin/agy \"$@\"\n")},
		{"echo 字符串里包含标记", []byte("#!/bin/sh\necho '# agy-rotate shim'\nexec /usr/local/bin/agy \"$@\"\n")},
		{"第二行带多余后缀", []byte("#!/bin/sh\n# agy-rotate shim (custom)\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"非 #!/bin/sh 头部", []byte("#!/bin/bash\n# agy-rotate shim\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"仅有两行头部缺少核心赋值", []byte("#!/bin/sh\n# agy-rotate shim\n")},
		{"缺少 PROXY 赋值", []byte("#!/bin/sh\n# agy-rotate shim\nREAL_AGY='/x'\nTERMINAL_MODE='direct'\n")},
		{"缺少 TERMINAL_MODE 赋值", []byte("#!/bin/sh\n# agy-rotate shim\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\n")},
		{"REAL_AGY 为空单引号", []byte("#!/bin/sh\n# agy-rotate shim\nREAL_AGY=''\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"REAL_AGY 使用非 shq 双引号空串", []byte("#!/bin/sh\n# agy-rotate shim\nREAL_AGY=\"\"\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"首行包含多余回车 \\r\\r\\n", []byte("#!/bin/sh\r\r\n# agy-rotate shim\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"标记行包含多余回车 \\r\\r\\n", []byte("#!/bin/sh\n# agy-rotate shim\r\r\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"赋值行包含多余回车 \\r\\r\\n", []byte("#!/bin/sh\n# agy-rotate shim\nREAL_AGY='/x'\r\r\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"包含 NUL 字节的伪造文件", []byte("#!/bin/sh\n# agy-rotate shim\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n\x00ELF")},
		{"二进制文件内含标记字节", []byte("\x7fELF\x00# agy-rotate shim\nREAL_AGY='/x'\nPROXY='127.0.0.1:1'\nTERMINAL_MODE='direct'\n")},
		{"缺少首行换行", []byte("#!/bin/sh # agy-rotate shim")},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := ParseShim(tc.data); ok {
				t.Fatalf("%s 不应识别为本工具生成的包装脚本", tc.name)
			}
		})
	}
}

func TestShimProtectsLogout(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "real-agy")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"ran:$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	down := ln.Addr().String()
	ln.Close()

	script, err := Shim(ShimParams{RealAgy: fake, ProxyAddr: down, TerminalMode: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "agy")
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	run := func(env []string, args ...string) (string, error) {
		cmd := exec.Command(shim, args...)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	t.Run("默认阻止 agy logout", func(t *testing.T) {
		out, err := run(nil, "logout")
		if err == nil {
			t.Fatalf("预期被阻止，却执行成功: %s", out)
		}
		if strings.Contains(out, "ran:") {
			t.Fatalf("不应执行原版 agy: %s", out)
		}
		if !strings.Contains(out, "AGY_ROTATE_ALLOW_LOGOUT=1") {
			t.Fatalf("提示缺少放行说明: %s", out)
		}
	})
	t.Run("AGY_ROTATE_ALLOW_LOGOUT=1 允许登出", func(t *testing.T) {
		out, err := run([]string{"AGY_ROTATE_ALLOW_LOGOUT=1"}, "logout")
		if err != nil || out != "ran:logout" {
			t.Fatalf("got (%q, %v), want (ran:logout, nil)", out, err)
		}
	})
	t.Run("AGY_ROTATE_BYPASS=1 允许登出", func(t *testing.T) {
		out, err := run([]string{"AGY_ROTATE_BYPASS=1"}, "logout")
		if err != nil || out != "ran:logout" {
			t.Fatalf("got (%q, %v), want (ran:logout, nil)", out, err)
		}
	})
	t.Run("非 logout 子命令不受影响", func(t *testing.T) {
		out, err := run(nil, "-p", "logout")
		if err != nil || out != "ran:-p logout" {
			t.Fatalf("got (%q, %v), want (ran:-p logout, nil)", out, err)
		}
	})
}

func TestShimRemoteCleansTempFiles(t *testing.T) {
	run := func(t *testing.T, agentBody string, wantOK bool) {
		t.Helper()
		dir := t.TempDir()
		tmpDir := filepath.Join(dir, "tmp")
		if err := os.MkdirAll(tmpDir, 0o700); err != nil {
			t.Fatal(err)
		}
		fakeAgy := filepath.Join(dir, "real-agy")
		if err := os.WriteFile(fakeAgy, []byte("#!/bin/sh\necho \"ok:$*\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		fakeAgent := filepath.Join(dir, "fake-agent")
		if err := os.WriteFile(fakeAgent, []byte(agentBody), 0o755); err != nil {
			t.Fatal(err)
		}
		script, err := Shim(ShimParams{
			RealAgy:         fakeAgy,
			ProxyAddr:       "127.0.0.1:18121",
			TerminalMode:    "direct",
			RemoteMode:      true,
			ClientConfigDir: filepath.Join(dir, "cfg"),
			AgentBinary:     fakeAgent,
		})
		if err != nil {
			t.Fatal(err)
		}
		shim := filepath.Join(dir, "agy")
		if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(shim, "-p", "hi")
		// 带尾随斜杠，覆盖 macOS TMPDIR 常见格式
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + tmpDir + "/"}
		out, err := cmd.CombinedOutput()
		if wantOK && err != nil {
			t.Fatalf("shim 执行失败: %v\n%s", err, out)
		}
		if !wantOK && err == nil {
			t.Fatalf("预期 shim 失败，却返回成功:\n%s", out)
		}
		entries, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("TMPDIR 残留临时文件: %v", names)
		}
	}

	t.Run("正常退出不残留临时文件", func(t *testing.T) {
		run(t, "#!/bin/sh\necho AGY_ROTATE_AGENT_LISTEN=127.0.0.1:19999\nsleep 10\n", true)
	})
	t.Run("agent 启动失败也不残留临时文件", func(t *testing.T) {
		run(t, "#!/bin/sh\necho boom >&2\nexit 1\n", false)
	})
	t.Run("TMPDIR 尚不存在时先创建且退出后不残留", func(t *testing.T) {
		dir := t.TempDir()
		missingTmp := filepath.Join(dir, "nested", "tmp")
		fakeAgy := filepath.Join(dir, "real-agy")
		if err := os.WriteFile(fakeAgy, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		fakeAgent := filepath.Join(dir, "fake-agent")
		if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\necho AGY_ROTATE_AGENT_LISTEN=127.0.0.1:19999\nsleep 10\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		script, err := Shim(ShimParams{
			RealAgy:         fakeAgy,
			ProxyAddr:       "127.0.0.1:18121",
			TerminalMode:    "direct",
			RemoteMode:      true,
			ClientConfigDir: filepath.Join(dir, "cfg"),
			AgentBinary:     fakeAgent,
		})
		if err != nil {
			t.Fatal(err)
		}
		shim := filepath.Join(dir, "agy")
		if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(shim, "-p", "hi")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + missingTmp}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("shim 执行失败: %v\n%s", err, out)
		}
		entries, err := os.ReadDir(missingTmp)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("missingTmp 残留文件: %d", len(entries))
		}
	})
}
