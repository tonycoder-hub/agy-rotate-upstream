package deploy

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDefaultShimByteForByteUnchanged 验证未开启 --endpoint / --hakimi 时默认脚本与 main 逐字节一致。
func TestDefaultShimByteForByteUnchanged(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		remote bool
		digest string
	}{
		{"direct", false, "f5427d09caa16579178f770f60a14c55c5ba17721ba949a979fbfb2e908a9726"},
		{"proxy", false, "645a308334c0858c67f728ec208ec4736eb04d5e4e73bd50d0d62af1ba46fc33"},
		{"direct", true, "064fc74ef1d5a2611716e4a51a8a71d60cdebf2669bd8b9d2a74e9db3ed350dd"},
	} {
		p := ShimParams{RealAgy: "/opt/homebrew/bin/agy", ProxyAddr: "127.0.0.1:18121", TerminalMode: tc.mode, RemoteMode: tc.remote}
		if tc.remote {
			p.AgentBinary, p.ClientConfigDir = "/opt/bin/agy-rotate", "/tmp/fixture client"
		}
		script, err := Shim(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(script))); got != tc.digest {
			t.Errorf("默认脚本发生变化：mode=%s remote=%t sha256=%s want=%s", tc.mode, tc.remote, got, tc.digest)
		}
	}
}

func TestHakimiShimLocalAndRemote(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("需要 curl")
	}
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer healthy.Close()
	up := strings.TrimPrefix(healthy.URL, "http://")

	remoteAgent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte(`{"ok":true,"mode":"remote_agent"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer remoteAgent.Close()
	agentUp := strings.TrimPrefix(remoteAgent.URL, "http://")

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	down := ln.Addr().String()
	ln.Close()

	run := func(p ShimParams, extraEnv []string, args ...string) (string, int) {
		dir := t.TempDir()
		fake := filepath.Join(dir, "real-agy")
		if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"cc=$CLOUD_CODE_URL ai=$AICODE_ENDPOINT_URL hp=$HTTPS_PROXY args=$*\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		p.RealAgy = fake
		script, err := Shim(p)
		if err != nil {
			t.Fatal(err)
		}
		parsed, ok := ParseShim([]byte(script))
		if !ok || parsed.HakimiMode != p.HakimiMode || parsed.TerminalMode != p.TerminalMode {
			t.Fatalf("ParseShim mismatch: got %+v ok=%v want %+v", parsed, ok, p)
		}
		shim := filepath.Join(dir, "agy")
		if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(shim, args...)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, extraEnv...)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		return strings.TrimSpace(string(out)), code
	}

	// 1. 本机哈基米模式：走 CLOUD_CODE_URL，不设 HTTPS_PROXY
	out, code := run(ShimParams{ProxyAddr: up, TerminalMode: TerminalModeEndpoint, HakimiMode: true}, nil, "-p", "hi")
	if code != 0 || out != "cc=http://"+up+" ai= hp= args=-p hi" {
		t.Fatalf("local hakimi got (%d) %q", code, out)
	}
	// 2. 默认阻止 agy logout（与上游 PR #24 一致返回退出码 1）
	out, code = run(ShimParams{ProxyAddr: up, TerminalMode: TerminalModeEndpoint, HakimiMode: true}, nil, "logout")
	if code != 1 || !strings.Contains(out, "已阻止 'agy logout'") {
		t.Fatalf("logout should be blocked with code 1, got (%d) %q", code, out)
	}
	// 3. AGY_ROTATE_ALLOW_LOGOUT=1 放行
	out, code = run(ShimParams{ProxyAddr: up, TerminalMode: TerminalModeEndpoint, HakimiMode: true}, []string{"AGY_ROTATE_ALLOW_LOGOUT=1"}, "logout")
	if code != 0 || !strings.Contains(out, "args=logout") {
		t.Fatalf("allow logout failed: (%d) %q", code, out)
	}
	// 4. 远程哈基米模式：复用常驻 agent（要求 /healthz 包含 remote_agent 标识）
	out, code = run(ShimParams{ProxyAddr: agentUp, TerminalMode: TerminalModeEndpoint, RemoteMode: true, HakimiMode: true}, nil, "-p", "hi")
	if code != 0 || out != "cc=http://"+agentUp+" ai= hp= args=-p hi" {
		t.Fatalf("remote hakimi persistent agent failed: (%d) %q", code, out)
	}
	// 4b. 远程哈基米模式：普通本机代理（仅返回 {"ok":true}）不得被误认为常驻 agent
	out, code = run(ShimParams{ProxyAddr: up, TerminalMode: TerminalModeEndpoint, RemoteMode: true, HakimiMode: true}, nil, "-p", "hi")
	if code == 0 || !strings.Contains(out, "常驻本地 agent") {
		t.Fatalf("remote hakimi must reject local proxy healthz without remote_agent, got (%d) %q", code, out)
	}
	// 5. 远程哈基米模式：常驻 agent 未运行必须报错退出，不静默回退临时端口，且错误输出含完整地址及合法 UTF-8
	out, code = run(ShimParams{ProxyAddr: down, TerminalMode: TerminalModeEndpoint, RemoteMode: true, HakimiMode: true}, nil, "-p", "hi")
	if code == 0 || !strings.Contains(out, "常驻本地 agent") || !strings.Contains(out, "--listen "+down+"）") {
		t.Fatalf("remote hakimi should fail with intact proxy addr when persistent agent is down, got (%d) %q", code, out)
	}

	// 6. 非哈基米远程 --endpoint 模式：临时本地 agent 启动后走 CLOUD_CODE_URL，不设 HTTPS_PROXY
	dir := t.TempDir()
	fakeAgy := filepath.Join(dir, "real-agy")
	if err := os.WriteFile(fakeAgy, []byte("#!/bin/sh\necho \"cc=$CLOUD_CODE_URL hp=$HTTPS_PROXY args=$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeAgent := filepath.Join(dir, "fake-agent")
	if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\necho AGY_ROTATE_AGENT_LISTEN=127.0.0.1:19988\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	epScript, err := Shim(ShimParams{
		RealAgy: fakeAgy, ProxyAddr: up, TerminalMode: TerminalModeEndpoint,
		RemoteMode: true, HakimiMode: false, ClientConfigDir: filepath.Join(dir, "cfg"), AgentBinary: fakeAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	epShim := filepath.Join(dir, "agy-ep")
	if err := os.WriteFile(epShim, []byte(epScript), 0o755); err != nil {
		t.Fatal(err)
	}
	epCmd := exec.Command(epShim, "-p", "hi")
	epCmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	epOut, err := epCmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(epOut)) != "cc=http://127.0.0.1:19988 hp= args=-p hi" {
		t.Fatalf("remote --endpoint got err=%v out=%q", err, string(epOut))
	}
}

func TestComposeAllowFreeTriState(t *testing.T) {
	// 默认不传 AllowFree 时不输出 AGY_ROTATE_ALLOW_FREE
	def, err := Compose(ComposeParams{Image: "agy-rotate:local", WebPort: 18120, ProxyPort: 18121, TZ: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(def, "AGY_ROTATE_ALLOW_FREE") || strings.Contains(def, "AGY_ROTATE_HAKIMI") {
		t.Fatalf("default compose should not emit hakimi/allow-free vars:\n%s", def)
	}
	// --hakimi --allow-free=false 必须显式写出 AGY_ROTATE_ALLOW_FREE: "false"
	f := false
	explicitFalse, err := Compose(ComposeParams{
		Image: "agy-rotate:local", WebPort: 18120, ProxyPort: 18121, TZ: "UTC",
		HakimiMode: true, AllowFree: &f, QuotaMode: "composite",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(explicitFalse, `AGY_ROTATE_HAKIMI: "true"`) ||
		!strings.Contains(explicitFalse, `AGY_ROTATE_ALLOW_FREE: "false"`) ||
		!strings.Contains(explicitFalse, `AGY_ROTATE_QUOTA_MODE: "composite"`) {
		t.Fatalf("compose tri-state allow-free=false failed:\n%s", explicitFalse)
	}
}
