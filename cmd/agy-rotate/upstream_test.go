package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/riba2534/agy-rotate/internal/client"
	"github.com/riba2534/agy-rotate/internal/upstream"
)

func TestSetupUpstreamProxyEnvPersistenceAndIsolation(t *testing.T) {
	// 彻底隔离 PATH/HOME/OAuth profile，确保测试纯离线不触发真实网络探测。
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	t.Setenv("AGY_ROTATE_CLIENT_SECRET", "test-secret")
	t.Setenv("AGY_ROTATE_CLIENT_ID", "test-client-id")
	t.Setenv("AGY_ROTATE_UPSTREAM_PROXY", "")
	t.Setenv("AGY_ROTATE_FALLBACK_PROXY", "")
	dir := filepath.Join(t.TempDir(), "deploy")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// 预先写入含完整 profile 的 .env，避免 setup 走补齐分支。
	if err := writeEnvFile(filepath.Join(dir, ".env"), map[string]string{
		"AGY_ROTATE_CLIENT_ID":     "test-client-id",
		"AGY_ROTATE_CLIENT_SECRET": "test-secret",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. 写入带凭据和 $ 符号的上游代理及备用代理：
	// 必须落在 0600 .env 中，且绝不泄露到 0644 compose.yaml。
	err := cmdSetup(context.Background(), []string{
		"-dir", dir,
		"-upstream-proxy", "http://alice:p$ss@127.0.0.1:19852",
		"-fallback-proxy", "socks5h://127.0.0.1:7890",
	})
	if err != nil {
		t.Fatalf("cmdSetup failed: %v", err)
	}
	envPath := filepath.Join(dir, ".env")
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf(".env perm = %04o, want 0600", perm)
	}
	env := readEnvFile(envPath)
	if got := env["AGY_ROTATE_UPSTREAM_PROXY"]; got != "http://alice:p$ss@127.0.0.1:19852" {
		t.Fatalf("AGY_ROTATE_UPSTREAM_PROXY = %q", got)
	}
	if got := env["AGY_ROTATE_FALLBACK_PROXY"]; got != "socks5h://127.0.0.1:7890" {
		t.Fatalf("AGY_ROTATE_FALLBACK_PROXY = %q", got)
	}
	composeRaw, err := os.ReadFile(filepath.Join(dir, "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(composeRaw), "p$ss") || strings.Contains(string(composeRaw), "19852") || strings.Contains(string(composeRaw), "AGY_ROTATE_UPSTREAM_PROXY") {
		t.Fatalf("compose.yaml must not contain upstream proxy or credentials: %s", composeRaw)
	}

	// 2. 不带代理参数重跑 setup：保留 .env 中已有配置
	if err := cmdSetup(context.Background(), []string{"-dir", dir}); err != nil {
		t.Fatalf("re-run cmdSetup failed: %v", err)
	}
	env = readEnvFile(envPath)
	if got := env["AGY_ROTATE_UPSTREAM_PROXY"]; got != "http://alice:p$ss@127.0.0.1:19852" {
		t.Fatalf("re-run lost primary proxy: %q", got)
	}
	if got := env["AGY_ROTATE_FALLBACK_PROXY"]; got != "socks5h://127.0.0.1:7890" {
		t.Fatalf("re-run lost fallback proxy: %q", got)
	}

	// 3. 显式传入 -upstream-proxy direct：清除主/备配置
	if err := cmdSetup(context.Background(), []string{"-dir", dir, "-upstream-proxy", "direct"}); err != nil {
		t.Fatalf("clear upstream proxy failed: %v", err)
	}
	env = readEnvFile(envPath)
	if _, ok := env["AGY_ROTATE_UPSTREAM_PROXY"]; ok {
		t.Fatalf("primary proxy should be cleared: %#v", env)
	}
	if _, ok := env["AGY_ROTATE_FALLBACK_PROXY"]; ok {
		t.Fatalf("fallback proxy should be cleared when primary cleared: %#v", env)
	}

	// 4. 禁止自回环与仅配置备用代理
	if err := cmdSetup(context.Background(), []string{"-dir", dir, "-proxy-port", "18121", "-upstream-proxy", "http://127.0.0.1:18121"}); err == nil {
		t.Fatal("expected error for self-loop proxy port")
	}
	if err := cmdSetup(context.Background(), []string{"-dir", dir, "-fallback-proxy", "http://127.0.0.1:7890"}); err == nil {
		t.Fatal("expected error for fallback without primary")
	}
}

func TestResolveUpstreamConfigPrecedenceAndDirectOverride(t *testing.T) {
	t.Run("CLI --upstream-proxy direct 清除环境变量继承的备用代理", func(t *testing.T) {
		t.Setenv("AGY_ROTATE_UPSTREAM_PROXY", "http://127.0.0.1:19852")
		t.Setenv("AGY_ROTATE_FALLBACK_PROXY", "socks5h://127.0.0.1:7890")
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		p := fs.String("upstream-proxy", "", "")
		f := fs.String("fallback-proxy", "", "")
		if err := fs.Parse([]string{"-upstream-proxy", "direct"}); err != nil {
			t.Fatal(err)
		}
		got := resolveUpstreamConfig(upstream.Config{}, fs, *p, *f)
		primary, fallback, err := upstream.ParseConfig(got)
		if err != nil || primary != nil || fallback != nil {
			t.Fatalf("got=%+v parsed=(%v, %v, %v); want clean direct mode", got, primary, fallback, err)
		}
	})

	t.Run("CLI 同时传 direct 与 fallback 仍被 ParseConfig 拒绝", func(t *testing.T) {
		t.Setenv("AGY_ROTATE_UPSTREAM_PROXY", "")
		t.Setenv("AGY_ROTATE_FALLBACK_PROXY", "")
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		p := fs.String("upstream-proxy", "", "")
		f := fs.String("fallback-proxy", "", "")
		if err := fs.Parse([]string{"-upstream-proxy", "direct", "-fallback-proxy", "socks5h://127.0.0.1:7890"}); err != nil {
			t.Fatal(err)
		}
		got := resolveUpstreamConfig(upstream.Config{}, fs, *p, *f)
		if _, _, err := upstream.ParseConfig(got); err == nil {
			t.Fatal("expected error when both direct primary and explicit fallback are passed")
		}
	})

	t.Run("环境变量 direct 清除持久化配置中的备用代理", func(t *testing.T) {
		t.Setenv("AGY_ROTATE_UPSTREAM_PROXY", "direct")
		t.Setenv("AGY_ROTATE_FALLBACK_PROXY", "")
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		p := fs.String("upstream-proxy", "", "")
		f := fs.String("fallback-proxy", "", "")
		if err := fs.Parse(nil); err != nil {
			t.Fatal(err)
		}
		got := resolveUpstreamConfig(upstream.Config{
			Primary:  "http://127.0.0.1:19852",
			Fallback: "socks5h://127.0.0.1:7890",
		}, fs, *p, *f)
		primary, fallback, err := upstream.ParseConfig(got)
		if err != nil || primary != nil || fallback != nil {
			t.Fatalf("got=%+v parsed=(%v, %v, %v); want clean direct mode", got, primary, fallback, err)
		}
	})
}

func TestClientInstallPersistsProxyForStatusAndDirectOverride(t *testing.T) {
	home := t.TempDir()
	clientDir := filepath.Join(home, "client-cfg")
	shimOutDir := filepath.Join(home, "bin")
	realAgy := filepath.Join(home, "real-agy")
	if err := os.WriteFile(realAgy, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("AGY_ROTATE_CLIENT_DIR", clientDir)
	t.Setenv("AGY_ROTATE_UPSTREAM_PROXY", "")
	t.Setenv("AGY_ROTATE_FALLBACK_PROXY", "")

	// 模拟中心网关
	var directHealthHits atomic.Int32
	gatewaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gateway/v1/register":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"machine_id":    "m-proxy-test",
				"machine_token": "agy_machine_testtoken",
			})
		case "/gateway/v1/health":
			directHealthHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(gatewaySrv.Close)

	// 模拟明文 HTTP 上游代理（转发给中心网关并计数）
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		req, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		req.Header = r.Header.Clone()
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxySrv.Close)

	// 1. client install -endpoint 携带代理注册并持久化到 0600 config.json
	err := cmdClientInstall(context.Background(), []string{
		"-server", gatewaySrv.URL,
		"-token", "boot-tok",
		"-name", "test-node",
		"-real", realAgy,
		"-dir", shimOutDir,
		"-endpoint",
		"-upstream-proxy", proxySrv.URL,
	})
	if err != nil {
		t.Fatalf("cmdClientInstall failed: %v", err)
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("register should route via proxy: proxyHits=%d", proxyHits.Load())
	}
	saved, _, err := client.Load()
	if err != nil {
		t.Fatalf("client.Load failed: %v", err)
	}
	if saved.UpstreamProxy != proxySrv.URL {
		t.Fatalf("saved UpstreamProxy = %q, want %q", saved.UpstreamProxy, proxySrv.URL)
	}

	// 2. 不传任何参数、不设环境变量，client status 自动复用持久化代理
	if err := cmdClientStatus(context.Background(), nil); err != nil {
		t.Fatalf("cmdClientStatus via persisted proxy failed: %v", err)
	}
	if proxyHits.Load() != 2 {
		t.Fatalf("status should reuse persisted proxy: proxyHits=%d", proxyHits.Load())
	}

	// 3. 显式传 -upstream-proxy direct 绕过持久化代理直连
	if err := cmdClientStatus(context.Background(), []string{"-upstream-proxy", "direct"}); err != nil {
		t.Fatalf("cmdClientStatus direct override failed: %v", err)
	}
	if proxyHits.Load() != 2 || directHealthHits.Load() != 2 {
		t.Fatalf("direct override should bypass proxy: proxyHits=%d directHealthHits=%d", proxyHits.Load(), directHealthHits.Load())
	}
}

func TestRemoteHTTPClientPreservesDefaultWhenUnset(t *testing.T) {
	hc, err := remoteHTTPClient(upstream.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if hc != remoteHTTP {
		t.Fatal("unset upstream config must preserve default remoteHTTP client")
	}
	hcDirect, err := remoteHTTPClient(upstream.Config{Primary: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if hcDirect != remoteHTTP {
		t.Fatal("direct upstream config must preserve default remoteHTTP client")
	}
	if _, err := remoteHTTPClient(upstream.Config{Fallback: "http://127.0.0.1:7890"}); err == nil {
		t.Fatal("expected error when only fallback is configured")
	}
	hcProxy, err := remoteHTTPClient(upstream.Config{Primary: "http://127.0.0.1:19852"})
	if err != nil || hcProxy == nil || hcProxy == remoteHTTP {
		t.Fatalf("expected dedicated client when proxy configured, got %v, err=%v", hcProxy, err)
	}
}
