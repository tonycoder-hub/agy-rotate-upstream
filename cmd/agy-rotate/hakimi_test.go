package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestValidateSandboxDir(t *testing.T) {
	home := "/Users/alice"
	for _, bad := range []string{
		"",
		"/",
		"/tmp",
		home,
		filepath.Join(home, ".gemini"),
		filepath.Join(home, ".gemini", "antigravity"),
		filepath.Join(home, "Library", "Application Support", "Antigravity"),
		filepath.Join(home, "Library", "Application Support", "Antigravity", "sub"),
		filepath.Join(home, "Library", "Application Support", "AntigravityContextMeter"),
	} {
		if _, err := validateSandboxDir(bad, home); err == nil {
			t.Errorf("validateSandboxDir(%q) should fail", bad)
		}
	}
	okDir := filepath.Join(home, ".cache", "codex-verify", "hakimi-sandbox")
	if got, err := validateSandboxDir(okDir, home); err != nil || got != okDir {
		t.Errorf("validateSandboxDir(%q) = %q, %v", okDir, got, err)
	}
}

func TestBuildHakimiLaunchSpec(t *testing.T) {
	home := "/Users/alice"
	// 拒绝直接启动官方 Antigravity.app（含大小写变体，兼容 macOS APFS 大小写不敏感）
	for _, badApp := range []string{"/Applications/Antigravity.app", "/Applications/antigravity.app"} {
		if _, _, _, err := buildHakimiLaunchSpec(badApp, "127.0.0.1:18121", "", "", home, nil); err == nil {
			t.Fatalf("should refuse official %s", badApp)
		}
	}
	// 空 appPath 应正确回退默认 /Applications/哈基米.app（而非 filepath.Clean("") -> "."）
	defBin, _, _, err := buildHakimiLaunchSpec("", "127.0.0.1:18121", "", "", home, nil)
	if err != nil || defBin != "/Applications/哈基米.app/Contents/MacOS/Antigravity" {
		t.Fatalf("empty appPath got %q, %v", defBin, err)
	}

	sb := filepath.Join(home, ".cache", "codex-verify", "hakimi-sb")
	bin, args, env, err := buildHakimiLaunchSpec(
		"/Applications/哈基米.app",
		"127.0.0.1:18121",
		"",
		sb,
		home,
		[]string{"PATH=/usr/bin", "XDG_DATA_HOME=/old/data", "ELECTRON_RUN_AS_NODE=1", "HAKIMI_NETWORK_ORIGINAL_ENV=old", "AICODE_ENDPOINT_URL=http://stale"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if bin != "/Applications/哈基米.app/Contents/MacOS/Antigravity" {
		t.Fatalf("bin = %q", bin)
	}
	if !slices.Contains(args, "--user-data-dir="+filepath.Join(sb, "user-data")) {
		t.Fatalf("missing --user-data-dir in args: %v", args)
	}
	envMap := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["CLOUD_CODE_URL"] != "http://127.0.0.1:18121" {
		t.Errorf("CLOUD_CODE_URL = %q", envMap["CLOUD_CODE_URL"])
	}
	if envMap["HOME"] != filepath.Join(sb, "home") {
		t.Errorf("HOME = %q", envMap["HOME"])
	}
	if envMap["XDG_DATA_HOME"] != filepath.Join(sb, "home", ".local", "share") {
		t.Errorf("XDG_DATA_HOME = %q", envMap["XDG_DATA_HOME"])
	}
	if envMap["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] != "1" {
		t.Errorf("AGY_CLI_FORCE_FILE_TOKEN_STORAGE = %q", envMap["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"])
	}
	for _, stripped := range []string{"ELECTRON_RUN_AS_NODE", "HAKIMI_NETWORK_ORIGINAL_ENV", "AICODE_ENDPOINT_URL"} {
		if _, exists := envMap[stripped]; exists {
			t.Errorf("env %s should be stripped", stripped)
		}
	}
}

func TestParseAndReadHakimiKeychainVault(t *testing.T) {
	legacyJSON := `{"id_token_email":"alice@example.test","token":{"access_token":"at1","refresh_token":"rt1","expiry":"2026-12-25T10:00:00Z"}}`
	unifiedJSON := `{"id_token_email":"bob@example.test","unified":true,"token":{"access_token":"at2","refresh_token":"rt2","expiry":"2026-12-25T11:00:00Z"}}`

	dir := t.TempDir()
	profPath := filepath.Join(dir, "account-profiles-v1.json")
	if err := os.WriteFile(profPath, []byte(`{
		"version":"1.0.0",
		"profiles":[
			{"id":"alice@example.test","email":"alice@example.test","label":"work","tierName":"Google AI Ultra 20x","tokenSlot":"legacy"},
			{"id":"bob@example.test","email":"bob@example.test","label":"","tierName":"Google AI Ultra 20x","tokenSlot":"unified"}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	origReader := keychainReader
	t.Cleanup(func() { keychainReader = origReader })
	keychainReader = func(_ context.Context, service, account string) (string, error) {
		if service != hakimiVaultService {
			t.Fatalf("unexpected service %q", service)
		}
		switch account {
		case "alice@example.test":
			return goKeyringBase64Prefix + base64.StdEncoding.EncodeToString([]byte(legacyJSON)), nil
		case "bob@example.test":
			return unifiedJSON, nil
		default:
			return "", os.ErrNotExist
		}
	}

	items, err := readHakimiVaultItems(context.Background(), profPath, map[string]bool{}, map[string]bool{}, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("got %d items, want 2", len(items))
	}
	if items[0].Email != "alice@example.test" || items[0].RefreshToken != "rt1" || items[0].Note != "work" {
		t.Fatalf("item[0] mismatch: %+v", items[0])
	}
	if items[1].Email != "bob@example.test" || items[1].RefreshToken != "rt2" || items[1].Note != "Google AI Ultra 20x" {
		t.Fatalf("item[1] mismatch: %+v", items[1])
	}
}

func TestShimRealAgyDetectsSelfConflictAndPreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	realBin := filepath.Join(dir, "real-agy")
	if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "brew-agy")
	if err := os.Symlink(realBin, link); err != nil {
		t.Fatal(err)
	}
	// 安装到独立目录应保留原软链入口（兼容 Homebrew 升级）
	otherPath := filepath.Join(dir, "isolated", "agy")
	got, err := shimRealAgy(otherPath, link)
	if err != nil || got != link {
		t.Fatalf("shimRealAgy = %q, %v; want %q", got, err, link)
	}
	// 目标与原版路径冲突必须报错
	if _, err := shimRealAgy(realBin, link); err == nil {
		t.Fatal("should detect symlink target conflict")
	}
}
