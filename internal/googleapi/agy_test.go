package googleapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/riba2534/agy-rotate/internal/model"
)

func fakeSecret(c byte) string { return "GOCSPX-" + strings.Repeat(string(c), 28) }

// 把每个候选依次放在每个可能的块边界位置上，分块扫描都要找全，并按出现顺序去重。
func TestScanSecretsAcrossChunks(t *testing.T) {
	a, b := fakeSecret('a'), fakeSecret('B')
	// "GOCSPX-" 紧跟 b 时，从两个起点都能匹配，两个都算候选
	chained := "GOCSPX-GOCSPX-" + strings.Repeat("B", 21)
	for _, chunk := range []int{1, 7, 34, 35, 36, 64, scanChunk} {
		for pad := 0; pad < 2*secretLen; pad++ {
			data := bytes.Repeat([]byte{0}, pad)
			data = append(data, a...)
			data = append(data, "\x00GOCSPX-short\x00GOCSPX-"...) // 不完整的候选不算
			data = append(data, b...)
			data = append(data, '\n')
			data = append(data, a...) // 重复
			got, err := scanSecrets(context.Background(), bytes.NewReader(data), chunk)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, []string{a, chained, b}) {
				t.Fatalf("chunk=%d pad=%d：got %q", chunk, pad, got)
			}
		}
	}
}

func TestScanSecretsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scanSecrets(ctx, bytes.NewReader(make([]byte, 100)), 10); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

// probeServer 模拟令牌端点：good 返回 invalid_grant，其余返回 invalid_client。记录探测过的候选。
type probeServer struct {
	t     *testing.T
	good  string
	mu    sync.Mutex
	tried []string
}

func (p *probeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f := readForm(p.t, r)
	if f.Get("grant_type") != "refresh_token" || f.Get("refresh_token") != "1//agy-rotate-probe" || f.Get("client_id") != ClientID {
		p.t.Errorf("探测请求参数不对：%v", f)
	}
	secret := f.Get("client_secret")
	p.mu.Lock()
	p.tried = append(p.tried, secret)
	p.mu.Unlock()
	if secret == p.good {
		writeJSON(w, 400, `{"error":"invalid_grant","error_description":"Bad Request"}`)
		return
	}
	writeJSON(w, 401, `{"error":"invalid_client","error_description":"The OAuth client was not found."}`)
}

func (p *probeServer) triedList() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.tried)
}

func writeBinary(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "antigravity")
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiscoverSecret(t *testing.T) {
	bad1, good, bad2 := fakeSecret('x'), fakeSecret('G'), fakeSecret('-')
	// 正确的候选跨在第一次读取（scanChunk+重叠区）的边界上
	data := make([]byte, scanChunk+secretLen+4096)
	copy(data[100:], bad1)
	boundary := secretLen - 1 + scanChunk
	copy(data[boundary-10:], good)
	copy(data[boundary+500:], bad1)
	copy(data[len(data)-secretLen:], bad2)
	bin := writeBinary(t, data)

	ps := &probeServer{t: t, good: good}
	srv := httptest.NewServer(ps)
	defer srv.Close()

	got, err := DiscoverSecret(context.Background(), srv.Client(), srv.URL+"/token", bin)
	if err != nil {
		t.Fatal(err)
	}
	if got != good {
		t.Errorf("got %q，期望 %q", got, good)
	}
	if tried := ps.triedList(); !slices.Equal(tried, []string{bad1, good}) {
		t.Errorf("探测顺序 %q，期望先 bad1 再 good、找到后停止", tried)
	}
}

func TestDiscoverSecretFailures(t *testing.T) {
	cands := fakeSecret('x') + "\x00" + fakeSecret('y')

	t.Run("候选都不对", func(t *testing.T) {
		ps := &probeServer{t: t}
		srv := httptest.NewServer(ps)
		defer srv.Close()
		_, err := DiscoverSecret(context.Background(), nil, srv.URL+"/token", writeBinary(t, []byte(cands)))
		if err == nil || len(ps.triedList()) != 2 {
			t.Fatalf("err = %v，探测了 %d 个", err, len(ps.triedList()))
		}
		if strings.Contains(err.Error(), "GOCSPX-") {
			t.Errorf("错误里不能出现候选 secret：%v", err)
		}
	})

	t.Run("没有候选", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("没有候选时不应发请求")
		}))
		defer srv.Close()
		if _, err := DiscoverSecret(context.Background(), srv.Client(), srv.URL+"/token", writeBinary(t, []byte("#!/bin/sh\n"))); err == nil {
			t.Error("应报错")
		}
	})

	t.Run("服务端异常时中止", func(t *testing.T) {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			writeJSON(w, 500, `{"error":{"code":500,"message":"backend error","status":"INTERNAL"}}`)
		}))
		defer srv.Close()
		_, err := DiscoverSecret(context.Background(), srv.Client(), srv.URL+"/token", writeBinary(t, []byte(cands)))
		var ae *model.APIError
		if !errors.As(err, &ae) || ae.Status != 500 || n.Load() != 1 {
			t.Fatalf("err = %v，请求 %d 次", err, n.Load())
		}
		if strings.Contains(err.Error(), "GOCSPX-") || strings.Contains(ae.Body, "GOCSPX-") {
			t.Errorf("错误里不能出现候选 secret：%v", err)
		}
	})

	t.Run("ctx 取消", func(t *testing.T) {
		srv := httptest.NewServer(&probeServer{t: t})
		defer srv.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := DiscoverSecret(ctx, srv.Client(), srv.URL+"/token", writeBinary(t, []byte(cands))); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("文件不存在", func(t *testing.T) {
		if _, err := DiscoverSecret(context.Background(), nil, "http://127.0.0.1:1/token", filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Error("应报错")
		}
	})
}

// agyEnv 建一个只含 agy 的 PATH 目录，返回解析过符号链接的临时目录根。
func agyEnv(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir()) // macOS 的 /var 是 /private/var 的符号链接
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Join(root, "bin"))
	return root
}

func writeExec(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestFindAgyBinary(t *testing.T) {
	t.Run("Homebrew 包装脚本", func(t *testing.T) {
		root := agyEnv(t)
		target := filepath.Join(root, "Caskroom", "antigravity-cli", "1.5.30,123", "antigravity")
		writeExec(t, target, "\x7fELF binary")
		wrapper := filepath.Join(root, "Caskroom", "antigravity-cli", "1.5.30,123", ".homebrew-command-wrappers", "agy")
		writeExec(t, wrapper, fmt.Sprintf("#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec %q  \"$@\"\n", target))
		if err := os.Symlink(wrapper, filepath.Join(root, "bin", "agy")); err != nil {
			t.Fatal(err)
		}
		got, err := FindAgyBinary()
		if err != nil || got != target {
			t.Errorf("got %q, %v；期望 %q", got, err, target)
		}
	})

	t.Run("符号链接指向二进制", func(t *testing.T) {
		root := agyEnv(t)
		target := filepath.Join(root, "opt", "agy-real")
		writeExec(t, target, "\x7fELF binary")
		if err := os.Symlink(target, filepath.Join(root, "bin", "agy")); err != nil {
			t.Fatal(err)
		}
		got, err := FindAgyBinary()
		if err != nil || got != target {
			t.Errorf("got %q, %v；期望 %q", got, err, target)
		}
	})

	t.Run("脚本里没有 exec 路径", func(t *testing.T) {
		root := agyEnv(t)
		writeExec(t, filepath.Join(root, "bin", "agy"), "#!/bin/sh\necho hi\n")
		if _, err := FindAgyBinary(); err == nil {
			t.Error("应报错")
		}
	})

	t.Run("exec 指向不存在的文件", func(t *testing.T) {
		root := agyEnv(t)
		writeExec(t, filepath.Join(root, "bin", "agy"), "#!/bin/sh\nexec \""+filepath.Join(root, "missing")+"\" \"$@\"\n")
		if _, err := FindAgyBinary(); err == nil {
			t.Error("应报错")
		}
	})

	t.Run("PATH 里没有 agy", func(t *testing.T) {
		agyEnv(t)
		if _, err := FindAgyBinary(); err == nil {
			t.Error("应报错")
		}
	})

	t.Run("跳过前面的 agy-rotate shim 及指向 shim 的软链", func(t *testing.T) {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		shimDir := filepath.Join(root, "shim-bin")
		linkDir := filepath.Join(root, "link-bin")
		realDir := filepath.Join(root, "real-bin")
		shimPath := filepath.Join(shimDir, "agy")
		writeExec(t, shimPath, "#!/bin/sh\n# agy-rotate shim\nREAL_AGY='/nonexistent'\nexec \"$REAL_AGY\" \"$@\"\n")
		if err := os.MkdirAll(linkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(shimPath, filepath.Join(linkDir, "agy")); err != nil {
			t.Fatal(err)
		}
		realBin := filepath.Join(realDir, "agy")
		writeExec(t, realBin, "\x7fELF binary")
		t.Setenv("PATH", strings.Join([]string{linkDir, shimDir, realDir}, string(os.PathListSeparator)))
		got, err := FindAgyBinary()
		if err != nil || got != realBin {
			t.Fatalf("got %q, %v; want %q", got, err, realBin)
		}
	})

	t.Run("解析不了的脚本不挡住后面的 agy，都不可用时报它的错误", func(t *testing.T) {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		scriptDir := filepath.Join(root, "script")
		realBin := filepath.Join(root, "real", "agy")
		writeExec(t, filepath.Join(scriptDir, "agy"), "#!/bin/sh\nexec /opt/agy \"$@\"\n")
		writeExec(t, realBin, "\x7fELF binary")
		t.Setenv("PATH", scriptDir+string(os.PathListSeparator)+filepath.Dir(realBin))
		if got, err := FindAgyBinary(); err != nil || got != realBin {
			t.Fatalf("got %q, %v; want %q", got, err, realBin)
		}
		t.Setenv("PATH", scriptDir)
		if _, err := FindAgyBinary(); err == nil || !strings.Contains(err.Error(), "里面没有 exec") {
			t.Fatalf("应报脚本解析错误，得到 %v", err)
		}
	})

	t.Run("跳过不可执行文件、坏软链和相对 PATH 项", func(t *testing.T) {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		nonExecDir := filepath.Join(root, "nonexec")
		brokenDir := filepath.Join(root, "broken")
		realDir := filepath.Join(root, "real")
		if err := os.MkdirAll(nonExecDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nonExecDir, "agy"), []byte("\x7fELF not exec"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(brokenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "does-not-exist"), filepath.Join(brokenDir, "agy")); err != nil {
			t.Fatal(err)
		}
		realBin := filepath.Join(realDir, "agy")
		writeExec(t, realBin, "\x7fELF binary")
		t.Setenv("PATH", strings.Join([]string{"", ".", "rel/bin", nonExecDir, brokenDir, realDir}, string(os.PathListSeparator)))
		got, err := FindAgyBinary()
		if err != nil || got != realBin {
			t.Fatalf("got %q, %v; want %q", got, err, realBin)
		}
	})

	t.Run("包装脚本支持单引号、双引号内含撇号、跳过间接指向 shim 且拒绝变量展开", func(t *testing.T) {
		root := agyEnv(t)
		target := filepath.Join(root, "o'reilly", "agy-real")
		writeExec(t, target, "\x7fELF binary")
		writeExec(t, filepath.Join(root, "bin", "agy"), fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", target))
		got, err := FindAgyBinary()
		if err != nil || got != target {
			t.Fatalf("double-quoted apostrophe path: got %q, %v; want %q", got, err, target)
		}
		// 单引号目标
		sqTarget := filepath.Join(root, "single", "agy-real")
		writeExec(t, sqTarget, "\x7fELF binary")
		writeExec(t, filepath.Join(root, "bin", "agy"), fmt.Sprintf("#!/bin/sh\nexec '%s' \"$@\"\n", sqTarget))
		got, err = FindAgyBinary()
		if err != nil || got != sqTarget {
			t.Fatalf("single-quoted path: got %q, %v; want %q", got, err, sqTarget)
		}
		// 间接指向本工具 shim 的包装脚本也应跳过并继续查找 PATH 后的真二进制
		shimPath := filepath.Join(root, "shim", "agy")
		writeExec(t, shimPath, "#!/bin/sh\n# agy-rotate shim\nexec \"$REAL_AGY\" \"$@\"\n")
		wrapDir := filepath.Join(root, "wrap")
		realDir := filepath.Join(root, "real")
		writeExec(t, filepath.Join(wrapDir, "agy"), fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", shimPath))
		realBin := filepath.Join(realDir, "agy")
		writeExec(t, realBin, "\x7fELF binary")
		t.Setenv("PATH", wrapDir+string(os.PathListSeparator)+realDir)
		got, err = FindAgyBinary()
		if err != nil || got != realBin {
			t.Fatalf("wrapper pointing to shim: got %q, %v; want %q", got, err, realBin)
		}
		// 仅在后续注释、行尾注释或 echo 字符串中出现 exec 的脚本应忽略这些行并命中真实 exec；支持前置 KEY=VAL 环境变量赋值
		t.Setenv("PATH", filepath.Join(root, "bin"))
		writeExec(t, filepath.Join(root, "bin", "agy"), fmt.Sprintf("#!/bin/sh\n# third-party wrapper\n# mentions # agy-rotate shim\n# exec '/old/nonexistent/agy'\nset -e # exec \"/bad/comment/agy\"\necho 'exec \"/bad/string/agy\"'\nFOO=bar BAR=\"a b\" exec %q \"$@\"\n", sqTarget))
		got, err = FindAgyBinary()
		if err != nil || got != sqTarget {
			t.Fatalf("third-party script with env-prefix/commented exec: got %q, %v; want %q", got, err, sqTarget)
		}
		// 包装脚本循环引用应返回包含实际路径的明确循环错误
		loopA := filepath.Join(root, "loopA")
		loopB := filepath.Join(root, "loopB")
		writeExec(t, loopA, fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", loopB))
		writeExec(t, loopB, fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", loopA))
		writeExec(t, filepath.Join(root, "bin", "agy"), fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", loopA))
		if _, err := FindAgyBinary(); err == nil || err.Error() != "agy 包装脚本存在循环引用："+loopA {
			t.Fatalf("包装脚本循环引用应报明确循环错误，得到 %v", err)
		}
		// 包装脚本超过嵌套深度上限应报错
		prev := sqTarget
		for i := 0; i <= maxWrapperDepth+1; i++ {
			cur := filepath.Join(root, fmt.Sprintf("depth-%d", i))
			writeExec(t, cur, fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", prev))
			prev = cur
		}
		writeExec(t, filepath.Join(root, "bin", "agy"), fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", prev))
		if _, err := FindAgyBinary(); err == nil {
			t.Fatal("超过嵌套深度上限应报错")
		}
		// 包装脚本指向不可执行文件应报错
		noExecTarget := filepath.Join(root, "no-exec-target")
		if err := os.WriteFile(noExecTarget, []byte("\x7fELF"), 0o644); err != nil {
			t.Fatal(err)
		}
		writeExec(t, filepath.Join(root, "bin", "agy"), fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", noExecTarget))
		if _, err := FindAgyBinary(); err == nil {
			t.Fatal("包装脚本指向不可执行目标应报错")
		}
		// 变量展开应拒绝
		writeExec(t, filepath.Join(root, "bin", "agy"), "#!/bin/sh\nexec \"$REAL_AGY\" \"$@\"\n")
		if _, err := FindAgyBinary(); err == nil {
			t.Fatal("带变量展开的 exec 目标应报错")
		}
	})
}

func TestIsOwnShim(t *testing.T) {
	accepts := []struct {
		name string
		head []byte
	}{
		{"标准 LF 两行头部", []byte("#!/bin/sh\n# agy-rotate shim\nREAL_AGY='/x'\n")},
		{"CRLF 两行头部", []byte("#!/bin/sh\r\n# agy-rotate shim\r\nREAL_AGY='/x'\r\n")},
	}
	for _, tc := range accepts {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			if !isOwnShim(tc.head) {
				t.Fatalf("%s 应识别为自有 shim", tc.name)
			}
		})
	}
	rejects := []struct {
		name string
		head []byte
	}{
		{"非 #!/bin/sh 解释器", []byte("#!/bin/bash\n# agy-rotate shim\n")},
		{"第三行才提及标记", []byte("#!/bin/sh\n# third-party wrapper\n# mentions # agy-rotate shim\n")},
		{"第三行整行完全等于标记", []byte("#!/bin/sh\n# third-party wrapper\n# agy-rotate shim\n")},
		{"首行包含多余回车 \\r\\r\\n", []byte("#!/bin/sh\r\r\n# agy-rotate shim\n")},
		{"标记行包含多余回车 \\r\\r\\n", []byte("#!/bin/sh\n# agy-rotate shim\r\r\n")},
		{"标记行带额外后缀", []byte("#!/bin/sh\n# agy-rotate shim (custom)\n")},
	}
	for _, tc := range rejects {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			if isOwnShim(tc.head) {
				t.Fatalf("%s 不应识别为自有 shim", tc.name)
			}
		})
	}
}
