package googleapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/riba2534/agy-rotate/internal/model"
)

var (
	secretRe = regexp.MustCompile(`GOCSPX-[A-Za-z0-9_-]{28}`)
	// 仅匹配命令行起始的 exec（允许前面带 Homebrew 常见的 KEY=VAL 环境变量赋值），避免误匹配行尾注释或 echo 字符串。
	execRe = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s#]+)\s+)*exec\s+(?:"([^"]+)"|'([^']+)')(?:\s|$)`)
)

const (
	secretLen         = len("GOCSPX-") + 28
	scanChunk         = 1 << 20               // DiscoverSecret 每次读取的字节数
	probeRefreshToken = "1//agy-rotate-probe" // 探测用的假 refresh_token
	shimMarker        = "# agy-rotate shim"   // 与 deploy.ShimMarker 保持一致，避免循环依赖
	maxWrapperDepth   = 4
)

// FindAgyBinary 按 PATH 顺序找到本机 agy 的真实二进制：自动跳过本工具生成的 shim、
// 不可执行文件、坏软链以及相对/空 PATH 项；如果是 Homebrew 等包装脚本，
// 解析脚本里静态绝对路径的 exec 目标指向的文件（目标若仍指向本工具 shim 则继续向后查找）。
// 解析不了的脚本先跳过，后面也没有可用的 agy 时才返回它的错误。
func FindAgyBinary() (string, error) {
	var firstErr error
	seen := map[string]bool{}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		cand := filepath.Clean(filepath.Join(dir, "agy"))
		if seen[cand] {
			continue
		}
		seen[cand] = true
		target, ok, err := resolveAgyCandidate(cand, 0, map[string]bool{})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if ok {
			return target, nil
		}
	}
	if firstErr != nil {
		return "", firstErr
	}
	return "", fmt.Errorf("找不到 agy：%w", exec.ErrNotFound)
}

func resolveAgyCandidate(p string, depth int, visited map[string]bool) (string, bool, error) {
	if depth > maxWrapperDepth {
		return "", false, fmt.Errorf("agy 包装脚本嵌套超过 %d 层：%s", maxWrapperDepth, p)
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false, nil
	}
	if _, err := exec.LookPath(p); err != nil {
		return "", false, nil
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", false, fmt.Errorf("解析 agy 路径：%w", err)
	}
	if visited[resolved] {
		return "", false, fmt.Errorf("agy 包装脚本存在循环引用：%s", resolved)
	}
	visited[resolved] = true
	f, err := os.Open(resolved)
	if err != nil {
		return "", false, err
	}
	head, err := io.ReadAll(io.LimitReader(f, 64<<10))
	f.Close()
	if err != nil {
		return "", false, fmt.Errorf("读取 %s：%w", resolved, err)
	}
	if !bytes.HasPrefix(head, []byte("#!")) {
		return resolved, true, nil
	}
	if isOwnShim(head) {
		return "", false, nil
	}
	rawTarget, doubleQuoted, ok := findExecTarget(head)
	if !ok {
		return "", false, fmt.Errorf("%s 是脚本，但里面没有 exec \"<路径>\"", resolved)
	}
	if (doubleQuoted && strings.Contains(rawTarget, "$")) || !filepath.IsAbs(rawTarget) {
		return "", false, fmt.Errorf("%s 里的 exec 目标 %q 不是静态绝对路径", resolved, rawTarget)
	}
	target, err := filepath.EvalSymlinks(rawTarget)
	if err != nil {
		return "", false, fmt.Errorf("解析 agy 包装脚本指向的路径：%w", err)
	}
	tfi, err := os.Stat(target)
	if err != nil || !tfi.Mode().IsRegular() {
		return "", false, fmt.Errorf("agy 包装脚本指向的目标不是常规文件：%s", target)
	}
	if _, err := exec.LookPath(target); err != nil {
		return "", false, fmt.Errorf("agy 包装脚本指向的目标不可执行：%w", err)
	}
	return resolveAgyCandidate(target, depth+1, visited)
}

func findExecTarget(head []byte) (target string, doubleQuoted bool, ok bool) {
	for line := range strings.Lines(string(head)) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := execRe.FindStringSubmatch(trimmed); m != nil {
			if m[1] != "" {
				return m[1], true, true
			}
			return m[2], false, true
		}
	}
	return "", false, false
}

// isOwnShim 按 deploy/agy-shim.sh.tmpl 固定两行头部识别本工具生成的包装脚本，
// 与 deploy.ParseShim 保持一致，避免误跳过仅在注释中提及该字样或使用其他解释器的第三方脚本。
func isOwnShim(head []byte) bool {
	first, rest, ok := bytes.Cut(head, []byte("\n"))
	if !ok || string(bytes.TrimSuffix(first, []byte("\r"))) != "#!/bin/sh" {
		return false
	}
	second, _, _ := bytes.Cut(rest, []byte("\n"))
	return string(bytes.TrimSuffix(second, []byte("\r"))) == shimMarker
}

// DiscoverSecret 从 agy 二进制里找出 OAuth client secret：流式扫描出全部 GOCSPX- 候选，
// 逐个用假 refresh_token 请求 tokenURL。secret 正确时 Google 回 invalid_grant，错误时回 invalid_client。
// c 为 nil 时使用与 New 相同的默认客户端。
func DiscoverSecret(ctx context.Context, c *http.Client, tokenURL, binaryPath string) (string, error) {
	f, err := os.Open(binaryPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	cands, err := scanSecrets(ctx, f, scanChunk)
	if err != nil {
		return "", fmt.Errorf("扫描 %s：%w", binaryPath, err)
	}
	if c == nil {
		c = newHTTPClient()
	}
	for _, secret := range cands {
		probe := &Client{HTTP: c, TokenURL: tokenURL, ClientSecret: secret}
		_, err := probe.Refresh(ctx, probeRefreshToken)
		var ae *model.APIError
		reason := ""
		if errors.As(err, &ae) {
			reason = ae.Reason
		}
		switch {
		case reason == "invalid_grant":
			return secret, nil
		case reason == "invalid_client", reason == "unauthorized_client":
			// 不是这个候选
		case err != nil:
			return "", fmt.Errorf("探测 client secret：%w", err)
		}
	}
	return "", fmt.Errorf("%s 里没有找到有效的 client secret（候选 %d 个）", binaryPath, len(cands))
}

// scanSecrets 每次读 chunk 字节，找出全部不重复的 secret 候选（按出现顺序）。
// 每块前面保留上一块末尾 secretLen-1 字节，跨块边界的候选也能找到；
// 从每个起点逐个匹配（允许重叠），结果与分块方式无关。
func scanSecrets(ctx context.Context, r io.Reader, chunk int) ([]string, error) {
	const overlap = secretLen - 1
	buf := make([]byte, overlap+chunk)
	seen := map[string]bool{}
	var out []string
	keep := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := io.ReadFull(r, buf[keep:])
		data := buf[:keep+n]
		for i := 0; ; {
			loc := secretRe.FindIndex(data[i:])
			if loc == nil {
				break
			}
			if s := string(data[i+loc[0] : i+loc[1]]); !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
			i += loc[0] + 1
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		keep = copy(buf, data[len(data)-overlap:])
	}
}
