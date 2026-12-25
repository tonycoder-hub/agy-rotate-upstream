// Package oauthprofile discovers and validates the OAuth client embedded in agy.
package oauthprofile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

type Profile struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	Source       string `json:"source,omitempty"`
	AgyPath      string `json:"agy_path,omitempty"`
	AgyVersion   string `json:"agy_version,omitempty"`
}

const DefaultClientID = "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com"
const DefaultTokenURL = "https://oauth2.googleapis.com/token"

const (
	defaultScanChunkSize = 4 << 20 // 4 MiB 流式读取块大小，避免整份二进制读入内存
	scanOverlap          = 512     // 跨块重叠区，足以覆盖任意 OAuth client ID 与 GOCSPX- secret
)

var (
	clientIDRe     = regexp.MustCompile(`[0-9]{6,}-[a-z0-9-]+\.apps\.googleusercontent\.com`)
	secretRe       = regexp.MustCompile(`GOCSPX-[A-Za-z0-9_-]{28}`)
	execRe         = regexp.MustCompile(`\bexec\s+["']([^"']+)["']`)
	clientIDMarker = []byte(".apps.googleusercontent.com")
	secretMarker   = []byte("GOCSPX-")
)

// Discover scans an agy executable and validates candidate client id/secret pairs
// with a fake refresh token. A valid client returns invalid_grant. No token is
// returned or persisted by this package.
func Discover(ctx context.Context, hc *http.Client, tokenURL, binaryPath string) (Profile, error) {
	if strings.TrimSpace(binaryPath) == "" {
		return Profile{}, errors.New("oauth profile: agy path is empty")
	}
	ids, secrets, err := scanCandidates(ctx, binaryPath)
	if err != nil {
		return Profile{}, err
	}
	ids = prioritizeClientIDs(ids)
	if len(secrets) == 0 {
		return Profile{}, fmt.Errorf("%s 里没有找到 OAuth client secret", binaryPath)
	}
	if hc == nil {
		hc = &http.Client{}
	}
	if tokenURL == "" {
		tokenURL = DefaultTokenURL
	}
	for _, id := range ids {
		for _, secret := range secrets {
			reason, err := probe(ctx, hc, tokenURL, id, secret)
			if err != nil {
				return Profile{}, err
			}
			if reason == "invalid_grant" {
				return Profile{ClientID: id, ClientSecret: secret, Source: "agy-binary", AgyPath: binaryPath}, nil
			}
		}
	}
	return Profile{}, fmt.Errorf("%s 里没有找到可验证的 OAuth client profile（client id %d 个、secret %d 个）", binaryPath, len(ids), len(secrets))
}

func DiscoverAgy(ctx context.Context, hc *http.Client, tokenURL string) (Profile, error) {
	path, err := FindOAuthBinary()
	if err != nil {
		return Profile{}, err
	}
	p, err := Discover(ctx, hc, tokenURL, path)
	if err != nil {
		return Profile{}, err
	}
	p.AgyPath = path
	return p, nil
}

// FindOAuthBinary 先在 PATH 查找原版 agy，未找到时回退到常见路径与桌面端 language_server。
func FindOAuthBinary() (string, error) {
	path, err := FindAgyBinary()
	if err == nil {
		return path, nil
	}
	if fb := findDesktopFallbackBinary(); fb != "" {
		return fb, nil
	}
	return "", err
}

func findDesktopFallbackBinary() string {
	var cands []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cands = append(cands, filepath.Join(home, ".local", "bin", "agy"))
	}
	if runtime.GOOS == "darwin" {
		cands = append(cands,
			"/Applications/哈基米.app/Contents/Resources/bin/language_server",
			"/Applications/Antigravity.app/Contents/Resources/bin/language_server",
		)
	}
	for _, p := range cands {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		st, err := os.Stat(resolved)
		if err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
			continue
		}
		return resolved
	}
	return ""
}

func FindAgyBinary() (string, error) {
	p, err := exec.LookPath("agy")
	if err != nil {
		return "", fmt.Errorf("找不到 agy：%w", err)
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	f, err := os.Open(resolved)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", err
	}
	if !bytes.HasPrefix(head, []byte("#!")) {
		return resolved, nil
	}
	m := execRe.FindSubmatch(head)
	if m == nil {
		return "", fmt.Errorf("%s 是脚本但没有找到 exec 目标", resolved)
	}
	target, err := filepath.EvalSymlinks(string(m[1]))
	if err != nil {
		return "", err
	}
	return target, nil
}

func scanCandidates(ctx context.Context, path string) ([]string, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 agy：%w", err)
	}
	defer f.Close()
	ids, secrets, err := scanCandidatesFromReader(ctx, f, defaultScanChunkSize)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 agy：%w", err)
	}
	return ids, secrets, nil
}

// scanCandidatesFromReader 每次读 chunkSize 字节，找出不重复的 client ID 和 secret 候选（按出现顺序）。
// 每块前面保留上一块末尾 scanOverlap 字节，跨块边界的候选也能找到。
func scanCandidatesFromReader(ctx context.Context, r io.Reader, chunkSize int) (ids, secrets []string, err error) {
	buf := make([]byte, scanOverlap+chunkSize)
	keep := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		n, err := io.ReadFull(r, buf[keep:keep+chunkSize])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, nil, err
		}
		data := buf[:keep+n]
		if bytes.Contains(data, clientIDMarker) {
			ids = appendMatches(ids, clientIDRe, data, keep)
		}
		if bytes.Contains(data, secretMarker) {
			secrets = appendMatches(secrets, secretRe, data, keep)
		}
		if err != nil {
			return ids, secrets, nil
		}
		keep = copy(buf, data[max(0, len(data)-scanOverlap):])
	}
}

// appendMatches 把 data 里的新匹配追加到 out。结束位置在前 keep 字节以内的匹配上一块已经处理过，
// 而且开头可能被切掉，要跳过。
func appendMatches(out []string, re *regexp.Regexp, data []byte, keep int) []string {
	for _, loc := range re.FindAllIndex(data, -1) {
		if s := string(data[loc[0]:loc[1]]); loc[1] > keep && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// prioritizeClientIDs 把 DefaultClientID 移到最前，其余保持原顺序：二进制里还有别的有效 client，
// 选中它们会让看板登录报 redirect_uri_mismatch。一个都没扫到时只探测 DefaultClientID。
func prioritizeClientIDs(ids []string) []string {
	if len(ids) > 0 && !slices.Contains(ids, DefaultClientID) {
		return ids
	}
	out := []string{DefaultClientID}
	for _, id := range ids {
		if id != DefaultClientID {
			out = append(out, id)
		}
	}
	return out
}

func probe(ctx context.Context, hc *http.Client, tokenURL, clientID, secret string) (string, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"1//agy-rotate-profile-probe"}, "client_id": {clientID}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("OAuth client 验证失败：%w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error != "" {
		return e.Error, nil
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return "", nil
	}
	return "", nil
}
