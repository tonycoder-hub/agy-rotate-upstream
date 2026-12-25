package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/riba2534/agy-rotate/internal/model"
)

const (
	hakimiVaultService    = "antigravity-hakimi-accounts"
	goKeyringBase64Prefix = "go-keyring-base64:"
)

type hakimiProfileRegistry struct {
	Profiles []struct {
		ID       string `json:"id"`
		Email    string `json:"email"`
		Label    string `json:"label"`
		TierName string `json:"tierName"`
	} `json:"profiles"`
}

// keychainReader 可在测试中替换，默认通过 /usr/bin/security 内存直读 macOS 钥匙串（不落盘）。
var keychainReader = func(ctx context.Context, service, account string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func defaultHakimiProfilesPath() string {
	return filepath.Join(homeDir(), "Library", "Application Support", "AntigravityContextMeter", "account-profiles-v1.json")
}

// parseHakimiKeychainSecret 解包 go-keyring-base64: 或原始 JSON 凭据。
// 返回的 isUnified 标记该凭据是否来自 unified 槽位（其 refresh_token 通常绑定独立 OAuth client）。
func parseHakimiKeychainSecret(raw string) (model.ImportItem, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return model.ImportItem{}, false, errors.New("凭据为空")
	}
	if strings.HasPrefix(s, goKeyringBase64Prefix) {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(s, goKeyringBase64Prefix)))
		if err != nil {
			return model.ImportItem{}, false, fmt.Errorf("解码 go-keyring-base64 失败：%w", err)
		}
		s = strings.TrimSpace(string(b))
	}
	var payload struct {
		IDTokenEmail string `json:"id_token_email"`
		Email        string `json:"email"`
		Unified      bool   `json:"unified"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Expiry       string `json:"expiry"`
		Token        struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			Expiry       string `json:"expiry"`
		} `json:"token"`
	}
	if err := json.Unmarshal([]byte(s), &payload); err != nil {
		return model.ImportItem{}, false, fmt.Errorf("解析钥匙串凭据 JSON 失败：%w", err)
	}
	rt := strings.TrimSpace(payload.Token.RefreshToken)
	if rt == "" {
		rt = strings.TrimSpace(payload.RefreshToken)
	}
	if rt == "" {
		return model.ImportItem{}, false, errors.New("凭据缺少 refresh_token")
	}
	at := strings.TrimSpace(payload.Token.AccessToken)
	if at == "" {
		at = strings.TrimSpace(payload.AccessToken)
	}
	expStr := strings.TrimSpace(payload.Token.Expiry)
	if expStr == "" {
		expStr = strings.TrimSpace(payload.Expiry)
	}
	email := strings.ToLower(strings.TrimSpace(payload.IDTokenEmail))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(payload.Email))
	}
	it := model.ImportItem{
		Email:        email,
		RefreshToken: rt,
		AccessToken:  at,
	}
	if expStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, expStr); err == nil {
			it.AccessExpiry = t
		}
	}
	return it, payload.Unified, nil
}

func readHakimiVaultItems(ctx context.Context, profilesPath string, skip, keep map[string]bool, notes map[string]string) ([]model.ImportItem, error) {
	if runtime.GOOS != "darwin" && profilesPath == "" {
		return nil, errors.New("import --hakimi 仅支持 macOS 钥匙串；其他平台请使用 agy-rotate login 或 agy-rotate import <目录>")
	}
	if strings.TrimSpace(profilesPath) == "" {
		profilesPath = defaultHakimiProfilesPath()
	}
	raw, err := os.ReadFile(profilesPath)
	if err != nil {
		return nil, fmt.Errorf("读取哈基米账号清单 %s 失败：%w", profilesPath, err)
	}
	var reg hakimiProfileRegistry
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, fmt.Errorf("解析哈基米账号清单失败：%w", err)
	}
	if len(reg.Profiles) == 0 {
		return nil, errors.New("哈基米账号清单中没有已保存的账号")
	}
	var items []model.ImportItem
	for _, p := range reg.Profiles {
		candEmail := strings.ToLower(strings.TrimSpace(p.Email))
		if candEmail == "" {
			candEmail = strings.ToLower(strings.TrimSpace(p.ID))
		}
		if skip[candEmail] || (len(keep) > 0 && !keep[candEmail]) {
			continue
		}
		secret, err := keychainReader(ctx, hakimiVaultService, p.ID)
		if err != nil {
			fmt.Printf("跳过（钥匙串中未找到 %s 的备份凭据）\n", p.ID)
			continue
		}
		it, isUnified, err := parseHakimiKeychainSecret(secret)
		if err != nil {
			fmt.Printf("跳过（解析 %s 凭据失败：%v）\n", p.ID, err)
			continue
		}
		if isUnified {
			fmt.Printf("提示：%s 来自 unified 凭据槽位，其 refresh_token 绑定独立 OAuth client；若导入报 unauthorized_client，请改用 agy-rotate login --hint %s 重新授权。\n", p.ID, candEmail)
		}
		if it.Email == "" {
			it.Email = candEmail
		}
		if skip[it.Email] || (len(keep) > 0 && !keep[it.Email]) {
			continue
		}
		note := strings.TrimSpace(notes[it.Email])
		if note == "" {
			note = strings.TrimSpace(p.Label)
		}
		if note == "" && strings.TrimSpace(p.TierName) != "" {
			note = strings.TrimSpace(p.TierName)
		}
		it.Note = note
		items = append(items, it)
	}
	return items, nil
}
