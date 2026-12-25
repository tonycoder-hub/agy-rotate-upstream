// Package client stores the per-machine remote gateway configuration.
package client

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultDirName = ".config/agy-rotate-client"
	configName     = "config.json"
	tokenName      = "machine.token"
)

type Config struct {
	Server        string `json:"server"`
	MachineID     string `json:"machine_id"`
	Name          string `json:"name,omitempty"`
	UpstreamProxy string `json:"upstream_proxy,omitempty"`
	FallbackProxy string `json:"fallback_proxy,omitempty"`
}

func Dir() string {
	if v := strings.TrimSpace(os.Getenv("AGY_ROTATE_CLIENT_DIR")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return defaultDirName
	}
	return filepath.Join(home, defaultDirName)
}
func ConfigPath() string { return filepath.Join(Dir(), configName) }
func TokenPath() string  { return filepath.Join(Dir(), tokenName) }

func Load() (Config, string, error) {
	b, err := os.ReadFile(ConfigPath())
	if err != nil {
		return Config{}, "", err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, "", fmt.Errorf("client config: %w", err)
	}
	c.Server = strings.TrimRight(strings.TrimSpace(c.Server), "/")
	if c.Server == "" || c.MachineID == "" {
		return Config{}, "", errors.New("client config: server and machine_id are required")
	}
	tb, err := os.ReadFile(TokenPath())
	if err != nil {
		return Config{}, "", err
	}
	token := strings.TrimSpace(string(tb))
	if token == "" {
		return Config{}, "", errors.New("client config: machine token is empty")
	}
	return c, token, nil
}

func Save(c Config, token string) error {
	c.Server = strings.TrimRight(strings.TrimSpace(c.Server), "/")
	c.MachineID = strings.TrimSpace(c.MachineID)
	if c.Server == "" || c.MachineID == "" || strings.TrimSpace(token) == "" {
		return errors.New("client config: server, machine_id and token are required")
	}
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(Dir(), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := writePrivate(ConfigPath(), raw); err != nil {
		return err
	}
	return writePrivate(TokenPath(), []byte(strings.TrimSpace(token)+"\n"))
}

func Clear() error {
	var first error
	for _, p := range []string{ConfigPath(), TokenPath()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}

func NewSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "agy-" + hex.EncodeToString(b), nil
}

func writePrivate(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
