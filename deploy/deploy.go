// Package deploy 内嵌部署模板：Docker Compose 文件和 agy 包装脚本。
package deploy

import (
	"bytes"
	_ "embed"
	"strconv"
	"strings"
	"text/template"
)

//go:embed compose.yaml.tmpl
var composeTmpl string

//go:embed agy-shim.sh.tmpl
var shimTmpl string

// ComposeParams 是 compose.yaml 模板参数。
type ComposeParams struct {
	Image          string // 例如 agy-rotate:local
	WebPort        int    // 看板端口，宿主和容器相同
	ProxyPort      int    // 代理端口，宿主和容器相同
	WebBind        string // 看板宿主机绑定地址，默认仅本机
	ProxyBind      string // 代理宿主机绑定地址，默认仅本机
	TZ             string
	PublicURL      string // 远程管理后台和网关的公开地址，空时使用本机地址
	RemoteEnabled  bool
	SessionIdle    string
	AllowedTargets string
	HakimiMode     bool
	AllowFree      *bool // nil=未指定（不写入）；non-nil 显式写入 "true" 或 "false"
	QuotaMode      string
}

// ShimParams 是 agy 包装脚本模板参数。
type ShimParams struct {
	RealAgy         string // 原版 agy 的绝对路径
	ProxyAddr       string // 例如 127.0.0.1:18121
	TerminalMode    string // direct：直连；proxy：HTTPS 代理；endpoint：设置 CLOUD_CODE_URL
	RemoteMode      bool   // true：通过客户端 agent 连接中心网关
	ClientConfigDir string // 远程客户端配置目录
	AgentBinary     string // 远程 agent 使用的 agy-rotate 二进制
	HakimiMode      bool   // true：哈基米兼容模式（保护 logout、零 MITM endpoint、远程走常驻 agent）
	AICodeAddr      string // 可选：仅当显式启用 AICODE_ENDPOINT_URL 转发时设置
}

const TerminalModeEndpoint = "endpoint"

// ShimMarker 出现在生成的包装脚本里，用来识别脚本是不是本工具写的。
const ShimMarker = "# agy-rotate shim"

// ParseShim 从包装脚本内容读回生成时的参数；不是本工具生成的脚本时 ok 为 false。
func ParseShim(script []byte) (p ShimParams, ok bool) {
	if !bytes.Contains(script, []byte(ShimMarker)) {
		return ShimParams{}, false
	}
	for line := range strings.Lines(string(script)) {
		k, v, _ := strings.Cut(strings.TrimRight(line, "\n"), "=")
		switch k {
		case "REAL_AGY":
			p.RealAgy = unshq(v)
		case "PROXY":
			p.ProxyAddr = unshq(v)
		case "TERMINAL_MODE":
			p.TerminalMode = unshq(v)
		case "REMOTE_MODE":
			p.RemoteMode = unshq(v) == "1"
		case "CLIENT_CONFIG":
			p.ClientConfigDir = unshq(v)
		case "AGENT_BINARY":
			p.AgentBinary = unshq(v)
		case "HAKIMI_MODE":
			p.HakimiMode = unshq(v) == "1"
		case "AICODE_PROXY":
			p.AICodeAddr = unshq(v)
		}
	}
	return p, true
}

// Compose 渲染 compose.yaml。
func Compose(p ComposeParams) (string, error) {
	if p.WebBind == "" {
		p.WebBind = "127.0.0.1"
	}
	if p.ProxyBind == "" {
		p.ProxyBind = "127.0.0.1"
	}
	if p.PublicURL == "" {
		p.PublicURL = "http://127.0.0.1:" + strconv.Itoa(p.WebPort)
	}
	if p.SessionIdle == "" {
		p.SessionIdle = "30m"
	}
	if p.AllowedTargets == "" {
		p.AllowedTargets = "daily-cloudcode-pa.googleapis.com"
	}
	return render(composeTmpl, p)
}

// Shim 渲染 agy 包装脚本。
func Shim(p ShimParams) (string, error) { return render(shimTmpl, p) }

// shq 生成单引号包起来的 shell 字面量；unshq 是它的逆操作。
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func unshq(s string) string {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "'"), "'")
	return strings.ReplaceAll(s, `'\''`, "'")
}

func render(text string, data any) (string, error) {
	t, err := template.New("").Funcs(template.FuncMap{
		"shq":     shq,
		"boolVal": func(p *bool) bool { return p != nil && *p },
	}).Parse(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}
