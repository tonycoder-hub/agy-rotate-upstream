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
}

// ShimParams 是 agy 包装脚本模板参数。
type ShimParams struct {
	RealAgy         string // 原版 agy 的绝对路径
	ProxyAddr       string // 例如 127.0.0.1:18121
	TerminalMode    string // direct：直连；proxy：HTTPS 代理；endpoint：设置 CLOUD_CODE_URL
	RemoteMode      bool   // true：通过客户端 agent 连接中心网关
	ClientConfigDir string // 远程客户端配置目录
	AgentBinary     string // 远程 agent 使用的 agy-rotate 二进制
}

const TerminalModeEndpoint = "endpoint"

// ShimMarker 出现在生成的包装脚本里，用来识别脚本是不是本工具写的。
const ShimMarker = "# agy-rotate shim"

// isOwnShim 按 agy-shim.sh.tmpl 的固定两行头部识别本工具生成的包装脚本，
// 避免误将仅在注释或字符串中提及 ShimMarker 的第三方脚本或二进制当成自有 shim。
func isOwnShim(script []byte) bool {
	if bytes.IndexByte(script, 0) >= 0 {
		return false
	}
	first, rest, ok := bytes.Cut(script, []byte("\n"))
	if !ok || string(bytes.TrimSuffix(first, []byte("\r"))) != "#!/bin/sh" {
		return false
	}
	second, _, _ := bytes.Cut(rest, []byte("\n"))
	return string(bytes.TrimSuffix(second, []byte("\r"))) == ShimMarker
}

// ParseShim 从包装脚本内容读回生成时的参数；不是本工具生成的脚本时 ok 为 false。
// 除固定两行头部外，还要求包含全部历史模板共有的核心赋值行（REAL_AGY、PROXY、TERMINAL_MODE）
// 且均符合 shq 单引号转义格式（支持路径中合法的字面换行），防止仅有两行注释头、截断或畸形文件被误认成自有 shim。
func ParseShim(script []byte) (p ShimParams, ok bool) {
	if !isOwnShim(script) {
		return ShimParams{}, false
	}
	_, afterFirst, _ := bytes.Cut(script, []byte("\n"))
	_, afterSecond, hasMore := bytes.Cut(afterFirst, []byte("\n"))
	if !hasMore {
		return ShimParams{}, false
	}
	var hasReal, hasProxy, hasMode bool
	rest := string(afterSecond)
	for len(rest) > 0 {
		var target *string
		var keyLen int
		var isReal, isProxy, isMode, isRemote bool
		switch {
		case strings.HasPrefix(rest, "REAL_AGY="):
			keyLen, target, isReal = len("REAL_AGY="), &p.RealAgy, true
		case strings.HasPrefix(rest, "PROXY="):
			keyLen, target, isProxy = len("PROXY="), &p.ProxyAddr, true
		case strings.HasPrefix(rest, "TERMINAL_MODE="):
			keyLen, target, isMode = len("TERMINAL_MODE="), &p.TerminalMode, true
		case strings.HasPrefix(rest, "REMOTE_MODE="):
			keyLen, isRemote = len("REMOTE_MODE="), true
		case strings.HasPrefix(rest, "CLIENT_CONFIG="):
			keyLen, target = len("CLIENT_CONFIG="), &p.ClientConfigDir
		case strings.HasPrefix(rest, "AGENT_BINARY="):
			keyLen, target = len("AGENT_BINARY="), &p.AgentBinary
		default:
			_, next, found := strings.Cut(rest, "\n")
			if !found {
				break
			}
			rest = next
			continue
		}
		if keyLen == 0 {
			break
		}
		val, next, valid := parseShqLineValue(rest[keyLen:])
		if !valid {
			return ShimParams{}, false
		}
		switch {
		case isReal:
			if val == "" {
				return ShimParams{}, false
			}
			*target = val
			hasReal = true
		case isProxy:
			*target = val
			hasProxy = true
		case isMode:
			*target = val
			hasMode = true
		case isRemote:
			p.RemoteMode = val == "1"
		default:
			*target = val
		}
		rest = next
	}
	if !hasReal || !hasProxy || !hasMode {
		return ShimParams{}, false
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

// shq 生成单引号包起来的 shell 字面量。
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// parseShqLineValue 从赋值等号之后解析单个由 shq 生成的规范单引号字面量，
// 支持值中包含合法的字面换行，并要求闭合单引号后紧跟 \n、\r\n 或文件结尾。
func parseShqLineValue(s string) (val, rest string, ok bool) {
	if !strings.HasPrefix(s, "'") {
		return "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(s); {
		if s[i] == '\'' {
			if strings.HasPrefix(s[i:], `'\''`) {
				b.WriteByte('\'')
				i += 4
				continue
			}
			tail := s[i+1:]
			switch {
			case tail == "":
				return b.String(), "", true
			case strings.HasPrefix(tail, "\n"):
				return b.String(), tail[1:], true
			case strings.HasPrefix(tail, "\r\n"):
				return b.String(), tail[2:], true
			default:
				return "", "", false
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return "", "", false
}

func render(text string, data any) (string, error) {
	t, err := template.New("").Funcs(template.FuncMap{"shq": shq}).Parse(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}
