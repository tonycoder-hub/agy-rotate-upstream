// Package upstream 提供统一的上游代理配置、校验、HTTP Transport 与 CONNECT 隧道拨号器。
// 未配置代理时严格保持 Proxy: nil 直连（不读取环境变量，避免回环到 agy 自身的 HTTPS_PROXY）；
// 显式配置代理时严格经代理出网，绝不静默回退直连；配置备用代理时仅在主通道尚未建立可用连接且未读取/
// 写出请求前的拨号、代理握手或 TLS 阶段回退，绝不重放已发出的请求，也不截断建连成功后的长流式响应。
package upstream

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxConnectResponseBytes = 1 << 20
	maxInterimResponses     = 8
)

var proxyHandshakeTimeoutNs atomic.Int64

func init() {
	proxyHandshakeTimeoutNs.Store(int64(15 * time.Second))
}

func getProxyHandshakeTimeout() time.Duration {
	return time.Duration(proxyHandshakeTimeoutNs.Load())
}

// Config 描述主/备上游代理配置。空值（或 direct/none）表示直连（Proxy: nil）。
type Config struct {
	Primary  string // 例如 http://127.0.0.1:19852、https://...、socks5://...、socks5h://...
	Fallback string // 可选备用代理，仅在主代理预写建连/握手失败时回退
}

// IsDirectValue 判断原始代理配置值是否显式表示直连（空串、direct 或 none）。
func IsDirectValue(raw string) bool {
	raw = strings.Trim(raw, " ")
	return raw == "" || strings.EqualFold(raw, "direct") || strings.EqualFold(raw, "none")
}

// Enabled 返回是否显式启用了上游代理配置。
func (c Config) Enabled() bool {
	return !IsDirectValue(c.Primary) || !IsDirectValue(c.Fallback)
}

// IsLoopbackURL 返回已校验的代理 URL 是否指向本机回环或未指定地址（常用于 Docker 桥接网络提示）。
func IsLoopbackURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

// Redact 脱敏代理地址中的用户名密码，便于安全写入日志或错误信息。
func Redact(raw string) string {
	raw = strings.Trim(raw, " ")
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Scheme != "" && (u.User != nil || !strings.Contains(raw, "@")) {
			return u.Redacted()
		}
	}
	return redactRawAuthority(raw)
}

func redactRawAuthority(raw string) string {
	if schemeEnd := strings.Index(raw, "://"); schemeEnd >= 0 {
		rest := raw[schemeEnd+3:]
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			return raw[:schemeEnd+3] + "***@" + rest[at+1:]
		}
		return raw
	}
	if at := strings.LastIndexByte(raw, '@'); at >= 0 {
		return "***@" + raw[at+1:]
	}
	return raw
}

// ParseProxyURL 校验并规范化上游代理 URL；空串、direct 或 none 表示直连返回 nil, nil。
// avoidListen 为本程序自身监听地址列表（如 127.0.0.1:18121），命中时拒绝以防自回环。
func ParseProxyURL(raw string, avoidListen ...string) (*url.URL, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return nil, errors.New("上游代理地址包含控制字符")
		}
	}
	raw = strings.Trim(raw, " ")
	if IsDirectValue(raw) {
		return nil, nil
	}
	redacted := Redact(raw)
	u, err := url.Parse(raw)
	if err != nil {
		if strings.Contains(raw, "@") {
			return nil, fmt.Errorf("无效的上游代理地址 %q", redacted)
		}
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			return nil, fmt.Errorf("无效的上游代理地址 %q：%w", redacted, ue.Err)
		}
		return nil, fmt.Errorf("无效的上游代理地址 %q", redacted)
	}
	if u.User == nil && strings.Contains(raw, "@") {
		return nil, fmt.Errorf("无效的上游代理地址 %q（凭据中的特殊字符需先做 URL 编码）", redacted)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("不支持的上游代理协议 %q（仅支持 http、https、socks5、socks5h）", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	port := strings.TrimSpace(u.Port())
	if host == "" || port == "" {
		return nil, fmt.Errorf("上游代理地址 %q 必须包含主机和端口", redacted)
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("上游代理地址 %q 不支持 IPv6 区域标识", redacted)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return nil, fmt.Errorf("上游代理地址 %q 端口无效", redacted)
	}
	canonPort := strconv.FormatUint(p, 10)
	if port != canonPort {
		return nil, fmt.Errorf("上游代理地址 %q 端口格式无效", redacted)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("上游代理地址 %q 不能包含路径、查询参数或片段", redacted)
	}
	if isNonCanonicalNumericIPv4(host) {
		return nil, fmt.Errorf("上游代理地址 %q 包含非规范数字 IP 主机名", redacted)
	}
	if (scheme == "socks5" || scheme == "socks5h") && u.User != nil {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
			return nil, fmt.Errorf("上游代理地址 %q 的 SOCKS5 用户名和密码长度均须为 1-255 字节", redacted)
		}
	}
	u.Scheme = scheme
	u.Host = net.JoinHostPort(host, canonPort)
	u.Path = ""
	for _, self := range avoidListen {
		if sameListenAddr(u.Host, self) {
			return nil, fmt.Errorf("上游代理地址 %s 与本机监听地址 %s 冲突（会造成回环）", u.Host, self)
		}
	}
	return u, nil
}

// isNonCanonicalNumericIPv4 识别 127.1、2130706433、0x7f000001、0177.0.0.1 等 inet_aton 形式，
// 防止绕过本机回环自检。合法的标准点分十进制 IPv4/IPv6 会先通过 netip.ParseAddr 放行。
func isNonCanonicalNumericIPv4(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return true
	}
	parts := strings.Split(trimmed, ".")
	for _, part := range parts {
		if part == "" {
			return false
		}
		if _, err := strconv.ParseUint(part, 0, 32); err != nil {
			return false
		}
	}
	return true
}

var interfaceAddrs = net.InterfaceAddrs

func sameListenAddr(proxyAddr, listenAddr string) bool {
	ha, pa, erra := net.SplitHostPort(strings.TrimSpace(proxyAddr))
	hb, pb, errb := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if erra != nil || errb != nil {
		return false
	}
	p1, e1 := strconv.ParseUint(pa, 10, 16)
	p2, e2 := strconv.ParseUint(pb, 10, 16)
	if e1 != nil || e2 != nil || p1 == 0 || p1 != p2 {
		return false
	}
	na := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ha)), ".")
	nb := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hb)), ".")
	if na == nb {
		return true
	}
	if ipa, err1 := parseCanonicalIP(ha); err1 == nil {
		if ipb, err2 := parseCanonicalIP(hb); err2 == nil && ipa == ipb {
			return true
		}
		if isUnspecifiedHost(hb) && matchesLocalInterface(ipa) {
			return true
		}
	}
	return isLoopbackHost(ha) && isLoopbackHost(hb)
}

func isUnspecifiedHost(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" {
		return true
	}
	if addr, err := parseCanonicalIP(h); err == nil {
		return addr.IsUnspecified()
	}
	return false
}

// matchesLocalInterface 检查代理目标 IP 是否命中本机任意网卡地址。
// Go 的 net.Listen("tcp", "0.0.0.0:port") 等通配符监听在双栈主机上可同时接管 IPv4/IPv6，
// 因此不对 0.0.0.0 做 IPv4-only 假设。
func matchesLocalInterface(proxyIP netip.Addr) bool {
	addrs, err := interfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if localIP, ok := netip.AddrFromSlice(ip); ok && localIP.Unmap() == proxyIP {
			return true
		}
	}
	return false
}

func parseCanonicalIP(h string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(h))
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.WithZone("").Unmap(), nil
}

func isLoopbackHost(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	switch {
	case h == "", h == "localhost", strings.HasSuffix(h, ".localhost"):
		return true
	}
	if addr, err := parseCanonicalIP(h); err == nil {
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}

type dialBudgetKey struct{}

// dialBudget 在不取消 req.Context() 的前提下把主代理的预建连预算穿透给 http.Transport 的
// DialContext/DialTLSContext（不受 net/http context.WithoutCancel 清除 deadline 的影响）。
// 一旦 GotConn 触发即置 active=false，避免后续 HTTP/2 GOAWAY 重连继承过期截止时间。
type dialBudget struct {
	deadline time.Time
	active   atomic.Bool
}

func withDialBudget(ctx context.Context, b *dialBudget) context.Context {
	return context.WithValue(ctx, dialBudgetKey{}, b)
}

func dialBudgetFromContext(ctx context.Context) (time.Time, bool) {
	if ctx == nil {
		return time.Time{}, false
	}
	b, ok := ctx.Value(dialBudgetKey{}).(*dialBudget)
	if !ok || b == nil || !b.active.Load() || b.deadline.IsZero() {
		return time.Time{}, false
	}
	return b.deadline, true
}

// ParseConfig 校验主/备上游代理配置组合。禁止仅配置备用代理而不配置主代理（否则会优先直连）。
func ParseConfig(cfg Config, avoidListen ...string) (primaryURL, fallbackURL *url.URL, err error) {
	primaryURL, err = ParseProxyURL(cfg.Primary, avoidListen...)
	if err != nil {
		return nil, nil, fmt.Errorf("主上游代理：%w", err)
	}
	fallbackURL, err = ParseProxyURL(cfg.Fallback, avoidListen...)
	if err != nil {
		return nil, nil, fmt.Errorf("备用上游代理：%w", err)
	}
	if primaryURL == nil && fallbackURL != nil {
		return nil, nil, errors.New("配置备用上游代理时必须同时配置主上游代理")
	}
	return primaryURL, fallbackURL, nil
}

// NewTransport 根据 Config 构造上游 HTTP RoundTripper。
// 主备代理同时配置时，仅在主通道尚未建立可用连接且未读取/写出请求（拨号/CONNECT/SOCKS5/TLS 失败）时自动回退到备用通道。
func NewTransport(cfg Config, responseHeaderTimeout time.Duration, avoidListen ...string) (http.RoundTripper, error) {
	primaryURL, fallbackURL, err := ParseConfig(cfg, avoidListen...)
	if err != nil {
		return nil, err
	}
	primary := buildHTTPTransport(primaryURL, responseHeaderTimeout, nil)
	if fallbackURL == nil {
		return primary, nil
	}
	fallback := buildHTTPTransport(fallbackURL, responseHeaderTimeout, nil)
	return &fallbackRoundTripper{primary: primary, fallback: fallback}, nil
}

// NewHTTPClient 构造带统一上游代理的 http.Client。
func NewHTTPClient(cfg Config, timeout time.Duration, avoidListen ...string) (*http.Client, error) {
	tr, err := NewTransport(cfg, timeout, avoidListen...)
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: timeout, Transport: tr}, nil
}

func newBaseHTTPTransport(responseHeaderTimeout time.Duration) *http.Transport {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           boundedTCPDial(dialer),
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   16,
	}
}

func boundedTCPDial(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dl := handshakeDeadline(ctx)
		dialCtx, cancel := context.WithDeadline(ctx, dl)
		defer cancel()
		return base.DialContext(dialCtx, network, addr)
	}
}

func cloneTargetTLSConfig(tr *http.Transport, addr string) (*tls.Config, error) {
	var cfg *tls.Config
	if tr.TLSClientConfig != nil {
		cfg = tr.TLSClientConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		cfg.ServerName = host
	}
	// 严格以 http.Transport 初始化后的 HTTP/2 状态为准：当 HTTP/2 未启用
	// （如 GODEBUG=http2client=0 或显式清空 TLSNextProto）时移除 "h2"，避免协商错协议。
	if tr.TLSNextProto["h2"] == nil && len(cfg.NextProtos) > 0 {
		filtered := make([]string, 0, len(cfg.NextProtos))
		for _, p := range cfg.NextProtos {
			if p != "h2" {
				filtered = append(filtered, p)
			}
		}
		cfg.NextProtos = filtered
	}
	return cfg, nil
}

func cloneProxyTLSConfig(base *tls.Config, serverName string) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = serverName
	}
	return cfg
}

func attachBoundedTLSDialer(tr *http.Transport, dialTunnel func(ctx context.Context, network, addr string) (net.Conn, error)) {
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dl := handshakeDeadline(ctx)
		hsCtx, cancel := context.WithDeadline(ctx, dl)
		defer cancel()
		conn, err := dialTunnel(hsCtx, network, addr)
		if err != nil {
			return nil, err
		}
		tlsCfg, err := cloneTargetTLSConfig(tr, addr)
		if err != nil {
			conn.Close()
			return nil, err
		}
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(hsCtx); err != nil {
			conn.Close()
			return nil, err
		}
		return tc, nil
	}
}

type writeCountingConn struct {
	net.Conn
	written atomic.Int64
}

func (c *writeCountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.written.Add(int64(n))
	}
	return n, err
}

func wrapWriteCountingDial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &writeCountingConn{Conn: conn}, nil
	}
}

func underlyingWritten(c net.Conn) (int64, bool) {
	for c != nil {
		if wc, ok := c.(*writeCountingConn); ok {
			return wc.written.Load(), true
		}
		if unwrapper, ok := c.(interface{ NetConn() net.Conn }); ok {
			c = unwrapper.NetConn()
			continue
		}
		break
	}
	return 0, false
}

func buildHTTPTransport(proxyURL *url.URL, responseHeaderTimeout time.Duration, proxyTLSConfig *tls.Config) http.RoundTripper {
	if proxyURL == nil {
		tr := newBaseHTTPTransport(responseHeaderTimeout)
		tr.DialContext = wrapWriteCountingDial(tr.DialContext)
		attachBoundedTLSDialer(tr, tr.DialContext)
		return tr
	}
	switch proxyURL.Scheme {
	case "socks5", "socks5h":
		// 对 socks5/socks5h 使用有界握手的自定义 DialContext 与 DialTLSContext，避免 Go 标准库
		// http.ProxyURL 在静默 SOCKS5 代理上脱离请求取消信号导致 goroutine 和连接泄漏。
		tr := newBaseHTTPTransport(responseHeaderTimeout)
		dialTunnel := wrapWriteCountingDial(buildDialFunc(proxyURL, proxyTLSConfig))
		tr.DialContext = dialTunnel
		attachBoundedTLSDialer(tr, dialTunnel)
		return tr
	case "http", "https":
		// 对 https 目标改由自定义 DialTLSContext 完成有界 HTTP CONNECT 隧道与内层 TLS（保留 HTTP/2 ALPN），
		// 避免标准库硬编码 1 分钟 CONNECT 超时阻塞回退；对明文 http 目标仍由标准库经 http.ProxyURL
		// 发送 absolute-URI 代理请求，并在代理为 https 时对代理外层 TLS 握手施加以同一有界预算。
		httpTr := newBaseHTTPTransport(responseHeaderTimeout)
		httpTr.DialContext = wrapWriteCountingDial(httpTr.DialContext)
		httpTr.Proxy = http.ProxyURL(proxyURL)
		if proxyURL.Scheme == "https" {
			httpTr.ForceAttemptHTTP2 = false
			baseDial := httpTr.DialContext
			httpTr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				dl := handshakeDeadline(ctx)
				hsCtx, cancel := context.WithDeadline(ctx, dl)
				defer cancel()
				rawConn, err := baseDial(hsCtx, network, addr)
				if err != nil {
					return nil, err
				}
				tlsCfg := cloneProxyTLSConfig(proxyTLSConfig, proxyURL.Hostname())
				tlsCfg.NextProtos = []string{"http/1.1"}
				tc := tls.Client(rawConn, tlsCfg)
				if err := tc.HandshakeContext(hsCtx); err != nil {
					rawConn.Close()
					return nil, err
				}
				return tc, nil
			}
		}
		httpsTr := newBaseHTTPTransport(responseHeaderTimeout)
		dialTunnel := wrapWriteCountingDial(buildDialFunc(proxyURL, proxyTLSConfig))
		httpsTr.DialContext = dialTunnel
		attachBoundedTLSDialer(httpsTr, dialTunnel)
		return &httpProxyTransport{httpTr: httpTr, httpsTr: httpsTr}
	default:
		return newBaseHTTPTransport(responseHeaderTimeout)
	}
}

type httpProxyTransport struct {
	httpTr  *http.Transport
	httpsTr *http.Transport
}

func (t *httpProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL != nil && strings.EqualFold(req.URL.Scheme, "https") {
		return t.httpsTr.RoundTrip(req)
	}
	return t.httpTr.RoundTrip(req)
}

func (t *httpProxyTransport) CloseIdleConnections() {
	t.httpTr.CloseIdleConnections()
	t.httpsTr.CloseIdleConnections()
}

// fallbackRoundTripper 仅在主通道尚未建立可用连接且未读取/写出任何请求字节前（拨号、代理 CONNECT/SOCKS5、TLS 握手失败）
// 自动回退到备用通道；一旦连接已建立或已有字节写出，绝不重放到备用通道。
// 主通道预建连预算只作用于 DialContext/DialTLSContext，不取消调用方的 req.Context()，
// 避免与 GotConn 产生 TOCTOU 竞态或截断正常长流式响应。
type fallbackRoundTripper struct {
	primary  http.RoundTripper
	fallback http.RoundTripper
}

func (rt *fallbackRoundTripper) CloseIdleConnections() {
	type idleCloser interface{ CloseIdleConnections() }
	if c, ok := rt.primary.(idleCloser); ok {
		c.CloseIdleConnections()
	}
	if c, ok := rt.fallback.(idleCloser); ok {
		c.CloseIdleConnections()
	}
}

func (rt *fallbackRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	origCtx := req.Context()
	var (
		mu             sync.Mutex
		gotConn        bool
		wrote          bool
		everWroteWire  bool
		lastReused     bool
		lastConn       net.Conn
		lastWritten    int64
		hasLastWritten bool
	)
	var budget *dialBudget
	if d := primaryConnectBudget(origCtx); d > 0 {
		budget = &dialBudget{deadline: time.Now().Add(d)}
		budget.active.Store(true)
	}
	trace := &httptrace.ClientTrace{
		GetConn: func(string) {
			mu.Lock()
			if lastConn != nil && hasLastWritten {
				if cur, ok := underlyingWritten(lastConn); ok && cur > lastWritten {
					everWroteWire = true
				}
			}
			// 仅当上一轮命中连接池里的陈旧复用连接且确认底层连接零字节写出时，
			// 才允许在 http.Transport 内部淘汰重试新拨号失败后回退到备用代理；
			// 若底层连接已有字节写出（含携带 Idempotency-Key 被 stdlib 重试的 POST），绝不回退重放。
			if lastReused && !everWroteWire && hasLastWritten {
				gotConn = false
				wrote = false
				lastReused = false
				lastConn = nil
				hasLastWritten = false
				if budget != nil && time.Now().Before(budget.deadline) {
					budget.active.Store(true)
				}
			}
			mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			gotConn = true
			lastReused = info.Reused
			lastConn = info.Conn
			lastWritten, hasLastWritten = underlyingWritten(info.Conn)
			if budget != nil {
				budget.active.Store(false)
			}
			mu.Unlock()
		},
		WroteHeaders: func() {
			mu.Lock()
			wrote = true
			mu.Unlock()
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			mu.Lock()
			wrote = true
			mu.Unlock()
		},
	}

	pCtx := httptrace.WithClientTrace(origCtx, trace)
	if budget != nil {
		pCtx = withDialBudget(pCtx, budget)
	}
	req1 := req.Clone(pCtx)
	var bodyGuard *unreadBodyGuard
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		// 对不可重建的流式请求体（如 /gateway/v1/tunnel 的 io.PipeReader），暂缓 transport
		// 在建连失败时的自动 Close；若确未发生任何 Read 且未建连，可无损转交备用通道。
		bodyGuard = &unreadBodyGuard{rc: req.Body}
		req1.Body = bodyGuard
	}

	resp, err := rt.primary.RoundTrip(req1)
	if err == nil {
		if bodyGuard != nil {
			bodyGuard.release()
		}
		return resp, nil
	}
	mu.Lock()
	if lastConn != nil && hasLastWritten {
		if cur, ok := underlyingWritten(lastConn); ok && cur > lastWritten {
			everWroteWire = true
		}
	}
	disqualified := everWroteWire || gotConn || wrote
	mu.Unlock()
	if origCtx.Err() != nil || disqualified {
		if bodyGuard != nil {
			bodyGuard.release()
		}
		return nil, err
	}

	req2 := req.Clone(origCtx)
	if req.Body != nil && req.Body != http.NoBody {
		if bodyGuard != nil {
			if !bodyGuard.canReuse() {
				bodyGuard.release()
				return nil, err
			}
			req2.Body = req.Body
		} else {
			body, berr := req.GetBody()
			if berr != nil {
				return nil, err
			}
			req2.Body = body
		}
	}
	return rt.fallback.RoundTrip(req2)
}

func primaryConnectBudget(ctx context.Context) time.Duration {
	budget := getProxyHandshakeTimeout() / 2
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 200*time.Millisecond {
			return 0
		}
		if half := rem / 2; budget <= 0 || half < budget {
			budget = half
		}
	}
	if budget <= 0 {
		return 0
	}
	return budget
}

// unreadBodyGuard 包装不可重建的请求体：在主通道尚未读取任何字节前暂缓 Close，
// 允许预写建连失败时把完好未读的底层 ReadCloser 转交备用通道；一旦开始读取或放弃回退即放行关闭。
type unreadBodyGuard struct {
	rc             io.ReadCloser
	mu             sync.Mutex
	readStarted    bool
	passthrough    bool
	closeRequested bool
	closed         bool
}

func (g *unreadBodyGuard) Read(p []byte) (int, error) {
	g.mu.Lock()
	if g.closeRequested {
		needClose := !g.closed
		g.closed = true
		g.mu.Unlock()
		if needClose {
			_ = g.rc.Close()
		}
		return 0, io.ErrClosedPipe
	}
	g.readStarted = true
	g.mu.Unlock()
	return g.rc.Read(p)
}

func (g *unreadBodyGuard) Close() error {
	g.mu.Lock()
	g.closeRequested = true
	if !g.passthrough && !g.readStarted {
		g.mu.Unlock()
		return nil
	}
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.mu.Unlock()
	return g.rc.Close()
}

func (g *unreadBodyGuard) release() {
	g.mu.Lock()
	g.passthrough = true
	needClose := g.closeRequested && !g.closed
	if needClose {
		g.closed = true
	}
	g.mu.Unlock()
	if needClose {
		_ = g.rc.Close()
	}
}

func (g *unreadBodyGuard) canReuse() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.readStarted && !g.closed
}

// NewDialer 构造用于原始 TCP/TLS 隧道（如 proxy.Config.Dial / gateway.Config.Dial）的拨号函数。
// 显式配置了代理时严格经代理建隧道，绝不静默回退直连；配置了备用代理时为主备拆分握手预算，
// 避免主代理超时耗尽整个外部截止时间导致备用代理无法启动。
func NewDialer(cfg Config, avoidListen ...string) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	primaryURL, fallbackURL, err := ParseConfig(cfg, avoidListen...)
	if err != nil {
		return nil, err
	}
	primaryDial := buildDialFunc(primaryURL, nil)
	if fallbackURL == nil {
		return primaryDial, nil
	}
	fallbackDial := buildDialFunc(fallbackURL, nil)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		pCtx := ctx
		var cancel context.CancelFunc
		budget := getProxyHandshakeTimeout() / 2
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl) / 2; rem > 0 && (budget <= 0 || rem < budget) {
				budget = rem
			}
		}
		if budget > 0 {
			pCtx, cancel = context.WithTimeout(ctx, budget)
			defer cancel()
		}
		conn, err := primaryDial(pCtx, network, addr)
		if err == nil || ctx.Err() != nil {
			return conn, err
		}
		return fallbackDial(ctx, network, addr)
	}, nil
}

func handshakeDeadline(ctx context.Context) time.Time {
	dl := time.Now().Add(getProxyHandshakeTimeout())
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	if hintDL, ok := dialBudgetFromContext(ctx); ok && hintDL.Before(dl) {
		dl = hintDL
	}
	return dl
}

func buildDialFunc(proxyURL *url.URL, proxyTLSConfig *tls.Config) func(ctx context.Context, network, addr string) (net.Conn, error) {
	base := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if proxyURL == nil {
		return boundedTCPDial(base)
	}
	switch proxyURL.Scheme {
	case "http", "https":
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasPrefix(network, "tcp") {
				return nil, fmt.Errorf("HTTP 代理不支持网络类型 %q", network)
			}
			return dialHTTPConnect(ctx, base, proxyURL, proxyTLSConfig, addr)
		}
	case "socks5", "socks5h":
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasPrefix(network, "tcp") {
				return nil, fmt.Errorf("SOCKS5 代理不支持网络类型 %q", network)
			}
			return dialSOCKS5(ctx, base, proxyURL, addr)
		}
	default:
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("不支持的上游代理协议 %q", proxyURL.Scheme)
		}
	}
}

func normalizeTargetAddr(targetAddr string) (host string, port uint16, canonical string, err error) {
	for i := 0; i < len(targetAddr); i++ {
		b := targetAddr[i]
		if b <= 0x20 || b >= 0x7f || b == '/' || b == '?' || b == '#' || b == '@' || b == '\\' {
			return "", 0, "", fmt.Errorf("无效的目标地址 %q", targetAddr)
		}
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil || host == "" {
		return "", 0, "", fmt.Errorf("无效的目标地址 %q", targetAddr)
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return "", 0, "", fmt.Errorf("无效的目标端口 %q", portStr)
	}
	canonPort := strconv.FormatUint(p, 10)
	return host, uint16(p), net.JoinHostPort(host, canonPort), nil
}

func dialHTTPConnect(ctx context.Context, base *net.Dialer, proxyURL *url.URL, proxyTLSConfig *tls.Config, targetAddr string) (net.Conn, error) {
	_, _, canonicalTarget, err := normalizeTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	dl := handshakeDeadline(ctx)
	hsCtx, cancel := context.WithDeadline(ctx, dl)
	defer cancel()
	rawConn, err := base.DialContext(hsCtx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	conn := rawConn
	_ = conn.SetDeadline(dl)
	if proxyURL.Scheme == "https" {
		tlsCfg := cloneProxyTLSConfig(proxyTLSConfig, proxyURL.Hostname())
		tlsCfg.NextProtos = []string{"http/1.1"}
		tc := tls.Client(rawConn, tlsCfg)
		if err := tc.HandshakeContext(hsCtx); err != nil {
			rawConn.Close()
			return nil, err
		}
		conn = tc
		_ = conn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(hsCtx, func() { _ = conn.SetDeadline(time.Now()) })
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", canonicalTarget, canonicalTarget)
	if proxyURL.User != nil {
		u := proxyURL.User.Username()
		p, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u + ":" + p))
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	reqBuf.WriteString("\r\n")
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		stopCancel()
		conn.Close()
		if hsCtx.Err() != nil {
			return nil, hsCtx.Err()
		}
		return nil, err
	}
	br := bufio.NewReader(io.LimitReader(conn, maxConnectResponseBytes))
	connectReq := &http.Request{Method: http.MethodConnect}
	var resp *http.Response
	for interim := 0; ; interim++ {
		resp, err = http.ReadResponse(br, connectReq)
		if err != nil {
			break
		}
		if resp.StatusCode >= 100 && resp.StatusCode <= 199 && resp.StatusCode != http.StatusSwitchingProtocols {
			if interim >= maxInterimResponses {
				err = errors.New("上游代理返回过多 1xx 临时响应")
				break
			}
			continue
		}
		break
	}
	if !stopCancel() || hsCtx.Err() != nil {
		conn.Close()
		if hsCtx.Err() != nil {
			return nil, hsCtx.Err()
		}
		return nil, context.DeadlineExceeded
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		conn.Close()
		return nil, fmt.Errorf("上游代理 CONNECT %s 失败：HTTP %d", canonicalTarget, resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	if n := br.Buffered(); n > 0 {
		head, _ := br.Peek(n)
		buf := append([]byte(nil), head...)
		return newBufferedConn(conn, buf), nil
	}
	return conn, nil
}

// dialSOCKS5 实现最小 RFC 1928 / RFC 1929 SOCKS5 TCP CONNECT（零外部依赖）。
// 非 IP 目标统一发送 ATYP=0x03 域名交由代理端远端解析，避免本地 DNS 泄漏。
func dialSOCKS5(ctx context.Context, base *net.Dialer, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	host, portNum, _, err := normalizeTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	var user, pass string
	if proxyURL.User != nil {
		user = proxyURL.User.Username()
		pass, _ = proxyURL.User.Password()
		if len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
			return nil, errors.New("SOCKS5 用户名和密码长度均须为 1-255 字节")
		}
	}
	dl := handshakeDeadline(ctx)
	hsCtx, cancel := context.WithDeadline(ctx, dl)
	defer cancel()
	conn, err := base.DialContext(hsCtx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(dl)
	stopCancel := context.AfterFunc(hsCtx, func() { _ = conn.SetDeadline(time.Now()) })
	fail := func(err error) (net.Conn, error) {
		stopCancel()
		conn.Close()
		if hsCtx.Err() != nil {
			return nil, hsCtx.Err()
		}
		return nil, err
	}

	// 1. 认证协商
	methods := []byte{0x00}
	if proxyURL.User != nil {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fail(err)
	}
	var mresp [2]byte
	if _, err := io.ReadFull(conn, mresp[:]); err != nil {
		return fail(err)
	}
	if mresp[0] != 0x05 {
		return fail(fmt.Errorf("SOCKS5 响应版本异常：%d", mresp[0]))
	}
	switch mresp[1] {
	case 0x00:
	case 0x02:
		if proxyURL.User == nil {
			return fail(errors.New("SOCKS5 代理要求用户名密码认证但未提供凭据"))
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 0x01, byte(len(user)))
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return fail(err)
		}
		var aresp [2]byte
		if _, err := io.ReadFull(conn, aresp[:]); err != nil {
			return fail(err)
		}
		if aresp[0] != 0x01 || aresp[1] != 0x00 {
			return fail(errors.New("SOCKS5 认证失败"))
		}
	default:
		return fail(fmt.Errorf("SOCKS5 代理拒绝认证方式：0x%02x", mresp[1]))
	}

	// 2. CONNECT 请求
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(errors.New("SOCKS5 目标域名过长"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], portNum)
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(err)
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 || hdr[2] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 CONNECT 失败：ver=0x%02x code=0x%02x rsv=0x%02x", hdr[0], hdr[1], hdr[2]))
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(err)
		}
		skip = int(l[0]) + 2
	default:
		return fail(fmt.Errorf("SOCKS5 未知地址类型：0x%02x", hdr[3]))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		return fail(err)
	}
	if !stopCancel() || hsCtx.Err() != nil {
		conn.Close()
		if hsCtx.Err() != nil {
			return nil, hsCtx.Err()
		}
		return nil, context.DeadlineExceeded
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

type closeWriter interface {
	CloseWrite() error
}

func newBufferedConn(conn net.Conn, head []byte) net.Conn {
	bc := &bufferedConn{Conn: conn, r: io.MultiReader(bytes.NewReader(head), conn)}
	if cw, ok := conn.(closeWriter); ok {
		return &bufferedCloseWriteConn{bufferedConn: bc, cw: cw}
	}
	return bc
}

type bufferedConn struct {
	net.Conn
	rmu sync.Mutex
	r   io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return c.r.Read(p)
}

type bufferedCloseWriteConn struct {
	*bufferedConn
	cw closeWriter
}

func (c *bufferedCloseWriteConn) CloseWrite() error { return c.cw.CloseWrite() }
