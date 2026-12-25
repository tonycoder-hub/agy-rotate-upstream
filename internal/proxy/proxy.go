// Package proxy 是给 agy 用的本地代理：每个请求从账号池租一个账号，换上它的
// Authorization 后转发到 Cloud Code，账号额度用尽等情况下自动换号重放。两种接入方式：
//   - 终端模式：HTTPS_PROXY 指向本代理，对 MITMHosts 的 CONNECT 用本地 CA 做 TLS 中间人；
//   - ACP 模式：--cloud_code_endpoint 指向本代理，明文相对路径请求按 daily 主机转发。
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/riba2534/agy-rotate/internal/certs"
	"github.com/riba2534/agy-rotate/internal/model"
)

// Config 是代理配置，零值字段取注释里的默认值。
type Config struct {
	Rotator             model.Rotator
	CA                  *certs.CA                                                         // 为 nil 时不做 MITM，CONNECT 一律走隧道
	Log                 *slog.Logger                                                      // 默认 slog.Default()
	MaxTries            int                                                               // 默认 12
	UpstreamURL         func(host string) string                                          // 默认 "https://"+host；测试指向 httptest
	Transport           http.RoundTripper                                                 // 默认：不走环境代理、HTTP/2、ResponseHeaderTimeout 10m
	Dial                func(ctx context.Context, network, addr string) (net.Conn, error) // CONNECT 隧道用，默认 net.Dialer
	StrictNonIdempotent bool                                                              // 为 true 时网络错误仅对只读白名单接口自动重试，禁止重放非幂等写/生成请求
	CompatRouting       bool                                                              // 为 true 时开启哈基米兼容路由（嵌套 request.model、桌面端生成方法与 3P 别名）
	CompositeQuota      func(ctx context.Context) (model.QuotaSummaryWireResponse, bool)  // 非 nil 时仅对本机非租约请求合成 retrieveUserQuotaSummary
}

type proxy struct {
	cfg Config
	log *slog.Logger
}

// New 返回代理的 http.Handler。
func New(cfg Config) http.Handler {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.MaxTries <= 0 {
		cfg.MaxTries = 12
	}
	if cfg.UpstreamURL == nil {
		cfg.UpstreamURL = func(host string) string { return "https://" + host }
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if cfg.Transport == nil {
		cfg.Transport = &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 10 * time.Minute,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   16,
		}
	}
	if cfg.Dial == nil {
		cfg.Dial = dialer.DialContext
	}
	return &proxy{cfg: cfg, log: cfg.Log}
}

type targetHostKey struct{}

// WithTargetHost 在请求 context 中覆盖 endpoint 模式的默认上游主机。
// 调用方应传入已校验的裸主机名（不含协议、路径或端口）；
// host 会去空白并转小写，为空时原样返回 ctx，继续使用 certs.DailyHost。
func WithTargetHost(ctx context.Context, host string) context.Context {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ctx
	}
	return context.WithValue(ctx, targetHostKey{}, host)
}

func targetHost(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	host, _ := ctx.Value(targetHostKey{}).(string)
	return host
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.connect(w, r)
	case r.URL.IsAbs():
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "agy-rotate: 不支持明文 HTTP 代理请求")
	case fromBrowser(r.Header) || !loopbackHost(r.Host):
		writeError(w, http.StatusForbidden, "PERMISSION_DENIED", "agy-rotate: 拒绝浏览器网页或非本机 Host 的请求")
	case r.URL.Path == "/healthz":
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	default:
		host := certs.DailyHost
		if target := targetHost(r.Context()); target != "" {
			host = target
		}
		p.forward(w, r, host, "endpoint")
	}
}

// fromBrowser 判断请求是否来自浏览器网页：带 Origin 或任何 Sec-Fetch-* 头。
func fromBrowser(h http.Header) bool {
	if _, ok := h["Origin"]; ok {
		return true
	}
	for k := range h {
		if strings.HasPrefix(k, "Sec-Fetch-") {
			return true
		}
	}
	return false
}

// loopbackHost 判断 Host 头是否为 127.0.0.1、localhost 或 [::1] 加端口（防 DNS rebinding）。
// 不比对监听端口：Docker 发布端口时宿主端口可能与容器内不同。
func loopbackHost(host string) bool {
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return false
	}
	switch strings.ToLower(h) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

func (p *proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "agy-rotate: CONNECT 目标缺少端口")
		return
	}
	host = strings.ToLower(host)
	if p.cfg.CA != nil && port == "443" && slices.Contains(certs.MITMHosts, host) {
		p.mitm(w, r, host)
		return
	}
	p.tunnel(w, r)
}

// mitm 用本地 CA 签的证书与客户端完成 TLS，再用一个只服务这条连接的 http.Server
// 处理其中 keep-alive 的每个请求。
func (p *proxy) mitm(w http.ResponseWriter, r *http.Request, host string) {
	conn := hijack(w)
	if conn == nil {
		return
	}
	tc := tls.Server(conn, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return p.cfg.CA.Leaf(host) },
		NextProtos:     []string{"http/1.1"},
	})
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		p.log.Warn("MITM TLS 握手失败（客户端可能没有信任本地 CA）", "host", host, "err", err)
		conn.Close()
		return
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.forward(w, r, host, "mitm") }),
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       5 * time.Minute,
		ErrorLog:          slog.NewLogLogger(p.log.Handler(), slog.LevelWarn),
	}
	_ = srv.Serve(newConnListener(tc))
}

// tunnel 把 CONNECT 原样转成 TCP 隧道。
func (p *proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	up, err := p.cfg.Dial(ctx, "tcp", r.Host)
	cancel()
	if err != nil {
		p.log.Warn("隧道连接失败", "host", r.Host, "err", err)
		writeError(w, http.StatusBadGateway, "UNAVAILABLE", "agy-rotate: 连接 "+r.Host+" 失败")
		return
	}
	conn := hijack(w)
	if conn == nil {
		up.Close()
		return
	}
	p.log.Info("隧道", "host", r.Host)
	pipe(conn, up)
}

// hijack 接管下游连接并回 "200 Connection Established"。失败时已回过错误或关闭连接，返回 nil。
func hijack(w http.ResponseWriter) net.Conn {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "agy-rotate: 无法接管连接")
		return nil
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		return nil
	}
	// 客户端可能不等 200 就发了 TLS ClientHello，这部分已被 net/http 读进缓冲区。
	if n := brw.Reader.Buffered(); n > 0 {
		head, _ := brw.Reader.Peek(n)
		return &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(bytes.Clone(head)), conn)}
	}
	return conn
}

// prefixConn 先读出 Hijack 前已缓冲的字节，再读底层连接。
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// pipe 在两条连接之间双向转发，任一方向结束后关闭两端。
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}

// connListener 把一条连接包装成只 Accept 一次的 net.Listener，让 http.Server 在这条
// 连接上处理 keep-alive 的多个请求；连接关闭后 Accept 返回 net.ErrClosed，Serve 随之返回。
type connListener struct {
	conn      net.Conn
	accepted  sync.Once
	done      chan struct{}
	closeOnce sync.Once
}

func newConnListener(c net.Conn) *connListener {
	return &connListener{conn: c, done: make(chan struct{})}
}

func (l *connListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.accepted.Do(func() { c = &listenerConn{Conn: l.conn, l: l} })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *connListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *connListener) Addr() net.Addr { return l.conn.LocalAddr() }

// listenerConn 关闭时一并关闭所属的 connListener。
type listenerConn struct {
	net.Conn
	l *connListener
}

func (c *listenerConn) Close() error {
	err := c.Conn.Close()
	c.l.Close()
	return err
}

// writeError 按 Google API 的错误格式回复，agy 能照常解析。
func writeError(w http.ResponseWriter, code int, status, msg string) {
	type rpcStatus struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	}
	body, _ := json.Marshal(struct {
		Error rpcStatus `json:"error"`
	}{rpcStatus{code, msg, status}})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	w.Write(body)
}
