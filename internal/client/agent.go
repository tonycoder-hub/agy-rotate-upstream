package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/riba2534/agy-rotate/internal/certs"
)

const (
	maxBody     = 64 << 20
	forwardPath = "/gateway/v1/forward"
)

type AgentConfig struct {
	Server  string
	Token   string
	Session string
	Listen  string
	CADir   string
	Log     *slog.Logger
	HTTP    *http.Client
}

type Agent struct {
	cfg    AgentConfig
	server *url.URL
	ca     *certs.CA
	http   *http.Client
	log    *slog.Logger
}

func NewAgent(cfg AgentConfig) (*Agent, error) {
	if strings.TrimSpace(cfg.Server) == "" {
		return nil, errors.New("agent: server is required")
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.Server), "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("agent: invalid server URL")
	}
	if cfg.Token == "" {
		return nil, errors.New("agent: token is required")
	}
	if cfg.Session == "" {
		return nil, errors.New("agent: session is required")
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.CADir == "" {
		cfg.CADir = Dir()
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 0, Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, ResponseHeaderTimeout: 10 * time.Minute, IdleConnTimeout: 90 * time.Second}}
	}
	ca, err := certs.LoadOrCreate(cfg.CADir)
	if err != nil {
		return nil, fmt.Errorf("agent: load CA: %w", err)
	}
	return &Agent{cfg: cfg, server: u, ca: ca, http: cfg.HTTP, log: cfg.Log}, nil
}

func (a *Agent) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return err
	}
	// The first line is intentionally machine-readable for the shim.
	fmt.Printf("AGY_ROTATE_AGENT_LISTEN=%s\n", ln.Addr().String())
	return a.serve(ctx, ln)
}

func (a *Agent) serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	srv := &http.Server{Handler: a, BaseContext: func(net.Listener) context.Context { return ctx }, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 5 * time.Minute}
	stop := context.AfterFunc(ctx, func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	})
	defer stop()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (a *Agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		a.connect(w, r)
		return
	}
	if r.URL.IsAbs() {
		writeAgentError(w, http.StatusBadRequest, "absolute proxy requests are not supported")
		return
	}
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"mode":"remote_agent"}`)
		return
	}
	a.forward(w, r, certs.DailyHost)
}

func (a *Agent) connect(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		writeAgentError(w, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	host = strings.ToLower(host)
	if !containsHost(host) {
		a.tunnel(w, r)
		return
	}
	conn := hijack(w)
	if conn == nil {
		return
	}
	tc := tls.Server(conn, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return a.ca.Leaf(host) }, NextProtos: []string{"http/1.1"}})
	hsCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	err = tc.HandshakeContext(hsCtx)
	cancel()
	if err != nil || r.Context().Err() != nil {
		_ = conn.Close()
		return
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { a.forward(w, req, host) }),
		BaseContext:       func(net.Listener) context.Context { return r.Context() },
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       5 * time.Minute,
	}
	listener := newSingleConnListener(tc)
	stop := context.AfterFunc(r.Context(), func() {
		_ = conn.Close()
		_ = tc.Close()
		_ = listener.Close()
		_ = srv.Close()
	})
	defer func() {
		stop()
		if r.Context().Err() != nil {
			_ = conn.Close()
		}
		_ = tc.Close()
		_ = listener.Close()
		_ = srv.Close()
	}()
	_ = srv.Serve(listener)
}

func containsHost(host string) bool {
	for _, h := range certs.MITMHosts {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

func (a *Agent) tunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err == nil && port == "443" && containsTunnelHost(host) {
		a.relayTunnel(w, r, strings.ToLower(host))
		return
	}
	d := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	up, err := d.DialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		writeAgentError(w, http.StatusBadGateway, "tunnel failed")
		return
	}
	defer up.Close()
	conn := hijack(w)
	if conn == nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(r.Context(), func() {
		_ = conn.Close()
		_ = up.Close()
	})
	defer stop()
	if r.Context().Err() != nil {
		return
	}
	pipe(conn, up)
}

func containsTunnelHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, allowed := range certs.TunnelHosts {
		if host == allowed {
			return true
		}
	}
	return false
}

// relayTunnel 把少量需要中心出口的原始 TLS 隧道转发到中心。请求和响应
// 通过一个 HTTP POST 全双工流传输，TLS 内容本身不在中心解密。
func (a *Agent) relayTunnel(w http.ResponseWriter, r *http.Request, host string) {
	conn := hijack(w)
	if conn == nil {
		return
	}

	reqCtx, reqCancel := context.WithCancel(r.Context())
	pr, pw := io.Pipe()
	closeAll := sync.OnceFunc(func() {
		_ = conn.Close()
		_ = pr.Close()
		_ = pw.CloseWithError(io.ErrClosedPipe)
	})
	stopClose := context.AfterFunc(reqCtx, closeAll)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, a.server.ResolveReference(&url.URL{Path: "/gateway/v1/tunnel"}).String(), pr)
	if err != nil {
		stopClose()
		reqCancel()
		closeAll()
		return
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("X-Agy-Session", a.cfg.Session)
	req.Header.Set("X-Agy-Tunnel-Addr", net.JoinHostPort(host, "443"))

	uploadDone := make(chan struct{})
	go func() {
		defer close(uploadDone)
		buf := make([]byte, 32<<10)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				if _, werr := pw.Write(buf[:n]); werr != nil {
					_ = pw.CloseWithError(werr)
					return
				}
			}
			if rerr == io.EOF {
				// 保留 TCP 半关闭：只向上游发送干净 EOF，不取消请求，等待上游尾包发送完毕。
				_ = pw.CloseWithError(nil)
				return
			}
			if rerr != nil {
				_ = pw.CloseWithError(rerr)
				reqCancel()
				return
			}
		}
	}()
	defer func() {
		stopClose()
		reqCancel()
		closeAll()
		<-uploadDone
	}()

	resp, err := a.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(conn, resp.Body)
	}
}

func (a *Agent) forward(w http.ResponseWriter, r *http.Request, host string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		writeAgentError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	target := a.server.ResolveReference(&url.URL{Path: forwardPath})
	reqMethod := r.Method
	if reqMethod != http.MethodPost {
		reqMethod = http.MethodPost
	}
	req, err := http.NewRequestWithContext(r.Context(), reqMethod, target.String(), bytes.NewReader(body))
	if err != nil {
		writeAgentError(w, http.StatusBadGateway, "build gateway request failed")
		return
	}
	req.Header = r.Header.Clone()
	req.Header.Del("Authorization")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Content-Length")
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("X-Agy-Session", a.cfg.Session)
	req.Header.Set("X-Agy-Target-Host", host)
	if r.Method != http.MethodPost {
		req.Header.Set("X-Agy-Target-Method", r.Method)
	}
	path := r.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	req.Header.Set("X-Agy-Target-Path", path)
	resp, err := a.http.Do(req)
	if err != nil {
		writeAgentError(w, http.StatusBadGateway, "gateway request failed")
		return
	}
	defer resp.Body.Close()
	if err := streamResponse(w, resp); err != nil {
		// 已经开始写响应，只能中止连接，避免下游把截断的流当成完整响应。
		panic(http.ErrAbortHandler)
	}
}

func streamResponse(w http.ResponseWriter, resp *http.Response) error {
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if ferr := rc.Flush(); ferr != nil && !errors.Is(ferr, http.ErrNotSupported) {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if hopHeader(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
func hopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length":
		return true
	}
	return false
}
func writeAgentError(w http.ResponseWriter, status int, msg string) {
	http.Error(w, "agy-rotate agent: "+msg, status)
}

func hijack(w http.ResponseWriter) net.Conn {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		writeAgentError(w, http.StatusInternalServerError, "cannot hijack connection")
		return nil
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		return nil
	}
	if n := brw.Reader.Buffered(); n > 0 {
		head, _ := brw.Reader.Peek(n)
		return &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(bytes.Clone(head)), conn)}
	}
	return conn
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type singleConnListener struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
	used bool
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{conn: conn, done: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	if l.used {
		<-l.done
		return nil, net.ErrClosed
	}
	l.used = true
	return &singleConn{Conn: l.conn, done: l.done, once: &l.once}, nil
}
func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type singleConn struct {
	net.Conn
	done chan struct{}
	once *sync.Once
}

func (c *singleConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

var _ http.Handler = (*Agent)(nil)
