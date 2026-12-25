// Package gateway 暴露中心 agy-rotate 的远程流式转发接口。
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/riba2534/agy-rotate/internal/certs"
	"github.com/riba2534/agy-rotate/internal/lease"
	"github.com/riba2534/agy-rotate/internal/model"
	"github.com/riba2534/agy-rotate/internal/proxy"
)

const (
	defaultMaxBody = 64 << 20
	machinePrefix  = "agy_machine_"
)

// MachineRegistry 是中心机器和 token 的最小持久化接口。internal/store.Store 已实现。
type MachineRegistry interface {
	CreateMachine(context.Context, model.Machine) error
	GetMachineByTokenHash(context.Context, string) (model.Machine, error)
	TouchMachine(context.Context, string, string, string, time.Time) error
}

// SettingsStore 用于保存可轮换的中心网关设置，例如一次性注册 token。
type SettingsStore interface {
	GetSetting(context.Context, string) (string, error)
	SetSetting(context.Context, string, string) error
}

type bootstrapRegistrar interface {
	RegisterMachineWithBootstrap(ctx context.Context, token string, m model.Machine) error
}

// Config 是远程网关配置。
type Config struct {
	Rotator             model.Rotator
	Sessions            *lease.Scheduler
	Machines            MachineRegistry
	Settings            SettingsStore
	BootstrapToken      string
	AllowedHosts        []string
	MaxBody             int64
	SessionIdle         time.Duration
	PublicEnabled       bool
	Transport           http.RoundTripper                                                 // 转发上游用；为 nil 时沿用 proxy 默认直连配置
	Dial                func(ctx context.Context, network, addr string) (net.Conn, error) // 隧道上游用；为 nil 时默认直连
	StrictNonIdempotent bool
	CompatRouting       bool
	Log                 *slog.Logger
}

type Gateway struct {
	cfg       Config
	proxy     http.Handler
	allowed   map[string]bool
	log       *slog.Logger
	dial      func(ctx context.Context, network, addr string) (net.Conn, error) // 隧道用；测试注入
	registrar bootstrapRegistrar                                                // 设置态注册时的原子事务实现
}

// New 返回可挂载到 Web 服务的网关 handler。
func New(cfg Config) (*Gateway, error) {
	if cfg.Rotator == nil {
		return nil, errors.New("gateway: 缺少账号池")
	}
	if isNilValue(cfg.Machines) {
		return nil, errors.New("gateway: 缺少机器注册表")
	}
	var registrar bootstrapRegistrar
	if cfg.Settings != nil {
		if isNilValue(cfg.Settings) {
			return nil, errors.New("gateway: 设置存储不能为空")
		}
		reg, ok := cfg.Machines.(bootstrapRegistrar)
		if !ok || !sameInstance(cfg.Machines, cfg.Settings) {
			return nil, errors.New("gateway: 启用设置态注册时 Machines 和 Settings 必须指向同一个支持原子注册的存储")
		}
		registrar = reg
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = defaultMaxBody
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = 30 * time.Minute
	}
	if len(cfg.AllowedHosts) == 0 {
		cfg.AllowedHosts = []string{certs.DailyHost}
	}
	allowed := make(map[string]bool, len(cfg.AllowedHosts))
	for _, raw := range cfg.AllowedHosts {
		h := strings.ToLower(strings.TrimSpace(raw))
		if !isValidTargetHost(h) {
			return nil, fmt.Errorf("gateway: 无效的目标主机 %q（必须是裸 DNS 主机名，不能包含协议、路径或端口）", raw)
		}
		allowed[h] = true
	}
	sessions := cfg.Sessions
	if sessions == nil {
		var err error
		sessions, err = lease.New(lease.Config{Base: cfg.Rotator, Idle: cfg.SessionIdle, Log: cfg.Log})
		if err != nil {
			return nil, err
		}
	}
	dial := cfg.Dial
	if dial == nil {
		dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dial = dialer.DialContext
	}
	return &Gateway{
		cfg:       cfg,
		allowed:   allowed,
		log:       cfg.Log,
		dial:      dial,
		registrar: registrar,
		proxy: proxy.New(proxy.Config{
			Rotator:             sessions,
			MaxTries:            12,
			Transport:           cfg.Transport,
			Dial:                dial,
			StrictNonIdempotent: cfg.StrictNonIdempotent,
			CompatRouting:       cfg.CompatRouting,
			Log:                 cfg.Log,
		}),
	}, nil
}

// Handler 返回 /gateway/v1/* 路由。
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /gateway/v1/health", g.health)
	mux.HandleFunc("POST /gateway/v1/register", g.register)
	mux.HandleFunc("POST /gateway/v1/heartbeat", g.heartbeat)
	mux.HandleFunc("POST /gateway/v1/forward", g.forward)
	mux.HandleFunc("POST /gateway/v1/tunnel", g.tunnel)
	return mux
}

func (g *Gateway) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "remote": g.cfg.PublicEnabled})
}

type registerRequest struct{ Token, Name string }
type registerResponse struct {
	MachineID    string `json:"machine_id"`
	MachineToken string `json:"machine_token"`
}

func (g *Gateway) register(w http.ResponseWriter, r *http.Request) {
	bootstrap, err := g.bootstrapToken(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "bootstrap token unavailable")
		return
	}
	if bootstrap == "" {
		writeError(w, http.StatusNotFound, "remote registration disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var body registerRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid registration body")
		return
	}
	// 设置态注册不以未加锁的预检值拒绝 body.Token，避免与管理员并发轮换令牌时误拒新令牌；
	// 最终校验与一次性消费在 RegisterMachineWithBootstrap 事务内原子完成。
	if g.registrar == nil && !secureEqual(body.Token, bootstrap) {
		writeError(w, http.StatusUnauthorized, "invalid bootstrap token")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "unnamed"
	}
	now := time.Now().UTC()
	machineID, err := randomID(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create machine id")
		return
	}
	token, err := NewMachineToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create machine token")
		return
	}
	hash := MachineTokenHash(token)
	m := model.Machine{ID: machineID, Name: name, TokenHash: hash, TokenPrefix: token[:min(24, len(token))], Enabled: true,
		CreatedAt: now, LastIP: remoteIP(r), ClientVersion: r.Header.Get("X-Agy-Client-Version")}
	if g.registrar != nil {
		if err := g.registrar.RegisterMachineWithBootstrap(r.Context(), body.Token, m); err != nil {
			switch {
			case errors.Is(err, model.ErrBootstrapDisabled):
				writeError(w, http.StatusNotFound, "remote registration disabled")
			case errors.Is(err, model.ErrBootstrapInvalid):
				writeError(w, http.StatusUnauthorized, "invalid bootstrap token")
			case errors.Is(err, model.ErrConflict):
				writeError(w, http.StatusConflict, "machine registration failed")
			default:
				writeError(w, http.StatusInternalServerError, "machine registration failed")
			}
			return
		}
		writeJSON(w, http.StatusCreated, registerResponse{MachineID: machineID, MachineToken: token})
		return
	}
	if err := g.cfg.Machines.CreateMachine(r.Context(), m); err != nil {
		writeError(w, http.StatusConflict, "machine registration failed")
		return
	}
	writeJSON(w, http.StatusCreated, registerResponse{MachineID: machineID, MachineToken: token})
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

// sameInstance 判断两个非空接口值是否指向同一个底层实例，避免对不可比较类型直接比较触发 panic。
func sameInstance(a, b any) bool {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() || !va.Comparable() || !vb.Comparable() {
		return false
	}
	return a == b
}

func (g *Gateway) bootstrapToken(ctx context.Context) (string, error) {
	if g.cfg.Settings != nil {
		v, err := g.cfg.Settings.GetSetting(ctx, "gateway.bootstrap_token")
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(v), nil
	}
	return strings.TrimSpace(g.cfg.BootstrapToken), nil
}

func (g *Gateway) heartbeat(w http.ResponseWriter, r *http.Request) {
	m, ok := g.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid machine token")
		return
	}
	if err := g.cfg.Machines.TouchMachine(r.Context(), m.ID, remoteIP(r), r.Header.Get("X-Agy-Client-Version"), time.Now().UTC()); err != nil {
		writeError(w, http.StatusInternalServerError, "machine heartbeat failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "machine_id": m.ID})
}

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request) {
	m, ok := g.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid machine token")
		return
	}
	if !g.cfg.PublicEnabled {
		writeError(w, http.StatusForbidden, "remote gateway disabled")
		return
	}
	host := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Agy-Target-Host")))
	if host == "" || !g.allowed[host] {
		writeError(w, http.StatusForbidden, "target host is not allowed")
		return
	}
	targetURL, ok := parseTargetPath(r.Header.Get("X-Agy-Target-Path"))
	if !ok {
		writeError(w, http.StatusBadRequest, "target path must be relative")
		return
	}
	session := strings.TrimSpace(r.Header.Get("X-Agy-Session"))
	if session == "" || len(session) > 128 {
		writeError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	targetMethod, ok := parseTargetMethod(r.Header, r.Method)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid target method")
		return
	}
	if err := g.cfg.Machines.TouchMachine(r.Context(), m.ID, remoteIP(r), r.Header.Get("X-Agy-Client-Version"), time.Now().UTC()); err != nil {
		writeError(w, http.StatusUnauthorized, "machine is unavailable")
		return
	}
	// 鉴权与目标校验全部通过后再清除连接读写超时，避免外层 Web 服务的 ReadTimeout/WriteTimeout
	// 截断长耗时 SSE 响应（例如深度思考）或慢链路大请求体。
	if err := clearStreamDeadlines(http.NewResponseController(w)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not clear stream deadlines")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, g.cfg.MaxBody)
	// proxy.Handler 要求本机 Host，并按 context 里的目标主机与相对路径转发到 Cloud Code。
	// 转发前只保留清洗后的请求头，Authorization 由 proxy.forward 替换为账号池令牌。
	ctx := lease.WithIdentity(r.Context(), lease.Identity{MachineID: m.ID, SessionID: session})
	ctx = proxy.WithTargetHost(ctx, host)
	rr := r.Clone(ctx)
	rr.Method = targetMethod
	rr.URL = &url.URL{
		Path:       targetURL.Path,
		RawPath:    targetURL.RawPath,
		RawQuery:   targetURL.RawQuery,
		ForceQuery: targetURL.ForceQuery,
	}
	rr.RequestURI = targetURL.RequestURI()
	rr.Host = "127.0.0.1:18121"
	rr.Header = sanitizeForwardHeaders(r.Header)
	g.proxy.ServeHTTP(w, rr)
}

// tunnel 为远程客户端提供受限的原始 TLS 隧道。只有 certs.TunnelHosts
// 中的域名可以使用，避免把中心网关变成任意 TCP 转发器。
func (g *Gateway) tunnel(w http.ResponseWriter, r *http.Request) {
	m, ok := g.authenticate(r)
	if !ok || !g.cfg.PublicEnabled {
		writeError(w, http.StatusUnauthorized, "invalid machine token")
		return
	}
	addr := strings.TrimSpace(r.Header.Get("X-Agy-Tunnel-Addr"))
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" || !slices.Contains(certs.TunnelHosts, strings.ToLower(host)) {
		writeError(w, http.StatusForbidden, "tunnel target is not allowed")
		return
	}
	session := strings.TrimSpace(r.Header.Get("X-Agy-Session"))
	if session == "" || len(session) > 128 {
		writeError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	if err := g.cfg.Machines.TouchMachine(r.Context(), m.ID, remoteIP(r), r.Header.Get("X-Agy-Client-Version"), time.Now().UTC()); err != nil {
		writeError(w, http.StatusUnauthorized, "machine is unavailable")
		return
	}
	rc := http.NewResponseController(w)
	if err := rc.EnableFullDuplex(); err != nil {
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		_ = rc.SetReadDeadline(time.Now())
		writeError(w, http.StatusInternalServerError, "full duplex is unavailable")
		_ = rc.Flush()
		return
	}
	up, err := g.dial(r.Context(), "tcp", addr)
	if err != nil {
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		_ = rc.SetReadDeadline(time.Now())
		writeError(w, http.StatusBadGateway, "tunnel connection failed")
		_ = rc.Flush()
		return
	}
	// 客户端断开后关闭上游，否则不响应半关闭的上游会让隧道一直挂着。
	stopCancel := context.AfterFunc(r.Context(), func() { _ = up.Close() })
	defer func() {
		stopCancel()
		_ = up.Close()
	}()
	// 隧道建立成功后再清除读写超时，避免建连阶段失去外层超时保护，也防止长连接隧道被提前断开。
	if err := clearStreamDeadlines(rc); err != nil {
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		_ = rc.SetReadDeadline(time.Now())
		writeError(w, http.StatusInternalServerError, "could not clear tunnel deadlines")
		_ = rc.Flush()
		return
	}
	if r.ProtoMajor == 1 {
		// HTTP/1.1 隧道收尾可能通过设置读截止打断未关闭的请求体，禁用连接复用可避免影响后续请求上下文。
		w.Header().Set("Connection", "close")
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if err := flushResponse(rc); err != nil {
		_ = rc.SetReadDeadline(time.Now())
		return
	}
	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		if _, err := io.Copy(up, r.Body); err != nil {
			_ = up.Close()
			return
		}
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(tunnelFlushWriter{ResponseWriter: w, controller: rc}, up)
	// 上游已结束或下行写入失败：先关闭上游，再仅在尚未收尾时打断可能阻塞的上行读取。
	_ = up.Close()
	select {
	case <-copyDone:
	default:
		_ = rc.SetReadDeadline(time.Now())
		<-copyDone
	}
}

type tunnelFlushWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
}

func (w tunnelFlushWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err != nil {
		return n, err
	}
	if ferr := flushResponse(w.controller); ferr != nil {
		return n, ferr
	}
	return n, nil
}

func flushResponse(rc *http.ResponseController) error {
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func (g *Gateway) authenticate(r *http.Request) (model.Machine, bool) {
	const prefix = "Bearer "
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(raw, prefix) {
		return model.Machine{}, false
	}
	token := strings.TrimSpace(strings.TrimPrefix(raw, prefix))
	if !strings.HasPrefix(token, machinePrefix) || len(token) > 256 {
		return model.Machine{}, false
	}
	m, err := g.cfg.Machines.GetMachineByTokenHash(r.Context(), MachineTokenHash(token))
	return m, err == nil && m.Enabled
}

// MachineTokenHash 返回机器 token 的不可逆哈希，持久化时使用。
func MachineTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewMachineToken 生成只应返回一次的机器 token。
func NewMachineToken() (string, error) {
	raw, err := randomID(32)
	if err != nil {
		return "", err
	}
	return machinePrefix + raw, nil
}

func secureEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

// clearStreamDeadlines 清除从 http.Server 继承的读写超时（HTTP/1.1 作用于底层连接，
// HTTP/2 作用于当前流），仅在鉴权与前置校验成功后调用。
// 底层 ResponseWriter 不支持设置截止时间时（如 httptest.ResponseRecorder）忽略 http.ErrNotSupported。
func clearStreamDeadlines(rc *http.ResponseController) error {
	var errs []error
	if err := rc.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		errs = append(errs, err)
	}
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// isValidTargetHost 校验配置的目标主机是否为规范的裸 DNS 主机名（已转小写），
// 拒绝协议、路径、端口、空白、控制字符、IP 字面量及非法标签。
func isValidTargetHost(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	var lastLabel string
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' {
				return false
			}
		}
		lastLabel = label
	}
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			return true
		}
	}
	return false
}

// parseTargetPath 严格校验并解析远程转发的相对路径：
// 拒绝非 "/" 开头、"//" 协议相对路径、控制字符、反斜杠、fragment、
// 原始或解码后的 "."/".."/"%2f"/"%5c" 路径穿越，以及会被 proxy 本地截获的 /healthz。
// 同时通过 url.ParseRequestURI 保留 RawPath，避免 "%3A" 等合法转义被二次编码成 "%253A"。
func parseTargetPath(raw string) (*url.URL, bool) {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return nil, false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b == 0x7f || b == '\\' || b == '#' {
			return nil, false
		}
	}
	rawPathOnly, _, _ := strings.Cut(raw, "?")
	lowerRawPath := strings.ToLower(rawPathOnly)
	if strings.Contains(lowerRawPath, "%2f") || strings.Contains(lowerRawPath, "%5c") {
		return nil, false
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return nil, false
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return nil, false
	}
	for i := 0; i < len(u.Path); i++ {
		b := u.Path[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return nil, false
		}
	}
	if hasDotSegment(rawPathOnly) || hasDotSegment(u.Path) {
		return nil, false
	}
	cleaned := strings.TrimSpace(path.Clean(u.Path))
	if strings.EqualFold(cleaned, "/healthz") {
		return nil, false
	}
	return u, true
}

func hasDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func parseTargetMethod(h http.Header, fallback string) (string, bool) {
	vals := h.Values("X-Agy-Target-Method")
	if len(vals) == 0 {
		return fallback, true
	}
	if len(vals) > 1 {
		return "", false
	}
	m := strings.ToUpper(strings.TrimSpace(vals[0]))
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return m, true
	default:
		return "", false
	}
}

var dropForwardHeaders = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"authorization":       true,
	"cookie":              true,
	"forwarded":           true,
	"x-real-ip":           true,
	"host":                true,
	"x-request-id":        true,
}

// sanitizeForwardHeaders 将需要透传的请求头复制到新 map，剔除逐跳头（含 Connection 指定的头）、
// 认证头、代理伪造头和网关内部控制头。Origin 和 Sec-Fetch-* 必须留着：proxy 靠它们识别并拒绝浏览器网页的请求。
func sanitizeForwardHeaders(src http.Header) http.Header {
	var connDrop map[string]bool
	for k, vals := range src {
		if !strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			for item := range strings.SplitSeq(v, ",") {
				if name := strings.ToLower(textproto.TrimString(item)); name != "" {
					if connDrop == nil {
						connDrop = map[string]bool{}
					}
					connDrop[name] = true
				}
			}
		}
	}
	dst := make(http.Header, len(src))
	for k, vals := range src {
		lk := strings.ToLower(k)
		if dropForwardHeaders[lk] || connDrop[lk] ||
			strings.HasPrefix(lk, "x-forwarded-") ||
			strings.HasPrefix(lk, "x-agy-") {
			continue
		}
		ck := textproto.CanonicalMIMEHeaderKey(k)
		dst[ck] = append(dst[ck], vals...)
	}
	return dst
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
