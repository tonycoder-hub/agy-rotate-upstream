package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"time"

	"github.com/riba2534/agy-rotate/internal/certs"
	"github.com/riba2534/agy-rotate/internal/lease"
	"github.com/riba2534/agy-rotate/internal/model"
)

const (
	maxRequestBody = 64 << 20 // 请求体上限（解压后）
	maxReportBody  = 64 << 10 // 回报给账号池用于判断的错误响应体上限
	maxErrorBody   = 1 << 20  // 非 2xx 响应体缓冲上限，超出部分丢弃（Google 的错误体只有几 KB）
	maxPrealloc    = 1 << 20  // 按 Content-Length 预分配的上限：声明值不可信，不够时 ReadFrom 再扩容
	maxNetRetries  = 1        // 网络错误后最多换号重试的次数
)

var errBodyTooLarge = errors.New("请求体超过 64MB")

// call 是一个下游请求的转发过程：请求体只读一次，每次尝试按租到的账号改写后重放。
type call struct {
	p        *proxy
	r        *http.Request
	host     string
	upstream *url.URL // UpstreamURL(host) 解析结果，只取 scheme 和主机
	via      string
	header   http.Header                // 已去掉逐跳头、Authorization、Content-Length
	body     []byte                     // 已解压
	fields   map[string]json.RawMessage // 请求体是 JSON 对象时的顶层字段，否则为 nil
	method   string                     // URL 路径里 ":" 之后的方法名
	modelID  string
	group    model.Group
}

func (p *proxy) forward(w http.ResponseWriter, r *http.Request, host, via string) {
	if !originForm(r) {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "agy-rotate: 只接受以 / 开头的相对路径请求")
		return
	}
	upstream, err := url.Parse(p.cfg.UpstreamURL(host))
	if err != nil || upstream.Host == "" {
		p.log.Error("上游地址无效", "host", host, "err", err)
		writeError(w, http.StatusBadGateway, "UNAVAILABLE", "agy-rotate: 上游地址无效")
		return
	}
	body, gzipped, err := readRequestBody(r)
	switch {
	case errors.Is(err, errBodyTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "INVALID_ARGUMENT", "agy-rotate: "+err.Error())
		return
	case err != nil:
		if maxErr, ok := errors.AsType[*http.MaxBytesError](err); ok {
			msg := "请求体超过大小限制"
			if maxErr != nil {
				msg = bodyTooLargeMessage(maxErr.Limit)
			}
			writeError(w, http.StatusRequestEntityTooLarge, "INVALID_ARGUMENT", "agy-rotate: "+msg)
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "agy-rotate: 读取请求体失败")
		return
	}
	c := &call{p: p, r: r, host: host, upstream: upstream, via: via, header: r.Header.Clone(), body: body}
	removeHopHeaders(c.header)
	c.header.Del("Authorization")
	c.header.Del("Content-Length")
	if gzipped {
		c.header.Del("Content-Encoding")
	}
	if _, m, ok := strings.Cut(r.URL.Path, ":"); ok {
		c.method = m
	}
	if b := bytes.TrimSpace(body); len(b) > 0 && b[0] == '{' && json.Unmarshal(b, &c.fields) == nil {
		json.Unmarshal(c.fields["model"], &c.modelID)
		if p.cfg.CompatRouting && c.modelID == "" && len(c.fields["request"]) > 0 {
			var nested struct {
				Model string `json:"model"`
			}
			if json.Unmarshal(c.fields["request"], &nested) == nil {
				c.modelID = nested.Model
			}
		}
	}
	if p.cfg.CompatRouting {
		if isCompatGenerationMethod(c.method) {
			c.group = model.GroupForModelCompat(c.modelID)
		}
	} else if c.method == "streamGenerateContent" || c.method == "generateContent" {
		c.group = model.GroupForModel(c.modelID)
	}
	if r.Method == http.MethodPost && c.host == certs.DailyHost && c.method == "retrieveUserQuotaSummary" && p.cfg.CompositeQuota != nil && !lease.HasIdentity(r.Context()) {
		if dto, ok := p.cfg.CompositeQuota(r.Context()); ok {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(dto)
			return
		}
	}
	c.run(w)
}

func isCompatGenerationMethod(method string) bool {
	switch method {
	case "streamGenerateContent", "generateContent", "internalAtomicAgenticChat",
		"streamGenerateChat", "generateChat", "generateCode", "completeCode":
		return true
	}
	return false
}

// isSafeReadOnlyMethod 返回允许在网络错误后安全换号重试的只读接口白名单。
func isSafeReadOnlyMethod(method string) bool {
	switch method {
	case "loadCodeAssist", "retrieveUserQuotaSummary", "retrieveUserQuota",
		"fetchAvailableModels", "fetchUserInfo", "fetchAdminControls",
		"listExperiments", "getCodeAssistGlobalUserSetting", "countTokens":
		return true
	}
	return false
}

// originForm 判断请求行是否为 origin-form（"/path?query"）。MITM 连接里客户端可以写
// "https:.evil.example/x" 这类 opaque 或绝对形式，不能让它们参与拼出上游地址。
func originForm(r *http.Request) bool {
	return strings.HasPrefix(r.RequestURI, "/") && r.URL.Opaque == "" && !r.URL.IsAbs() && r.URL.Host == ""
}

func bodyTooLargeMessage(limit int64) string {
	switch {
	case limit <= 0:
		return "请求体超过大小限制"
	case limit%(1<<20) == 0:
		return fmt.Sprintf("请求体超过 %dMB", limit>>20)
	case limit%(1<<10) == 0:
		return fmt.Sprintf("请求体超过 %dKB", limit>>10)
	default:
		return fmt.Sprintf("请求体超过 %d 字节", limit)
	}
}

// readRequestBody 读完整请求体；Content-Encoding 为 gzip 时解压，gzipped 表示已解压。
func readRequestBody(r *http.Request) (body []byte, gzipped bool, err error) {
	var buf bytes.Buffer
	if n := r.ContentLength; n > 0 {
		buf.Grow(int(min(n, maxPrealloc)) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(io.LimitReader(r.Body, maxRequestBody+1)); err != nil {
		return nil, false, err
	}
	body = buf.Bytes()
	if len(body) > maxRequestBody {
		return nil, false, errBodyTooLarge
	}
	if len(body) == 0 || !strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		return body, false, nil
	}
	body, err = gunzip(body, maxRequestBody)
	if err == nil && len(body) > maxRequestBody {
		err = errBodyTooLarge
	}
	return body, err == nil, err
}

// gunzip 解压 b，最多返回 limit+1 字节，调用方据此判断是否超限。
func gunzip(b []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, limit+1))
}

// run 按契约循环：选号 → 发送 → 按结果换号重放或把响应写回下游。
func (c *call) run(w http.ResponseWriter) {
	ctx := c.r.Context()
	var (
		tried   []string
		last    *failure            // 最近一次非 2xx 上游响应
		no429   = map[string]bool{} // 返回过无等待提示 429 的账号
		netErrs int
	)
	for try := 1; ; try++ {
		lease, err := c.p.cfg.Rotator.Pick(ctx, c.group, tried)
		if err != nil {
			switch {
			case ctx.Err() != nil:
			case last != nil:
				last.writeTo(w)
			case errors.Is(err, model.ErrNoAccount):
				writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "agy-rotate: 没有可用账号")
			default:
				c.p.log.Warn("选号失败", "path", c.r.URL.Path, "err", err)
				writeError(w, http.StatusBadGateway, "UNAVAILABLE", "agy-rotate: 获取令牌失败")
			}
			return
		}

		a := model.Attempt{Email: lease.Email, Group: c.group, Model: c.modelID, Method: c.method, Via: c.via, Try: try}
		start := time.Now()
		resp, err := c.do(ctx, lease, try)
		var f *failure
		if err == nil && (resp.StatusCode < 200 || resp.StatusCode > 299) {
			f = readFailure(resp)
		}
		a.Duration = time.Since(start)

		if err != nil {
			if ctx.Err() != nil { // 下游已断开，不算账号的失败
				a.Err = "下游已断开"
				c.logAttempt(a)
				return
			}
			a.Err = err.Error()
			c.logAttempt(a)
			netErrs++
			switchAccount := c.report(ctx, a)
			allowNetRetry := !c.p.cfg.StrictNonIdempotent || isSafeReadOnlyMethod(c.method)
			if allowNetRetry && switchAccount && netErrs <= maxNetRetries && try < c.p.cfg.MaxTries {
				tried = append(tried, lease.Email)
				continue
			}
			writeError(w, http.StatusBadGateway, "UNAVAILABLE", "agy-rotate: 上游网络错误")
			return
		}

		a.Status, a.Header = resp.StatusCode, resp.Header
		if f == nil {
			err := stream(w, resp)
			a.Duration = time.Since(start)
			if err != nil {
				a.Err = err.Error()
			}
			c.logAttempt(a)
			c.report(ctx, a)
			if err != nil {
				// 已经开始写响应，只能断开连接，避免下游把截断的流当成完整响应。
				panic(http.ErrAbortHandler)
			}
			return
		}

		if f.readErr != nil {
			if ctx.Err() != nil { // 读取错误体期间下游已断开，不算账号的失败
				a.Err = "下游已断开"
				c.logAttempt(a)
				return
			}
			a.Err = f.readErr.Error()
		}
		a.Body = f.decoded()
		c.logAttempt(a)
		switchAccount := c.report(ctx, a)
		if a.Status == http.StatusTooManyRequests && model.ParseRetryHint(time.Now(), resp.Header, a.Body).Delay == 0 {
			no429[lease.Email] = true
		}
		last = f
		if !switchAccount || try >= c.p.cfg.MaxTries || len(no429) >= 2 {
			f.writeTo(w)
			return
		}
		tried = append(tried, lease.Email)
	}
}

// do 用 lease 发送一次；上游返回 401 时强制刷新令牌，用同一账号重发一次。
func (c *call) do(ctx context.Context, lease model.Lease, try int) (*http.Response, error) {
	start := time.Now()
	resp, err := c.send(ctx, lease.AccessToken, lease.Project)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	tok, err := c.p.cfg.Rotator.Token(ctx, lease.Email, true)
	if err != nil {
		if ctx.Err() != nil { // 下游已断开，按网络错误路径结束，不把 401 记到账号头上
			resp.Body.Close()
			return nil, ctx.Err()
		}
		c.p.log.Warn("强制刷新令牌失败", "account", lease.Email, "err", err)
		return resp, nil
	}
	c.logAttempt(model.Attempt{Email: lease.Email, Status: resp.StatusCode, Duration: time.Since(start), Try: try}, "note", "已强制刷新令牌，同号重发")
	resp.Body.Close()
	return c.send(ctx, tok, lease.Project)
}

func (c *call) send(ctx context.Context, token, project string) (*http.Response, error) {
	// scheme 和主机只来自 UpstreamURL，下游请求只贡献路径和查询。
	target := url.URL{
		Scheme:     c.upstream.Scheme,
		Host:       c.upstream.Host,
		Path:       c.r.URL.Path,
		RawPath:    c.r.URL.RawPath,
		ForceQuery: c.r.URL.ForceQuery,
		RawQuery:   c.r.URL.RawQuery,
	}
	req, err := http.NewRequestWithContext(ctx, c.r.Method, target.String(), bytes.NewReader(c.bodyFor(project)))
	if err != nil {
		return nil, err
	}
	if req.URL.Host != c.upstream.Host { // 带上令牌之前再确认一次主机
		return nil, fmt.Errorf("转发目标主机 %q 与预期 %q 不符", req.URL.Host, c.upstream.Host)
	}
	req.Header = c.header.Clone()
	req.Header.Set("Authorization", "Bearer "+token)
	return c.p.cfg.Transport.RoundTrip(req)
}

// bodyFor 返回发给 project 所属账号的请求体：顶层 project、cloudaicompanionProject
// 与 project 不同（两者都非空）时改写，其余字段原样保留。
func (c *call) bodyFor(project string) []byte {
	if project == "" || c.fields == nil {
		return c.body
	}
	var out map[string]json.RawMessage
	for _, k := range []string{"project", "cloudaicompanionProject"} {
		var v string
		if json.Unmarshal(c.fields[k], &v) != nil || v == "" || v == project {
			continue
		}
		if out == nil {
			out = maps.Clone(c.fields)
		}
		out[k], _ = json.Marshal(project)
	}
	if out == nil {
		return c.body
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return c.body
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func (c *call) report(ctx context.Context, a model.Attempt) bool {
	return c.p.cfg.Rotator.Report(context.WithoutCancel(ctx), a)
}

// logAttempt 记一次上游尝试。不记录令牌和请求体。
func (c *call) logAttempt(a model.Attempt, extra ...any) {
	args := []any{"via", c.via, "method", c.r.Method, "host", c.host, "path", c.r.URL.Path,
		"account", a.Email, "status", a.Status, "dur", a.Duration.Round(time.Millisecond), "try", a.Try, "model", c.modelID}
	if a.Err != "" {
		args = append(args, "err", a.Err)
	}
	c.p.log.Info("上游请求", append(args, extra...)...)
}

// stream 把 2xx 响应逐块写回下游，每次写后 Flush。
func stream(w http.ResponseWriter, resp *http.Response) error {
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return err
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if ferr := rc.Flush(); ferr != nil {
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

// failure 是一次非 2xx 上游响应；读取响应体中断或超限时仍保留已收到的状态码和响应头。
type failure struct {
	status    int
	header    http.Header
	raw       []byte // 上游原始响应体（可能仍是 gzip）
	readErr   error  // 读取错误响应体时遇到的 I/O 错误
	truncated bool   // 响应体超过 maxErrorBody 被截断
}

func readFailure(resp *http.Response) *failure {
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
	truncated := len(raw) > maxErrorBody
	if truncated {
		raw = raw[:maxErrorBody]
	}
	return &failure{
		status:    resp.StatusCode,
		header:    resp.Header,
		raw:       raw,
		readErr:   err,
		truncated: truncated,
	}
}

func isCorruptGzipErr(err error) bool {
	if err == nil {
		return false
	}
	var corrupt flate.CorruptInputError
	return errors.Is(err, gzip.ErrChecksum) || errors.Is(err, gzip.ErrHeader) || errors.As(err, &corrupt)
}

// gunzipPrefix 解压 gzip 错误体：保留前 prefixLimit 字节供分类，并在 verifyBudget 预算内
// 排空剩余流至真实 EOF，确保完整校验 gzip CRC32/ISIZE（防 >64KiB CRC 损坏漏检和 zip bomb）。
func gunzipPrefix(b []byte, prefixLimit, verifyBudget int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	prefix, err := io.ReadAll(io.LimitReader(zr, prefixLimit))
	if err != nil {
		return prefix, err
	}
	rem := max(verifyBudget-int64(len(prefix)), 0)
	n, derr := io.Copy(io.Discard, io.LimitReader(zr, rem+1))
	if n > rem {
		return nil, errors.New("gzip 解压体积超过校验上限")
	}
	if derr != nil {
		return prefix, derr
	}
	return prefix, nil
}

// decoded 返回解压后的响应体，最多 64KB，供账号池判断。
// 仅对正常流或明确的截断（io.ErrUnexpectedEOF）保留解压前缀；
// 遇到 gzip 校验失败（ErrChecksum）、头损坏（ErrHeader）或 deflate 数据损坏时返回 nil，避免损坏数据参与账号分类。
func (f *failure) decoded() []byte {
	if isCorruptGzipErr(f.readErr) {
		return nil
	}
	b := f.raw
	if strings.EqualFold(f.header.Get("Content-Encoding"), "gzip") {
		d, err := gunzipPrefix(b, maxReportBody, maxErrorBody)
		switch {
		case err == nil:
			b = d
		case errors.Is(err, io.ErrUnexpectedEOF) && len(d) > 0:
			b = d
		default:
			return nil
		}
	}
	return b[:min(len(b), maxReportBody)]
}

var entityHeaders = []string{
	"Content-Encoding", "Content-Length", "Content-Type", "Content-Language",
	"Content-Range", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest",
	"ETag", "Last-Modified", "Accept-Ranges",
}

func (f *failure) writeTo(w http.ResponseWriter) {
	if f.readErr != nil || f.truncated {
		copyHeader(w.Header(), f.header)
		for _, k := range entityHeaders {
			w.Header().Del(k)
		}
		msg := fmt.Sprintf("agy-rotate: 上游返回 HTTP %d，但错误响应体读取不完整", f.status)
		if f.truncated {
			msg = fmt.Sprintf("agy-rotate: 上游返回 HTTP %d，错误响应体超过大小上限", f.status)
		}
		writeError(w, f.status, rpcStatusForHTTP(f.status), msg)
		return
	}
	copyHeader(w.Header(), f.header)
	w.Header().Del("Content-Length")
	w.WriteHeader(f.status)
	w.Write(f.raw)
}

func rpcStatusForHTTP(code int) string {
	switch code {
	case http.StatusBadRequest:
		return "INVALID_ARGUMENT"
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusTooManyRequests:
		return "RESOURCE_EXHAUSTED"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	case http.StatusGatewayTimeout:
		return "DEADLINE_EXCEEDED"
	default:
		if code >= 500 {
			return "INTERNAL"
		}
		return "UNKNOWN"
	}
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// removeHopHeaders 删除逐跳头，包括 Connection 里列出的字段。
func removeHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for k := range strings.SplitSeq(v, ",") {
			if k = textproto.TrimString(k); k != "" {
				h.Del(k)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// copyHeader 把 src 里除逐跳头以外的字段加到 dst。
func copyHeader(dst, src http.Header) {
	h := src.Clone()
	removeHopHeaders(h)
	for k, vs := range h {
		dst[k] = append(dst[k], vs...)
	}
}
