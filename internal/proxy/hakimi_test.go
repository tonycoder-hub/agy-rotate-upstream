package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/riba2534/agy-rotate/internal/lease"
	"github.com/riba2534/agy-rotate/internal/model"
)

func TestStrictNonIdempotentSkipsNetworkRetryForGeneration(t *testing.T) {
	ok := func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }

	t.Run("生成接口网络错误禁止重放", func(t *testing.T) {
		rot := &fakeRotator{accounts: []string{"a@x", "b@x"}}
		h := newHarness(t, rot, ok, func(c *Config) {
			c.StrictNonIdempotent = true
			c.CompatRouting = true
			c.Transport = failToken{[]string{"tok-a@x"}, http.DefaultTransport}
		})
		code, _ := h.post(t, "/v1internal:internalAtomicAgenticChat", `{"request":{"model":"anthropic-sonnet"}}`)
		if code != http.StatusBadGateway {
			t.Fatalf("got %d, want 502", code)
		}
		excludes, reports := rot.snapshot()
		if len(excludes) != 1 {
			t.Fatalf("StrictNonIdempotent 下非幂等生成请求不得换号重放，Pick 调用了 %d 次", len(excludes))
		}
		if len(reports) != 1 || reports[0].Group != model.Group3P || reports[0].Model != "anthropic-sonnet" {
			t.Fatalf("嵌套 request.model 分组识别错误：%+v", reports)
		}
	})

	t.Run("默认模式保持原版模型分组与方法识别不变", func(t *testing.T) {
		rot := &fakeRotator{accounts: []string{"a@x"}}
		h := newHarness(t, rot, ok, nil)
		code, _ := h.post(t, "/v1internal:internalAtomicAgenticChat", `{"request":{"model":"anthropic-sonnet"}}`)
		if code != 200 {
			t.Fatalf("got %d", code)
		}
		reports := rot.waitReports(t, 1)
		if len(reports) != 1 || reports[0].Group != "" || reports[0].Model != "" {
			t.Fatalf("默认模式不应启用嵌套 model 或扩展方法路由：%+v", reports)
		}
		if got := model.GroupForModel("anthropic-sonnet"); got != model.GroupGemini {
			t.Fatalf("默认 GroupForModel 应保持原版（仅 claude/gpt），got %v", got)
		}
	})

	t.Run("只读白名单接口允许换号重试", func(t *testing.T) {
		rot := &fakeRotator{accounts: []string{"a@x", "b@x"}}
		h := newHarness(t, rot, ok, func(c *Config) {
			c.StrictNonIdempotent = true
			c.Transport = failToken{[]string{"tok-a@x"}, http.DefaultTransport}
		})
		code, body := h.post(t, "/v1internal:loadCodeAssist", `{}`)
		if code != 200 || body != "ok" {
			t.Fatalf("read-only loadCodeAssist should retry and succeed, got %d %q", code, body)
		}
		excludes, _ := rot.snapshot()
		if len(excludes) != 2 {
			t.Fatalf("read-only method should retry once, Pick calls=%d", len(excludes))
		}
	})
}

func TestCompositeQuotaLocalOnly(t *testing.T) {
	rot := &fakeRotator{accounts: []string{"a@x"}}
	dto := model.QuotaSummaryWireResponse{
		Groups: []model.QuotaSummaryWireGroup{{
			DisplayName: "Gemini Models",
			Buckets:     []model.QuotaSummaryWireBucket{{BucketID: "gemini-5h", Window: "5h", RemainingFraction: 0.42}},
		}},
	}
	h := newHarness(t, rot, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"groups":[{"displayName":"Upstream"}]}`)
	}, func(c *Config) {
		c.CompositeQuota = func(context.Context) (model.QuotaSummaryWireResponse, bool) { return dto, true }
	})

	// 本机非租约请求命中合成额度，不打上游
	code, body := h.post(t, "/v1internal:retrieveUserQuotaSummary", `{"project":"p"}`)
	if code != 200 || !strings.Contains(body, `"remainingFraction":0.42`) {
		t.Fatalf("local composite quota failed: %d %s", code, body)
	}
	if len(h.upstreamReqs()) != 0 {
		t.Fatalf("local composite hit should not call upstream, got %d reqs", len(h.upstreamReqs()))
	}

	// 携带远程 lease 身份时必须跳过合成，原样透传上游
	var upstreamCalled bool
	p := New(Config{
		Rotator: rot,
		CompositeQuota: func(context.Context) (model.QuotaSummaryWireResponse, bool) {
			return dto, true
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalled = true
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"groups":[{"displayName":"Upstream"}]}`)),
			}, nil
		}),
	})
	rec := &responseCapture{h: http.Header{}}
	ctx := lease.WithIdentity(context.Background(), lease.Identity{MachineID: "m1", SessionID: "s1"})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/v1internal:retrieveUserQuotaSummary", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:18121"
	req.RequestURI = "/v1internal:retrieveUserQuotaSummary"
	p.ServeHTTP(rec, req)
	if !upstreamCalled || !strings.Contains(rec.body.String(), "Upstream") {
		t.Fatalf("remote leased request must bypass composite quota; called=%v body=%s", upstreamCalled, rec.body.String())
	}
	var chk map[string]any
	if err := json.Unmarshal([]byte(rec.body.String()), &chk); err != nil {
		t.Fatal(err)
	}
}

type responseCapture struct {
	h    http.Header
	code int
	body strings.Builder
}

func (r *responseCapture) Header() http.Header         { return r.h }
func (r *responseCapture) WriteHeader(statusCode int)  { r.code = statusCode }
func (r *responseCapture) Write(p []byte) (int, error) { return r.body.Write(p) }
func (r *responseCapture) Flush()                      {}
