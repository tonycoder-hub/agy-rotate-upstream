package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/riba2534/agy-rotate/internal/certs"
	"github.com/riba2534/agy-rotate/internal/model"
)

type methodCaptureRT struct {
	gotMethod string
	gotHost   string
	gotPath   string
}

func (m *methodCaptureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	m.gotMethod = r.Method
	m.gotHost = r.URL.Host
	m.gotPath = r.URL.RequestURI()
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
	}, nil
}

func TestForwardTargetMethodHeader(t *testing.T) {
	ctx := context.Background()
	st := &fakeMachines{byHash: map[string]model.Machine{}}
	tok, err := NewMachineToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateMachine(ctx, model.Machine{ID: "m1", Name: "mac", TokenHash: MachineTokenHash(tok), TokenPrefix: tok[:16], Enabled: true}); err != nil {
		t.Fatal(err)
	}
	capRT := &methodCaptureRT{}
	g, err := New(Config{
		Rotator:       &staticRotator{lease: model.Lease{Email: "a@x", AccessToken: "at", Project: "p"}},
		Machines:      st,
		AllowedHosts:  []string{certs.DailyHost, "aicode.googleapis.com"},
		PublicEnabled: true,
		Transport:     capRT,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g.Handler())
	defer srv.Close()

	// 1. 合法 GET 方法透传
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/gateway/v1/forward", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Agy-Session", "s1")
	req.Header.Set("X-Agy-Target-Host", "aicode.googleapis.com")
	req.Header.Set("X-Agy-Target-Path", "/v1alpha/remote:listProjects")
	req.Header.Set("X-Agy-Target-Method", "GET")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || capRT.gotMethod != http.MethodGet || capRT.gotHost != "aicode.googleapis.com" {
		t.Fatalf("got status=%d method=%s host=%s", resp.StatusCode, capRT.gotMethod, capRT.gotHost)
	}

	// 2. 非法方法返回 400
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/gateway/v1/forward", nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("X-Agy-Session", "s1")
	req2.Header.Set("X-Agy-Target-Host", certs.DailyHost)
	req2.Header.Set("X-Agy-Target-Path", "/v1internal:loadCodeAssist")
	req2.Header.Set("X-Agy-Target-Method", "TRACE")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid target method should return 400, got %d", resp2.StatusCode)
	}
}

type staticRotator struct{ lease model.Lease }

func (s *staticRotator) Pick(context.Context, model.Group, []string) (model.Lease, error) {
	return s.lease, nil
}
func (s *staticRotator) Token(context.Context, string, bool) (string, error) {
	return s.lease.AccessToken, nil
}
func (s *staticRotator) Report(context.Context, model.Attempt) bool { return false }
