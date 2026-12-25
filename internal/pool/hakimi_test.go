package pool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/riba2534/agy-rotate/internal/googleapi"
	"github.com/riba2534/agy-rotate/internal/lease"
	"github.com/riba2534/agy-rotate/internal/model"
)

func openEnvWithConfig(t *testing.T, st *fakeStore, api *fakeAPI, clk *clock, cfg Config) *env {
	t.Helper()
	cfg.Now = clk.Now
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	p, err := New(st, api, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	p.gap = 0
	t.Cleanup(p.tasks.Wait)
	return &env{p: p, st: st, api: api, clk: clk, log: &buf}
}

func paidAcct(email string, q *model.Quota) model.Account {
	a := acct(email, q)
	a.TierID = "g1-ultra-tier"
	a.TierName = "Google AI Ultra"
	a.PaidTier = "Google AI Ultra"
	return a
}

func freeAcct(email string, q *model.Quota) model.Account {
	a := acct(email, q)
	a.TierID = "free-tier"
	a.TierName = "Antigravity"
	a.PaidTier = ""
	return a
}

func TestAllowFreeAdmissionAndRejectsTrialOrUnknown(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	api := newFakeAPI(clk)
	api.ca["free@x"] = model.CodeAssist{Project: project, TierID: "free-tier", TierName: "Antigravity"}
	api.ca["trial@x"] = model.CodeAssist{Project: project, TierID: "standard-tier", PaidTierID: "g1-pro-tier", PaidTier: "Google AI Pro · Trial"}
	api.ca["trial-tiername@x"] = model.CodeAssist{Project: project, TierID: "standard-tier", TierName: "Google AI Trial", PaidTierID: "g1-pro-tier", PaidTier: "Google AI Pro"}
	api.ca["unknown@x"] = model.CodeAssist{Project: project}
	api.ca["paid@x"] = model.CodeAssist{Project: project, TierID: "g1-ultra-tier", PaidTierID: "g1-ultra-tier", PaidTier: "Google AI Ultra"}
	api.quota["free@x"] = free(0.9)

	e := openEnvWithConfig(t, newFakeStore(), api, clk, Config{AllowFree: true})

	// 1. Paid 允许入池
	if _, err := e.p.AddAccount(ctx, model.OAuthToken{Email: "paid@x", RefreshToken: rtPrefix + "paid@x"}, "ultra"); err != nil {
		t.Fatalf("paid should succeed: %v", err)
	}
	// 2. Confirmed Free 允许入池
	if _, err := e.p.AddAccount(ctx, model.OAuthToken{Email: "free@x", RefreshToken: rtPrefix + "free@x"}, "free"); err != nil {
		t.Fatalf("confirmed free should succeed when AllowFree=true: %v", err)
	}
	// 3. Trial（含 TierName 带 trial 与 PaidTierID 并存场景）必须拒绝且 IsPaid/IsTrial 互斥
	for _, em := range []string{"trial@x", "trial-tiername@x"} {
		ca := api.ca[em]
		if !ca.IsTrial() || ca.IsPaid() || ca.IsFree() {
			t.Fatalf("%s flags broken: trial=%v paid=%v free=%v", em, ca.IsTrial(), ca.IsPaid(), ca.IsFree())
		}
		if _, err := e.p.AddAccount(ctx, model.OAuthToken{Email: em, RefreshToken: rtPrefix + em}, ""); !errors.Is(err, model.ErrNotPaid) {
			t.Fatalf("%s should fail with ErrNotPaid, got %v", em, err)
		}
	}
	// 4. Unknown（tier 缺失）必须拒绝
	if _, err := e.p.AddAccount(ctx, model.OAuthToken{Email: "unknown@x", RefreshToken: rtPrefix + "unknown@x"}, ""); !errors.Is(err, model.ErrNotPaid) {
		t.Fatalf("unknown tier should fail with ErrNotPaid, got %v", err)
	}
}

func TestAllowFreePaidFirstAndFreeFallback(t *testing.T) {
	ctx := context.Background()
	st := newFakeStore()
	st.accounts["paid@x"] = paidAcct("paid@x", pro(0.4, 0.8))
	st.accounts["free@x"] = freeAcct("free@x", free(1.0))
	st.accounts["free-unchecked@x"] = freeAcct("free-unchecked@x", nil)
	// 即便 Free 缓存中意外混入了 3P 分组，也绝对不可承接 3P（自动与手动 SetCurrent 均拒绝）
	st.accounts["free-with-3p-cache@x"] = freeAcct("free-with-3p-cache@x", pro(0.9, 0.9))
	// Unknown 账号（缺 TierID/PaidTier）不得进入付费候选集
	st.accounts["a-unknown@x"] = acct("a-unknown@x", pro(1.0, 1.0))
	clk := &clock{t: t0}
	e := openEnvWithConfig(t, st, newFakeAPI(clk), clk, Config{AllowFree: true})

	// 1. Gemini 自动选号：即使 Unknown/Free 剩余 100%、Paid 剩余 40%，仍严格优先选用已确认的 Paid
	eq(t, "gemini paid-first over free and unknown", e.pick(t, model.GroupGemini), "paid@x")

	// 1b. 混池模式下 Unknown 账号绝不能通过 SetCurrent 或预置 current 绕过调度限制
	if err := e.p.SetCurrent(ctx, "a-unknown@x"); err != nil {
		t.Fatal(err)
	}
	eq(t, "SetCurrent ignores unknown in AllowFree", e.st.setting("current.gemini"), "paid@x")
	eq(t, "chooseAny returns empty when only unknown remains", func() string {
		if _, err := e.p.Pick(ctx, "", []string{"paid@x", "free@x", "free-unchecked@x", "free-with-3p-cache@x"}); errors.Is(err, model.ErrNoAccount) {
			return "no_account"
		}
		return "unexpected"
	}(), "no_account")

	// 2. Claude/GPT 组：绝不选任何 Free（包括 Quota==nil 和带 3P 缓存的 Free）
	eq(t, "3p paid only", e.pick(t, model.Group3P), "paid@x")
	if _, err := e.p.Pick(ctx, model.Group3P, []string{"paid@x"}); !errors.Is(err, model.ErrNoAccount) {
		t.Fatalf("free/unknown accounts must never be picked as paid for 3p, got %v", err)
	}
	if err := e.p.SetCurrent(ctx, "free-with-3p-cache@x"); err != nil {
		t.Fatal(err)
	}
	eq(t, "SetCurrent on free with 3p cache must not pin 3p", e.st.setting("current.3p"), "paid@x")

	// 3. 手动 SetCurrent 到 free@x：只切 Gemini，绝不切 3p；且 chooseAny（metadata）仍优先返回 Paid（不选 Unknown）！
	if err := e.p.SetCurrent(ctx, "free@x"); err != nil {
		t.Fatal(err)
	}
	eq(t, "current.gemini pinned to free", e.st.setting("current.gemini"), "free@x")
	eq(t, "current.3p stays paid", e.st.setting("current.3p"), "paid@x")
	eq(t, "gemini respects manual free pin", e.pick(t, model.GroupGemini), "free@x")
	eq(t, "metadata chooseAny prefers confirmed paid", e.pick(t, ""), "paid@x")

	// 4. Paid 进入冷却时，Gemini 自动回退到 Free；Paid 冷却恢复后，自动切回 Paid！
	e.p.SetCurrent(ctx, "paid@x")
	e.p.Report(ctx, model.Attempt{Email: "paid@x", Group: model.GroupGemini, Status: 429, Header: map[string][]string{"Retry-After": {"120"}}})
	got := e.pick(t, model.GroupGemini)
	if got != "free@x" && got != "free-unchecked@x" && got != "free-with-3p-cache@x" {
		t.Fatalf("expected fallback to free account, got %s", got)
	}
	// 冷却未过仍停留在 Free
	clk.Advance(60 * time.Second)
	eq(t, "stay on free while paid still cooling", e.pick(t, model.GroupGemini), got)
	// Paid 冷却结束，自动回切到 Paid（不长期滞留 Free）
	clk.Advance(70 * time.Second)
	eq(t, "auto-promote back to recovered paid", e.pick(t, model.GroupGemini), "paid@x")
}

func TestLeaseForGroupChecksCooldownAndQuota(t *testing.T) {
	ctx := context.Background()
	st := newFakeStore()
	st.accounts["a@x"] = paidAcct("a@x", pro(0.8, 0.8))
	st.accounts["b@x"] = paidAcct("b@x", pro(0.9, 0.9))
	clk := &clock{t: t0}
	e := openEnvWithConfig(t, st, newFakeAPI(clk), clk, Config{AllowFree: true})

	// 1. 默认模式（CheckGroupEligibility=false）保持原有行为：s2 仍沿用 LeaseFor
	// 原生 LeaseFor(ctx, email, group)（PR #25 已合入）：s1 触发冷却后，s2 立即换号
	compatSched, err := lease.New(lease.Config{Base: e.p, Accounts: e.p, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	s3 := lease.WithIdentity(ctx, lease.Identity{MachineID: "m2", SessionID: "s3"})
	s4 := lease.WithIdentity(ctx, lease.Identity{MachineID: "m2", SessionID: "s4"})
	cl1, err := compatSched.Pick(s3, model.GroupGemini, nil)
	if err != nil {
		t.Fatal(err)
	}
	cl2, err := compatSched.Pick(s4, model.GroupGemini, nil)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "s3 and s4 share initial account", cl1.Email, cl2.Email)

	compatSched.Report(s3, model.Attempt{Email: cl1.Email, Group: model.GroupGemini, Status: 429, Header: map[string][]string{"Retry-After": {"300"}}})
	cl2Next, err := compatSched.Pick(s4, model.GroupGemini, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cl2Next.Email == cl1.Email {
		t.Fatalf("compat lease should rotate away from cooled-down %s, still got %s", cl1.Email, cl2Next.Email)
	}

	// 3. 同一远程会话在 Paid 冷却后自动回退 Free；Paid 恢复后同一会话自动切回 Paid！
	st2 := newFakeStore()
	st2.accounts["paid@x"] = paidAcct("paid@x", pro(0.7, 0.7))
	st2.accounts["free@x"] = freeAcct("free@x", free(0.9))
	clk2 := &clock{t: t0}
	e2 := openEnvWithConfig(t, st2, newFakeAPI(clk2), clk2, Config{AllowFree: true})
	rs, err := lease.New(lease.Config{Base: e2.p, Accounts: e2.p, Now: clk2.Now})
	if err != nil {
		t.Fatal(err)
	}
	sess := lease.WithIdentity(ctx, lease.Identity{MachineID: "m3", SessionID: "sticky-1"})
	first, err := rs.Pick(sess, model.GroupGemini, nil)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "remote session starts on paid", first.Email, "paid@x")
	rs.Report(sess, model.Attempt{Email: "paid@x", Group: model.GroupGemini, Status: 429, Header: map[string][]string{"Retry-After": {"120"}}})
	fb, err := rs.Pick(sess, model.GroupGemini, nil)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "remote session falls back to free while paid cooling", fb.Email, "free@x")
	clk2.Advance(130 * time.Second)
	rec, err := rs.Pick(sess, model.GroupGemini, nil)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "remote session auto-promotes back to recovered paid", rec.Email, "paid@x")

	// 4. 手动固定 Free 经 settings 持久化，重启 Pool 后仍保留手动固定语义
	if err := e2.p.SetCurrent(ctx, "free@x"); err != nil {
		t.Fatal(err)
	}
	eq(t, "pin persisted in settings", e2.st.setting("pin.gemini"), "free@x")
	restarted := openEnvWithConfig(t, st2, newFakeAPI(clk2), clk2, Config{AllowFree: true})
	eq(t, "restarted pool preserves manual free pin", restarted.pick(t, model.GroupGemini), "free@x")
}

func TestCompositeQuotaSummaryContract(t *testing.T) {
	ctx := context.Background()
	st := newFakeStore()
	st.accounts["free@x"] = freeAcct("free@x", free(0.75))
	st.accounts["ultra@x"] = paidAcct("ultra@x", pro(0.2, 0.65))
	st.settings["current.3p"] = "ultra@x"
	clk := &clock{t: t0}
	e := openEnvWithConfig(t, st, newFakeAPI(clk), clk, Config{AllowFree: true})
	// 手动将 Gemini 固定到 free@x，3P 仍保持 ultra@x
	if err := e.p.SetCurrent(ctx, "free@x"); err != nil {
		t.Fatal(err)
	}

	dto, ok := e.p.CompositeQuotaSummary(ctx)
	if !ok {
		t.Fatal("expected composite quota ok=true")
	}
	raw, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := googleapi.ParseQuotaSummary(raw, t0)
	if err != nil {
		t.Fatalf("ParseQuotaSummary failed: %v\nraw=%s", err, raw)
	}
	remGem, okGem := parsed.Remaining(model.GroupGemini, t0)
	rem3P, ok3P := parsed.Remaining(model.Group3P, t0)
	if !okGem || remGem != 0.75 {
		t.Fatalf("gemini remaining = %v (%v), want 0.75", remGem, okGem)
	}
	if !ok3P || rem3P != 0.65 {
		t.Fatalf("3p remaining = %v (%v), want 0.65", rem3P, ok3P)
	}

	// free@x 的 Gemini 冷却后，CompositeQuotaSummary 必须切到实际可调度的 ultra@x（0.2），与调度一致
	e.p.Report(ctx, model.Attempt{Email: "free@x", Group: model.GroupGemini, Status: 429, Header: map[string][]string{"Retry-After": {"120"}}})
	dto2, ok := e.p.CompositeQuotaSummary(ctx)
	if !ok {
		t.Fatal("expected composite quota ok=true after switching from cooled free@x to ultra@x")
	}
	raw2, _ := json.Marshal(dto2)
	parsed2, err := googleapi.ParseQuotaSummary(raw2, t0)
	if err != nil {
		t.Fatal(err)
	}
	if rem, _ := parsed2.Remaining(model.GroupGemini, t0); rem != 0.2 {
		t.Fatalf("composite gemini should follow active eligible ultra@x (0.2), got %v", rem)
	}

	// 任一可调度分组缓存过期时，必须整体返回 ok=false（不返回残缺的单组响应）
	e.p.mu.Lock()
	e.p.accounts["ultra@x"].Quota.FetchedAt = t0.Add(-2 * time.Hour)
	e.p.mu.Unlock()
	if _, ok := e.p.CompositeQuotaSummary(ctx); ok {
		t.Fatal("stale group quota must return ok=false instead of partial response")
	}
}
