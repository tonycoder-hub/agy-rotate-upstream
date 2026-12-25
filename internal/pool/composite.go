package pool

import (
	"context"
	"time"

	"github.com/riba2534/agy-rotate/internal/model"
)

const compositeQuotaMaxAge = time.Hour

// CompositeQuotaSummary 按每个分组当前的实际可调度账号拼装协议兼容的 retrieveUserQuotaSummary 响应 DTO。
// 复用 choose(..., false, now) 以与实际调度（含冷却、耗尽、Paid 优先/恢复与 Free 3P 禁令）严格一致；
// 任一可调度分组的缓存缺失或超过 1 小时过期时，整体返回 ok=false，由代理透传上游，避免返回残缺结果。
func (p *Pool) CompositeQuotaSummary(_ context.Context) (model.QuotaSummaryWireResponse, bool) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()

	var resp model.QuotaSummaryWireResponse
	for _, g := range model.Groups {
		email, _ := p.choose(g, nil, false, now)
		if email == "" {
			continue
		}
		a, ok := p.accounts[email]
		if !ok || a.Quota == nil || a.Quota.FetchedAt.IsZero() || now.Sub(a.Quota.FetchedAt) > compositeQuotaMaxAge {
			return model.QuotaSummaryWireResponse{}, false
		}
		gq := a.Quota.Find(g)
		if gq == nil || len(gq.Buckets) == 0 {
			return model.QuotaSummaryWireResponse{}, false
		}
		// 若有窗口已过重置时间（调度将其视为已恢复，但缓存尚未刷新），放弃合成、透传上游获取最新窗口。
		for _, b := range gq.Buckets {
			if !b.ResetTime.IsZero() && !b.ResetTime.After(now) {
				return model.QuotaSummaryWireResponse{}, false
			}
		}
		resp.Groups = append(resp.Groups, gq.ToWireGroup())
	}
	if len(resp.Groups) == 0 {
		return model.QuotaSummaryWireResponse{}, false
	}
	return resp, true
}
