package pool

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/riba2534/agy-rotate/internal/model"
)

var (
	_ model.Rotator    = (*Pool)(nil)
	_ model.Controller = (*Pool)(nil)
)

// Pick 为一次上游尝试挑账号并返回可用的 access token。
func (p *Pool) Pick(ctx context.Context, group model.Group, exclude []string) (model.Lease, error) {
	skip := make(map[string]bool, len(exclude))
	for _, e := range exclude {
		skip[e] = true
	}
	var tempErr error // 最近一次取令牌的临时错误；出现后本次 Pick 不再改动 current
	for {
		if err := ctx.Err(); err != nil {
			return model.Lease{}, err
		}
		now := p.now()
		p.mu.Lock()
		var email, detail string
		if group == "" {
			email = p.chooseAny(skip)
		} else {
			email, detail = p.choose(group, skip, tempErr == nil, now)
		}
		p.mu.Unlock()
		if email == "" {
			if tempErr != nil {
				return model.Lease{}, fmt.Errorf("所有候选账号取令牌都失败：%w", tempErr)
			}
			return model.Lease{}, model.ErrNoAccount
		}
		if detail != "" {
			p.saveCurrent(group)
			p.savePin(group)
			p.addEvent(model.EventSwitch, email, group, detail)
		}
		tok, err := p.Token(ctx, email, false)
		if err := ctx.Err(); err != nil {
			return model.Lease{}, err
		}
		if err == nil {
			now = p.now()
			p.mu.Lock()
			var why string
			if group == "" {
				why = p.blocked(email, skip)
			} else {
				_, why = p.eligible(email, group, skip, now)
			}
			var project string
			if why == "" {
				project = p.accounts[email].Project
			}
			p.mu.Unlock()
			if why == "" {
				return model.Lease{Email: email, AccessToken: tok, Project: project}, nil
			}
			skip[email] = true
			continue
		}
		// 账号问题已由 Token 改了状态；临时错误只在本次跳过该号
		skip[email] = true
		if _, ok := model.StatusForError(err); !ok {
			tempErr = err
		}
	}
}

// blocked 返回账号本身不能承接请求的原因（不在池中、禁用、状态不可用、缺少授权、本次已失败），可用时返回空串。
// 调用方持有 p.mu。
func (p *Pool) blocked(email string, skip map[string]bool) string {
	a, ok := p.accounts[email]
	switch {
	case !ok:
		return "已不在池中"
	case !a.Enabled:
		return "已禁用"
	case a.Status != model.StatusActive:
		return "状态不可用（" + statusText(a.Status) + "）"
	case a.RefreshToken == "":
		return "缺少授权"
	case skip[email]:
		return "本次请求已失败"
	}
	return ""
}

// eligible 判断账号能否承接分组 g，返回剩余比例（额度未知按 1）；不能时 why 是中文原因。调用方持有 p.mu。
func (p *Pool) eligible(email string, g model.Group, skip map[string]bool, now time.Time) (rem float64, why string) {
	if why := p.blocked(email, skip); why != "" {
		return 0, why
	}
	a := p.accounts[email]
	if p.cfg.AllowFree {
		if g == model.Group3P && !a.IsPaid() {
			return 0, "仅付费账号支持" + g.Label()
		}
		if g != model.Group3P && !a.IsPaid() && !a.IsFree() {
			return 0, "账号订阅档位不符合混池资格"
		}
	} else if a.IsFree() {
		return 0, "未启用免费号混池，跳过免费账号"
	}
	if c, ok := p.cooldowns[cdKey{email, g}]; ok && c.Until.After(now) {
		return 0, "冷却中（还剩 " + fmtDur(c.Until.Sub(now)) + "）"
	}
	if a.Quota == nil {
		return 1, ""
	}
	rem, ok := a.Quota.Remaining(g, now)
	switch {
	case !ok:
		return 0, "没有" + g.Label() + "额度"
	case rem <= 0:
		return 0, "额度已用尽"
	}
	return rem, ""
}

// chooseAny 为非推理请求选号，调用方持有 p.mu。非推理请求不消耗分组额度，只要求账号本身可用，
// 不看额度和冷却。默认优先 current[gemini]，否则取邮箱最小的候选；
// 启用 AllowFree（混池模式）时严格优先已确认的付费账号（IsPaid），未知/试用账号不得进入付费候选集，
// 仅在无可用付费号时回退到免费号。不改动 current。
func (p *Pool) chooseAny(skip map[string]bool) string {
	if p.cfg.AllowFree {
		if cur := p.current[model.Group3P]; p.blocked(cur, skip) == "" && p.accounts[cur].IsPaid() {
			return cur
		}
		if cur := p.current[model.GroupGemini]; p.blocked(cur, skip) == "" && p.accounts[cur].IsPaid() {
			return cur
		}
		bestPaid := ""
		for email, a := range p.accounts {
			if a.IsPaid() && p.blocked(email, skip) == "" && (bestPaid == "" || email < bestPaid) {
				bestPaid = email
			}
		}
		if bestPaid != "" {
			return bestPaid
		}
		if cur := p.current[model.GroupGemini]; p.blocked(cur, skip) == "" && p.accounts[cur].IsFree() {
			return cur
		}
		bestFree := ""
		for email, a := range p.accounts {
			if a.IsFree() && p.blocked(email, skip) == "" && (bestFree == "" || email < bestFree) {
				bestFree = email
			}
		}
		return bestFree
	}
	if cur := p.current[model.GroupGemini]; p.blocked(cur, skip) == "" && !p.accounts[cur].IsFree() {
		return cur
	}
	best := ""
	for email, a := range p.accounts {
		if !a.IsFree() && p.blocked(email, skip) == "" && (best == "" || email < best) {
			best = email
		}
	}
	return best
}

// choose 为分组 g 选号，调用方持有 p.mu。commit 为 true 时，选中的不是当前账号就切换 current[g]
// 并返回切换说明；为 false 时只挑选、不改动 current。没有候选时返回空邮箱。
// 当启用 AllowFree 且存在多个可用账号时，自动切号严格优先已确认的付费号（IsPaid），
// 付费号均不可用或低于阈值时回退到免费号（IsFree）；自动回退到免费号后若付费号恢复且高于阈值，
// 会自动切回付费号；用户通过 SetCurrent 手动固定免费号时保持不变直至低于阈值或不可用。
func (p *Pool) choose(g model.Group, skip map[string]bool, commit bool, now time.Time) (email, detail string) {
	cur := p.current[g]
	curRem, why := p.eligible(cur, g, skip, now)
	autoFallbackFree := p.cfg.AllowFree && cur != "" && p.accounts[cur] != nil &&
		p.accounts[cur].IsFree() && p.manualPin[g] != cur
	if why == "" && curRem > p.threshold && !autoFallbackFree {
		return cur, ""
	}
	pickBest := func(onlyPaid, onlyFree bool) (*model.Account, float64) {
		var best *model.Account
		bestRem := 0.0
		for _, a := range p.accounts {
			if onlyPaid && !a.IsPaid() {
				continue
			}
			if onlyFree && !a.IsFree() {
				continue
			}
			rem, w := p.eligible(a.Email, g, skip, now)
			if w != "" {
				continue
			}
			if best == nil || rem > bestRem || rem == bestRem &&
				(a.LastUsedAt.Before(best.LastUsedAt) || a.LastUsedAt.Equal(best.LastUsedAt) && a.Email < best.Email) {
				best, bestRem = a, rem
			}
		}
		return best, bestRem
	}

	var best *model.Account
	var bestRem float64
	if p.cfg.AllowFree {
		bestPaid, paidRem := pickBest(true, false)
		// 当前处于自动回退的免费兜底号：仅当付费号恢复到阈值以上时切回，否则若当前免费号仍高于阈值则留在当前号。
		if autoFallbackFree && why == "" && curRem > p.threshold {
			if bestPaid != nil && paidRem > p.threshold {
				if !commit {
					return bestPaid.Email, ""
				}
				p.current[g] = bestPaid.Email
				delete(p.manualPin, g)
				to := fmt.Sprintf("%s（%s）", bestPaid.Email, remText(bestPaid, paidRem))
				return bestPaid.Email, fmt.Sprintf("%s：付费账号已恢复，从免费兜底账号 %s 切回 %s", g.Label(), cur, to)
			}
			return cur, ""
		}
		bestFree, freeRem := pickBest(false, true)
		switch {
		case bestPaid != nil && paidRem > p.threshold:
			best, bestRem = bestPaid, paidRem
		case bestFree != nil && freeRem > p.threshold:
			best, bestRem = bestFree, freeRem
		case bestPaid != nil:
			best, bestRem = bestPaid, paidRem
		default:
			best, bestRem = bestFree, freeRem
		}
	} else {
		best, bestRem = pickBest(false, false)
	}
	if best == nil {
		return "", ""
	}
	// 当前账号仍可用、也没有别的号高于阈值：留在当前账号
	if why == "" && bestRem <= p.threshold {
		return cur, ""
	}
	if best.Email == cur || !commit {
		return best.Email, ""
	}
	p.current[g] = best.Email
	if p.manualPin[g] != best.Email {
		delete(p.manualPin, g)
	}
	to := fmt.Sprintf("%s（%s）", best.Email, remText(best, bestRem))
	if cur == "" {
		return best.Email, fmt.Sprintf("%s：没有当前账号，选用 %s", g.Label(), to)
	}
	if why == "" {
		why = fmt.Sprintf("剩余 %s，低于阈值 %s", pct(curRem), pct(p.threshold))
	}
	return best.Email, fmt.Sprintf("%s：%s %s，切到 %s", g.Label(), cur, why, to)
}

func remText(a *model.Account, rem float64) string {
	if a.Quota == nil {
		return "额度未知"
	}
	return "剩余 " + pct(rem)
}

// Token 返回账号的 access token：缓存剩余有效期超过 5 分钟直接返回，否则刷新（同一账号并发只刷新一次）。
func (p *Pool) Token(ctx context.Context, email string, force bool) (string, error) {
	key := email
	if force {
		// 强制刷新不能并入普通调用：普通调用可能返回刚被上游拒绝的缓存令牌
		key = "force:" + email
	} else if tok, ok, err := p.cachedToken(email); err != nil || ok {
		return tok, err
	}
	return p.tokens.do(ctx, key, func(ctx context.Context) (string, error) {
		if !force {
			// 上一轮刷新可能刚结束，避免重复刷新
			if tok, ok, err := p.cachedToken(email); err != nil || ok {
				return tok, err
			}
		}
		return p.refreshToken(ctx, email)
	})
}

func (p *Pool) cachedToken(email string) (string, bool, error) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.accounts[email]
	if !ok {
		return "", false, notFound(email)
	}
	if a.AccessToken != "" && a.AccessExpiry.Sub(now) > tokenMinTTL {
		return a.AccessToken, true, nil
	}
	return "", false, nil
}

// refreshToken 用 refresh_token 换新令牌并写回；refresh_token 失效时把账号标成需要重新授权。
func (p *Pool) refreshToken(ctx context.Context, email string) (string, error) {
	p.mu.Lock()
	a, ok := p.accounts[email]
	var rt string
	if ok {
		rt = a.RefreshToken
	}
	p.mu.Unlock()
	if !ok {
		return "", notFound(email)
	}
	if rt == "" {
		return "", fmt.Errorf("%s 没有 refresh_token，需要重新授权", email)
	}
	tok, err := p.api.Refresh(ctx, rt)
	if err != nil {
		err = fmt.Errorf("刷新 %s 的令牌失败：%w", email, err)
		if st, ok := model.StatusForError(err); ok {
			p.setStatus(email, st, err.Error(), nil, anyVer)
		}
		return "", err
	}
	err = p.update(email, func(a *model.Account) {
		a.AccessToken, a.AccessExpiry = tok.AccessToken, tok.Expiry
		if tok.RefreshToken != "" {
			a.RefreshToken = tok.RefreshToken
		}
	})
	if errors.Is(err, model.ErrNotFound) {
		return "", err
	}
	return tok.AccessToken, nil
}

// Report 回报一次上游尝试的结果，返回 true 表示问题出在账号本身、应换号重放。
func (p *Pool) Report(ctx context.Context, at model.Attempt) bool {
	now := p.now()
	failed := at.Status == 0 || at.Status >= 400
	if at.Group != "" || failed {
		r := model.RequestLog{
			Time: now, Email: at.Email, Model: at.Model, Group: at.Group, Method: at.Method,
			Status: at.Status, DurationMS: at.Duration.Milliseconds(), Try: at.Try, Via: at.Via,
		}
		if err := p.st.AddRequest(context.Background(), r); err != nil {
			p.log.Warn("写入请求记录失败", "email", at.Email, "err", err)
		}
	}
	switch {
	case at.Status >= 200 && at.Status < 300:
		if at.Group != "" {
			p.markUsed(at.Email, now)
		}
		return false
	case at.Status == 0:
		return true
	case at.Group == "" && (at.Status == 429 || at.Status == 401):
		// 非推理请求不消耗分组额度：不冷却、不查额度，只让代理这一次换号重试
		return true
	case at.Status == 429:
		return p.rateLimited(at, now)
	case at.Status == 401:
		p.cooldown(at.Email, at.Group, now.Add(authCooldown), "刷新令牌后仍返回 401", false)
		return true
	}
	if st, ok := model.ClassifyHTTP(at.Status, string(at.Body)); ok {
		p.setStatus(at.Email, st, fmt.Sprintf("%s 返回 HTTP %d", at.Method, at.Status), nil, anyVer)
		return true
	}
	// 503 等 5xx 是上游的全局问题，换号也没用
	return false
}

// markUsed 记录推理成功，并在距上次检查（或上次排队刷新）超过 AfterUseRefresh 时异步刷新额度。
func (p *Pool) markUsed(email string, now time.Time) {
	var due bool
	err := p.update(email, func(a *model.Account) {
		a.LastUsedAt = now
		last := a.CheckedAt
		if q := p.queued[email]; q.After(last) {
			last = q
		}
		if now.Sub(last) > p.cfg.AfterUseRefresh {
			// 记下排队时间，避免并发的成功回报重复触发；CheckedAt 只在检查真正执行时写
			p.queued[email], due = now, true
		}
	})
	if err == nil && due {
		p.goTask(func(ctx context.Context) { p.RefreshQuota(ctx, email) })
	}
}

// rateLimited 处理推理请求的 429：容量不足不换号；有等待提示按提示冷却；
// 没有提示先冷却 60 秒（已在冷却中时只延长、不重复写事件），再异步查额度，该组用尽时延长到窗口重置。
func (p *Pool) rateLimited(at model.Attempt, now time.Time) bool {
	hint := model.ParseRetryHint(now, at.Header, at.Body)
	if hint.IsCapacity() {
		return false
	}
	g := at.Group
	reason := "HTTP 429"
	if hint.Reason != "" {
		reason += " " + hint.Reason
	}
	if hint.Delay > 0 {
		p.cooldown(at.Email, g, now.Add(hint.Delay), reason, false)
		return true
	}
	p.cooldown(at.Email, g, now.Add(shortCooldown), reason+"，没有等待提示", true)
	email := at.Email
	p.goTask(func(ctx context.Context) {
		if p.RefreshQuota(ctx, email) == nil {
			p.extendToReset(email, g)
		}
	})
	return true
}

// extendToReset 在账号该组额度为 0 时把冷却延长到窗口重置时间。
func (p *Pool) extendToReset(email string, g model.Group) {
	now := p.now()
	var until time.Time
	p.mu.Lock()
	if a, ok := p.accounts[email]; ok {
		if rem, ok := a.Quota.Remaining(g, now); ok && rem == 0 {
			until = a.Quota.ResetAt(g, now)
		}
	}
	p.mu.Unlock()
	if !until.IsZero() {
		p.cooldown(email, g, until, "额度已用尽，等待窗口重置", false)
	}
}

// cooldown 让账号的分组 g 冷却到 until（已有更晚的冷却时保留）并写穿，冷却延长时记事件；
// quiet 为 true 且原本就在冷却中时只延长、不写事件。
func (p *Pool) cooldown(email string, g model.Group, until time.Time, reason string, quiet bool) {
	now := p.now()
	k := cdKey{email, g}
	p.mu.Lock()
	_, exists := p.accounts[email]
	old, ok := p.cooldowns[k]
	if !exists || ok && !until.After(old.Until) {
		p.mu.Unlock()
		return
	}
	quiet = quiet && ok && old.Until.After(now)
	p.cooldowns[k] = model.Cooldown{Email: email, Group: g, Until: until, Reason: reason}
	p.mu.Unlock()
	p.saveCooldown(k)
	if quiet {
		return
	}
	p.addEvent(model.EventCooldown, email, g,
		fmt.Sprintf("%s：%s 冷却 %s（%s）", g.Label(), email, fmtDur(until.Sub(now)), reason))
}
