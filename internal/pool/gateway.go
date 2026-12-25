package pool

import (
	"context"
	"fmt"
	"time"

	"github.com/riba2534/agy-rotate/internal/model"
)

// LeaseFor 返回指定账号在目标分组的令牌，供中心网关保持会话粘性。
// 复用账号池的资格校验（禁用、状态、授权、分组冷却与额度可用性），保留未用尽时的粘性；
// 刷新令牌返回后会重新校验资格，避免在等待刷新期间已被冷却、禁用或耗尽的账号继续被租出。
func (p *Pool) LeaseFor(ctx context.Context, email string, group model.Group) (model.Lease, error) {
	if err := ctx.Err(); err != nil {
		return model.Lease{}, err
	}
	if _, err := p.leaseAccount(email, group, p.now()); err != nil {
		return model.Lease{}, err
	}
	token, err := p.Token(ctx, email, false)
	if err := ctx.Err(); err != nil {
		return model.Lease{}, err
	}
	if err != nil {
		return model.Lease{}, err
	}
	project, err := p.leaseAccount(email, group, p.now())
	if err != nil {
		return model.Lease{}, err
	}
	return model.Lease{Email: email, AccessToken: token, Project: project}, nil
}

func (p *Pool) leaseAccount(email string, group model.Group, now time.Time) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.accounts[email]
	if !ok {
		return "", notFound(email)
	}
	var why string
	if group != "" {
		_, why = p.eligible(email, group, nil, now)
	} else {
		why = p.blocked(email, nil)
	}
	if why != "" {
		return "", fmt.Errorf("账号 %s 不可用：%s", email, why)
	}
	if p.cfg.AllowFree && group != "" && a.IsFree() && p.manualPin[group] != email {
		for _, cand := range p.accounts {
			if !cand.IsPaid() {
				continue
			}
			if rem, w := p.eligible(cand.Email, group, nil, now); w == "" && rem > p.threshold {
				return "", fmt.Errorf("付费账号 %s 已恢复可用，释放免费兜底租约 %s", cand.Email, email)
			}
		}
	}
	return a.Project, nil
}
