// Package pool 是账号池：在内存里维护账号、冷却和每个分组的当前账号，按额度选号和换号，
// 刷新令牌与额度，并把状态写穿到 Store。锁内只改内存，网络 I/O 和 Store 写入都在锁外。
package pool

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/riba2534/agy-rotate/internal/model"
)

// Config 是账号池的参数，零值字段取默认值。
type Config struct {
	Threshold       float64          // 默认 0.10（设置表里有值时以设置表为准）
	QuotaInterval   time.Duration    // 后台额度刷新间隔，默认 30m
	AfterUseRefresh time.Duration    // 推理成功后同一账号最短刷新间隔，默认 60s
	RecheckInterval time.Duration    // validation_required/error 账号的自动复查间隔，默认 6h
	AllowFree       bool             // 允许已确认的免费档账号（非试用、非未知）加入账号池并作为 Gemini 后备
	Now             func() time.Time // 测试注入，默认 time.Now
}

const (
	defaultThreshold = 0.10
	maxThreshold     = 0.9
	tokenMinTTL      = 5 * time.Minute  // 缓存令牌剩余有效期低于它时刷新
	shortCooldown    = 60 * time.Second // 429 没有等待提示时的冷却
	authCooldown     = 5 * time.Minute  // 强制刷新令牌后仍 401 的冷却
	maxCheckFailures = 3                // 连续几次临时失败后把 active 改成 error
	checkGap         = 2 * time.Second  // 后台串行检查之间的间隔
	tickInterval     = time.Minute
	pruneAge         = 14 * 24 * time.Hour
	eventLimit       = 50

	keyThreshold = "threshold"
)

// currentKey 是分组当前账号在设置表里的 key，例如 current.gemini。
func currentKey(g model.Group) string { return "current." + string(g) }

// pinKey 是混池模式下手动固定账号在设置表里的 key，例如 pin.gemini（不引入数据库 Schema 变更）。
func pinKey(g model.Group) string { return "pin." + string(g) }

type cdKey struct {
	email string
	group model.Group
}

// Pool 实现 model.Rotator 和 model.Controller。
type Pool struct {
	st  model.Store
	api model.GoogleAPI
	cfg Config
	log *slog.Logger
	gap time.Duration // 后台串行检查的间隔，测试里改成 0

	mu        sync.Mutex // 保护下面的内存状态，锁内不做 I/O
	accounts  map[string]*model.Account
	cooldowns map[cdKey]model.Cooldown
	current   map[model.Group]string
	manualPin map[model.Group]string // 用户通过 SetCurrent 手动固定的分组账号（区分自动 Free 兜底）
	threshold float64
	failures  map[string]int       // 连续临时检查失败次数
	statusVer map[string]int64     // 状态版本，状态真正变化时递增；检查结束时据此判断状态是否被别处改过
	queued    map[string]time.Time // 推理成功后最近一次排队刷新额度的时间，用于去抖

	// persistMu 串行化 Store 写入：每次写入都在它之下重新取内存快照，
	// 所以并发写入时最后落盘的一定是最新状态。
	persistMu sync.Mutex

	tokens flight[string]   // 令牌刷新单飞
	checks flight[struct{}] // 额度刷新、Recheck 单飞

	taskMu    sync.Mutex // 保证 Run 退出后不再启动后台任务
	ctx       context.Context
	stop      context.CancelFunc
	tasks     sync.WaitGroup
	lastPrune time.Time // 只在 Run 的 goroutine 里读写
}

// New 从 Store 加载账号、冷却和设置。
func New(st model.Store, api model.GoogleAPI, cfg Config, log *slog.Logger) (*Pool, error) {
	if cfg.Threshold == 0 {
		cfg.Threshold = defaultThreshold
	}
	if cfg.QuotaInterval == 0 {
		cfg.QuotaInterval = 30 * time.Minute
	}
	if cfg.AfterUseRefresh == 0 {
		cfg.AfterUseRefresh = 60 * time.Second
	}
	if cfg.RecheckInterval == 0 {
		cfg.RecheckInterval = 6 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	p := &Pool{
		st: st, api: api, cfg: cfg, log: log, gap: checkGap,
		accounts:  map[string]*model.Account{},
		cooldowns: map[cdKey]model.Cooldown{},
		current:   map[model.Group]string{},
		manualPin: map[model.Group]string{},
		threshold: cfg.Threshold,
		failures:  map[string]int{},
		statusVer: map[string]int64{},
		queued:    map[string]time.Time{},
	}
	p.ctx, p.stop = context.WithCancel(context.Background())

	ctx := context.Background()
	accs, err := st.ListAccounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取账号：%w", err)
	}
	for _, a := range accs {
		p.accounts[a.Email] = &a
	}
	cds, err := st.ListCooldowns(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取冷却：%w", err)
	}
	for _, c := range cds {
		p.cooldowns[cdKey{c.Email, c.Group}] = c
	}
	v, err := st.GetSetting(ctx, keyThreshold)
	if err != nil {
		return nil, fmt.Errorf("读取设置：%w", err)
	}
	if v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || !validThreshold(f) {
			log.Warn("忽略无效的阈值设置", "value", v)
		} else {
			p.threshold = f
		}
	}
	for _, g := range model.Groups {
		v, err := st.GetSetting(ctx, currentKey(g))
		if err != nil {
			return nil, fmt.Errorf("读取设置：%w", err)
		}
		if v != "" {
			p.current[g] = v
		}
		if p.cfg.AllowFree {
			pv, err := st.GetSetting(ctx, pinKey(g))
			if err != nil {
				return nil, fmt.Errorf("读取设置：%w", err)
			}
			if pv != "" {
				p.manualPin[g] = pv
			}
		}
	}
	return p, nil
}

func validThreshold(v float64) bool { return v >= 0 && v <= maxThreshold }

func (p *Pool) now() time.Time { return p.cfg.Now() }

func notFound(email string) error { return fmt.Errorf("%w：%s", model.ErrNotFound, email) }

// goTask 在后台运行 fn；Run 退出后不再启动新任务。
func (p *Pool) goTask(fn func(ctx context.Context)) {
	p.taskMu.Lock()
	defer p.taskMu.Unlock()
	if p.ctx.Err() != nil {
		return
	}
	p.tasks.Go(func() { fn(p.ctx) })
}

// shutdown 取消并等待全部后台任务。
func (p *Pool) shutdown() {
	p.taskMu.Lock()
	p.stop()
	p.taskMu.Unlock()
	p.tasks.Wait()
}

// update 在锁内修改账号并写穿 Store。
func (p *Pool) update(email string, fn func(a *model.Account)) error {
	p.mu.Lock()
	a, ok := p.accounts[email]
	if ok {
		fn(a)
		a.UpdatedAt = p.now()
	}
	p.mu.Unlock()
	if !ok {
		return notFound(email)
	}
	return p.saveAccount(email)
}

// anyVer 表示 setStatus 不比较状态版本。
const anyVer = -1

// setStatus 设置账号状态（fn 可同时修改其他字段），状态真正变化时递增状态版本并写 status 事件。
// ver 不是 anyVer 时表示调用方是检查：检查开始后状态版本变过（状态被别处改了），整个检查结果都放弃，fn 也不执行。
func (p *Pool) setStatus(email string, st model.Status, detail string, fn func(a *model.Account), ver int64) {
	var changed bool
	err := p.update(email, func(a *model.Account) {
		if ver != anyVer && p.statusVer[email] != ver {
			return
		}
		if fn != nil {
			fn(a)
		}
		if changed = a.Status != st; changed {
			p.statusVer[email]++
		}
		a.Status, a.StatusDetail = st, detail
		delete(p.failures, email)
	})
	if err != nil || !changed {
		return
	}
	msg := fmt.Sprintf("%s 状态变为「%s」", email, statusText(st))
	if detail != "" {
		msg += "：" + detail
	}
	p.addEvent(model.EventStatus, email, "", msg)
}

// saveAccount 把账号的最新快照写入 Store；账号已从内存删除时跳过。
func (p *Pool) saveAccount(email string) error {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	p.mu.Lock()
	a, ok := p.accounts[email]
	var snap model.Account
	if ok {
		snap = *a
	}
	p.mu.Unlock()
	if !ok {
		return nil
	}
	if err := p.st.UpsertAccount(context.Background(), snap); err != nil {
		p.log.Warn("写入账号失败", "email", email, "err", err)
		return err
	}
	return nil
}

// saveCooldown 把冷却的最新状态写入 Store；内存里已没有时删除。
func (p *Pool) saveCooldown(k cdKey) {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	p.mu.Lock()
	c, ok := p.cooldowns[k]
	p.mu.Unlock()
	var err error
	if ok {
		err = p.st.PutCooldown(context.Background(), c)
	} else {
		err = p.st.DeleteCooldown(context.Background(), k.email, k.group)
	}
	if err != nil {
		p.log.Warn("写入冷却失败", "email", k.email, "group", k.group, "err", err)
	}
}

// saveSetting 把 read（锁内调用）读出的最新值写入设置表。
func (p *Pool) saveSetting(key string, read func() string) error {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	p.mu.Lock()
	v := read()
	p.mu.Unlock()
	if err := p.st.SetSetting(context.Background(), key, v); err != nil {
		p.log.Warn("写入设置失败", "key", key, "err", err)
		return err
	}
	return nil
}

func (p *Pool) saveCurrent(g model.Group) error {
	return p.saveSetting(currentKey(g), func() string { return p.current[g] })
}

func (p *Pool) savePin(g model.Group) error {
	if !p.cfg.AllowFree {
		return nil
	}
	return p.saveSetting(pinKey(g), func() string { return p.manualPin[g] })
}

// addEvent 写一条看板事件，同时记日志。
func (p *Pool) addEvent(kind, email string, g model.Group, detail string) {
	p.log.Info(detail, "kind", kind)
	e := model.Event{Time: p.now(), Kind: kind, Email: email, Group: g, Detail: detail}
	if _, err := p.st.AddEvent(context.Background(), e); err != nil {
		p.log.Warn("写入事件失败", "kind", kind, "err", err)
	}
}

func statusText(s model.Status) string {
	switch s {
	case model.StatusActive:
		return "正常"
	case model.StatusValidationRequired:
		return "需要人工验证"
	case model.StatusTOSSuspended:
		return "因违反服务条款被停用"
	case model.StatusReauthRequired:
		return "需要重新授权"
	case model.StatusError:
		return "检查出错"
	}
	return string(s)
}

func pct(v float64) string { return fmt.Sprintf("%.0f%%", v*100) }

// fmtDur 把时长写成中文，例如 "45 秒"、"1 小时 2 分钟"、"3 天 4 小时"。
func fmtDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d 秒", int(d.Round(time.Second).Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟", int(d.Round(time.Minute).Minutes()))
	case d < 24*time.Hour:
		d = d.Round(time.Minute)
		if m := int(d.Minutes()) % 60; m != 0 {
			return fmt.Sprintf("%d 小时 %d 分钟", int(d.Hours()), m)
		}
		return fmt.Sprintf("%d 小时", int(d.Hours()))
	}
	d = d.Round(time.Hour)
	if h := int(d.Hours()) % 24; h != 0 {
		return fmt.Sprintf("%d 天 %d 小时", int(d.Hours())/24, h)
	}
	return fmt.Sprintf("%d 天", int(d.Hours())/24)
}
