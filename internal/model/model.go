// Package model 定义各模块共享的数据类型与接口：账号、额度、冷却、事件，
// 以及代理、看板依赖的账号池接口。这里只放类型和纯函数，不做 I/O。
package model

import (
	"errors"
	"strings"
	"time"
)

// Status 是账号的可用状态。只有 StatusActive 的账号参与轮换。
type Status string

const (
	StatusActive             Status = "active"              // 正常可用
	StatusValidationRequired Status = "validation_required" // Google 要求人工验证（手机扫码、自拍）
	StatusTOSSuspended       Status = "tos_suspended"       // 因违反服务条款被停用
	StatusReauthRequired     Status = "reauth_required"     // refresh_token 失效（invalid_grant），需要重新授权
	StatusError              Status = "error"               // 最近一次检查失败（网络、未知错误），会自动重试
)

// Label 返回状态的中文短名，CLI 和看板共用（前端 app.js 里有同样的一份）。
func (s Status) Label() string {
	switch s {
	case StatusActive:
		return "可用"
	case StatusValidationRequired:
		return "需验证"
	case StatusTOSSuspended:
		return "已停用"
	case StatusReauthRequired:
		return "需重新授权"
	case StatusError:
		return "检查失败"
	}
	return string(s)
}

// Group 是额度分组。Pro 号的额度按组独立计算，每组有 5h 和 weekly 两个窗口。
type Group string

const (
	GroupGemini Group = "gemini" // "Gemini Models"：bucketId 前缀 gemini-
	Group3P     Group = "3p"     // "Claude and GPT models"：bucketId 前缀 3p-
)

// Groups 是看板和轮换逻辑处理的全部分组，按展示顺序排列。
var Groups = []Group{GroupGemini, Group3P}

// Label 返回分组的中文名，例如 "Gemini 组"。
func (g Group) Label() string {
	switch g {
	case GroupGemini:
		return "Gemini 组"
	case Group3P:
		return "Claude/GPT 组"
	}
	return string(g) + " 组"
}

// Bucket 是一个额度窗口。
type Bucket struct {
	BucketID  string    `json:"bucketId"`           // 例如 gemini-5h、3p-weekly
	Window    string    `json:"window"`             // 5h 或 weekly
	Remaining float64   `json:"remaining"`          // 剩余比例 0..1
	ResetTime time.Time `json:"resetTime,omitzero"` // 窗口重置时间；上游没给时为零值
}

// GroupQuota 是一个分组的全部窗口。
type GroupQuota struct {
	Group       Group    `json:"group"`
	DisplayName string   `json:"displayName"`
	Buckets     []Bucket `json:"buckets"`
}

// Quota 是一次 retrieveUserQuotaSummary 的结果。
type Quota struct {
	FetchedAt time.Time    `json:"fetchedAt"`
	Groups    []GroupQuota `json:"groups"`
}

// Account 是池里的一个 Google 账号。令牌字段永远不序列化到 JSON。
type Account struct {
	Email         string    `json:"email"`
	RefreshToken  string    `json:"-"`
	AccessToken   string    `json:"-"`
	AccessExpiry  time.Time `json:"-"`
	Project       string    `json:"project,omitempty"`
	TierID        string    `json:"tierId,omitempty"`
	TierName      string    `json:"tierName,omitempty"`
	PaidTier      string    `json:"paidTier,omitempty"`
	Status        Status    `json:"status"`
	StatusDetail  string    `json:"statusDetail,omitempty"`
	ValidationURL string    `json:"validationUrl,omitempty"`
	Enabled       bool      `json:"enabled"`
	Note          string    `json:"note,omitempty"` // 备注，例如 "P20 印度"
	Quota         *Quota    `json:"quota,omitempty"`
	CheckedAt     time.Time `json:"checkedAt,omitzero"` // 最近一次 loadCodeAssist/额度检查的时间
	LastUsedAt    time.Time `json:"lastUsedAt,omitzero"`
	CreatedAt     time.Time `json:"createdAt,omitzero"`
	UpdatedAt     time.Time `json:"updatedAt,omitzero"`
}

// IsTrial 报告已入池账号是否为试用订阅。
func (a Account) IsTrial() bool {
	return strings.Contains(strings.ToLower(a.PaidTier), "trial") ||
		strings.Contains(strings.ToLower(a.TierID), "trial") ||
		strings.Contains(strings.ToLower(a.TierName), "trial")
}

// IsPaid 报告已入池账号是否已确认具有正式付费订阅（非试用、非免费、非未知）。
func (a Account) IsPaid() bool {
	return !a.IsTrial() && a.PaidTier != ""
}

// IsFree 报告已入池账号是否已确认为免费档（无付费订阅，但有明确的 TierID 且非试用）。
func (a Account) IsFree() bool {
	return !a.IsTrial() && a.PaidTier == "" && a.TierID != ""
}

// Cooldown 表示某账号的某个分组在 Until 之前不参与轮换。
type Cooldown struct {
	Email  string    `json:"email"`
	Group  Group     `json:"group"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

// 事件类型。
const (
	EventSwitch   = "switch"   // 换号
	EventCooldown = "cooldown" // 进入冷却
	EventStatus   = "status"   // 账号状态变化
	EventAccount  = "account"  // 新增、导入、删除、启用、禁用账号
	EventError    = "error"    // 其他值得展示的错误
)

// Event 是看板上展示的一条事件。
type Event struct {
	ID     int64     `json:"id"`
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Email  string    `json:"email,omitempty"`
	Group  Group     `json:"group,omitempty"`
	Detail string    `json:"detail"` // 中文说明，例如 "Gemini 组剩余 8%，低于阈值 10%，从 a@x 切到 b@x"
}

// RequestLog 记录一次发往上游的推理请求或失败请求（每次尝试一条）。
type RequestLog struct {
	Time       time.Time `json:"time"`
	Email      string    `json:"email"`
	Model      string    `json:"model,omitempty"`
	Group      Group     `json:"group,omitempty"`
	Method     string    `json:"method"` // 例如 streamGenerateContent、loadCodeAssist
	Status     int       `json:"status"` // HTTP 状态；网络错误时为 0
	DurationMS int64     `json:"durationMs"`
	Try        int       `json:"try"` // 同一个下游请求里的第几次尝试，从 1 开始
	Via        string    `json:"via"` // mitm 或 endpoint
}

// RequestCount 是某账号在一段时间内的请求统计。
type RequestCount struct {
	Total  int `json:"total"`
	Errors int `json:"errors"` // Status >= 400 或 0
}

// OAuthToken 是授权码换取或刷新得到的令牌。
type OAuthToken struct {
	AccessToken  string
	RefreshToken string // 刷新时上游可能不返回新的 refresh_token，此时为空
	Expiry       time.Time
	Email        string // 来自 id_token；刷新时可能为空
}

// CodeAssist 是 loadCodeAssist 的结果。
type CodeAssist struct {
	Project       string
	TierID        string
	TierName      string
	PaidTierID    string // 付费订阅 ID，例如 g1-pro-tier；免费号为空
	PaidTier      string // 付费订阅名称，例如 "Google AI Pro"、"Google AI Pro · Trial"
	ValidationURL string // 非空表示账号被要求人工验证
}

// IsTrial 报告账号是否为试用订阅（例如 Google AI Pro · Trial）。
func (c CodeAssist) IsTrial() bool {
	return strings.Contains(strings.ToLower(c.PaidTier), "trial") ||
		strings.Contains(strings.ToLower(c.PaidTierID), "trial") ||
		strings.Contains(strings.ToLower(c.TierID), "trial") ||
		strings.Contains(strings.ToLower(c.TierName), "trial")
}

// IsPaid 报告账号是否有付费订阅（Google AI Pro、Ultra 等）。免费号和试用版返回 false：
// 试用版与付费版的订阅 ID 相同（都是 g1-pro-tier），只能靠名称里的 "Trial" 区分。
func (c CodeAssist) IsPaid() bool {
	return !c.IsTrial() && c.PaidTierID != ""
}

// IsFree 报告账号是否已确认为免费档（无付费订阅、非试用，且上游返回了明确的 TierID，排除订阅信息缺失的未知状态）。
func (c CodeAssist) IsFree() bool {
	return !c.IsTrial() && c.PaidTierID == "" && c.TierID != ""
}

// ImportItem 是批量导入的一条账号（看板 API 与 CLI import 共用）。
type ImportItem struct {
	Email        string    `json:"email"`
	RefreshToken string    `json:"refreshToken"`
	AccessToken  string    `json:"accessToken,omitempty"`
	AccessExpiry time.Time `json:"accessExpiry,omitzero"`
	Note         string    `json:"note,omitempty"`
	TierID       string    `json:"-"` // checkPaid 验证后的订阅档位，仅进程内回填 upsert
	TierName     string    `json:"-"`
	PaidTier     string    `json:"-"`
}

// ImportResult 是批量导入的结果。
type ImportResult struct {
	Added   int          `json:"added"`
	Updated int          `json:"updated"`
	Skipped []ImportSkip `json:"skipped,omitempty"` // 没有导入的账号：非付费 Pro，或订阅检查失败
}

// ImportSkip 是一条没有导入的账号及原因。
type ImportSkip struct {
	Email  string `json:"email"`
	Reason string `json:"reason"`
}

// Lease 是账号池为一次上游尝试分配的账号。
type Lease struct {
	Email       string
	AccessToken string
	Project     string
}

// Attempt 是代理回报给账号池的一次上游尝试结果。
type Attempt struct {
	Email    string
	Group    Group // 推理请求按模型分组；非推理请求为空
	Model    string
	Method   string // URL 里 ":" 后面的方法名，例如 streamGenerateContent
	Via      string // mitm 或 endpoint
	Status   int    // 上游 HTTP 状态；网络错误时为 0
	Header   map[string][]string
	Body     []byte // 仅在 Status >= 400 时提供，已解压，最多 64KB
	Duration time.Duration
	Try      int
	Err      string // 网络错误说明
}

// AccountView 是看板上展示的一个账号（不含任何令牌）。
type AccountView struct {
	Email         string       `json:"email"`
	Note          string       `json:"note,omitempty"`
	Status        Status       `json:"status"`
	StatusDetail  string       `json:"statusDetail,omitempty"`
	ValidationURL string       `json:"validationUrl,omitempty"`
	Enabled       bool         `json:"enabled"`
	TierName      string       `json:"tierName,omitempty"`
	PaidTier      string       `json:"paidTier,omitempty"`
	Quota         *Quota       `json:"quota,omitempty"`
	Cooldowns     []Cooldown   `json:"cooldowns,omitempty"`  // 仍未到期的冷却
	CurrentFor    []Group      `json:"currentFor,omitempty"` // 该账号当前承担哪些分组
	CheckedAt     time.Time    `json:"checkedAt,omitzero"`
	LastUsedAt    time.Time    `json:"lastUsedAt,omitzero"`
	Requests24h   RequestCount `json:"requests24h"`
}

// State 是看板 /api/state 的完整返回。
type State struct {
	Now       time.Time        `json:"now"`
	Threshold float64          `json:"threshold"` // 换号阈值：当前号某组剩余低于它时切到别的号
	Current   map[Group]string `json:"current"`   // 每个分组当前使用的账号
	Accounts  []AccountView    `json:"accounts"`  // 顺序：active 在前，其次按 Note、Email
	Events    []Event          `json:"events"`    // 最近 50 条，新的在前
}

// ErrNotFound 表示账号不存在。
var ErrNotFound = errors.New("账号不存在")

// ErrInvalid 表示调用方传入的参数无效（看板 API 对应 HTTP 400），用 fmt.Errorf("%w: …", ErrInvalid) 包装说明。
var ErrInvalid = errors.New("参数无效")

// ErrNoAccount 表示没有任何可用账号能承接这个请求。
var ErrNoAccount = errors.New("没有可用账号")
