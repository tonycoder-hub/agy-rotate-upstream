package model

import (
	"strings"
	"time"
)

// GroupForModel 按模型 ID 判断它消耗哪个分组的额度：claude-*、gpt-* 属于 Group3P，其余属于 GroupGemini。
// 模型 ID 可以带 "models/" 前缀。
func GroupForModel(model string) Group {
	m := strings.ToLower(strings.TrimSpace(model))
	m = strings.TrimPrefix(m, "models/")
	if strings.HasPrefix(m, "claude") || strings.HasPrefix(m, "gpt") {
		return Group3P
	}
	return GroupGemini
}

// GroupForModelCompat 在哈基米兼容模式下扩展 3P 模型别名识别（anthropic/openai/opus/sonnet/haiku）。
func GroupForModelCompat(model string) Group {
	if GroupForModel(model) == Group3P {
		return Group3P
	}
	m := strings.ToLower(strings.TrimSpace(model))
	m = strings.TrimPrefix(m, "models/")
	if strings.HasPrefix(m, "anthropic") || strings.HasPrefix(m, "openai") ||
		strings.Contains(m, "opus") || strings.Contains(m, "sonnet") || strings.Contains(m, "haiku") {
		return Group3P
	}
	return GroupGemini
}

// QuotaSummaryWireResponse 是上游 /v1internal:retrieveUserQuotaSummary 的协议 DTO，
// 字段名（尤其是 remainingFraction）与上游契约严格对齐，避免直接序列化内部 model.Bucket。
type QuotaSummaryWireResponse struct {
	Groups []QuotaSummaryWireGroup `json:"groups"`
}

// QuotaSummaryWireGroup 是协议 DTO 中的单个额度分组。
type QuotaSummaryWireGroup struct {
	DisplayName string                   `json:"displayName"`
	Buckets     []QuotaSummaryWireBucket `json:"buckets"`
}

// QuotaSummaryWireBucket 是协议 DTO 中的单个额度窗口。
type QuotaSummaryWireBucket struct {
	BucketID          string  `json:"bucketId"`
	Window            string  `json:"window"`
	ResetTime         string  `json:"resetTime,omitempty"`
	RemainingFraction float64 `json:"remainingFraction"`
}

// ToWireGroup 将内部 GroupQuota 转换为上游协议 DTO。
func (g GroupQuota) ToWireGroup() QuotaSummaryWireGroup {
	wg := QuotaSummaryWireGroup{
		DisplayName: g.DisplayName,
		Buckets:     make([]QuotaSummaryWireBucket, 0, len(g.Buckets)),
	}
	for _, b := range g.Buckets {
		wb := QuotaSummaryWireBucket{
			BucketID:          b.BucketID,
			Window:            b.Window,
			RemainingFraction: b.Remaining,
		}
		if !b.ResetTime.IsZero() {
			wb.ResetTime = b.ResetTime.UTC().Format(time.RFC3339Nano)
		}
		wg.Buckets = append(wg.Buckets, wb)
	}
	return wg
}

// GroupFromBucketID 由 bucketId 推出分组：取第一个 "-" 之前的部分，例如 "3p-5h" → Group3P。
func GroupFromBucketID(bucketID string) Group {
	prefix, _, _ := strings.Cut(strings.ToLower(bucketID), "-")
	return Group(prefix)
}

// Find 返回指定分组；没有时返回 nil。
func (q *Quota) Find(g Group) *GroupQuota {
	if q == nil {
		return nil
	}
	for i := range q.Groups {
		if q.Groups[i].Group == g {
			return &q.Groups[i]
		}
	}
	return nil
}

// Remaining 返回分组内各窗口剩余比例的最小值。
// ok 为 false 表示额度数据里没有这个分组（例如免费号没有 Claude 组）；分组存在但没有窗口时视为 1。
// now 之前已经过了重置时间的窗口视为 1（数据过期，等待下次刷新）。
func (q *Quota) Remaining(g Group, now time.Time) (rem float64, ok bool) {
	gq := q.Find(g)
	if gq == nil {
		return 0, false
	}
	rem = 1
	for _, b := range gq.Buckets {
		r := b.Remaining
		if !b.ResetTime.IsZero() && !b.ResetTime.After(now) {
			r = 1
		}
		if r < rem {
			rem = r
		}
	}
	if rem < 0 {
		rem = 0
	}
	return rem, true
}

// ResetAt 返回分组恢复可用的时间：剩余为 0 的窗口里最晚的重置时间。
// 没有窗口耗尽，或耗尽窗口没有给出重置时间时返回零值。
func (q *Quota) ResetAt(g Group, now time.Time) time.Time {
	gq := q.Find(g)
	if gq == nil {
		return time.Time{}
	}
	var at time.Time
	for _, b := range gq.Buckets {
		if b.Remaining > 0 || b.ResetTime.IsZero() || !b.ResetTime.After(now) {
			continue
		}
		if b.ResetTime.After(at) {
			at = b.ResetTime
		}
	}
	return at
}
