// Package benchmark implements recommend-only benchmark scoring
// (quantum-cores PR #20): candidates are scored on throughput, rtt,
// jitter, loss, reconnects and overhead; the result only recommends.
// Applying a recommendation requires employer approval with an
// approval_id and is never done here. Stdlib only; no server test.
package benchmark

import (
	"fmt"
	"math"
	"sort"
)

// Candidate is one benchmarked method. Status follows the canonical
// benchmark enum; ineligible candidates are not_executed with null
// metrics and are never scored.
type Candidate struct {
	Core       string
	MethodID   int
	Method     string
	Status     string // completed, partial, failed, not_executed
	Throughput *float64
	RTTms      *float64
	Jitterms   *float64
	LossRatio  *float64
	Reconnects *float64
	Overhead   *float64
}

// Recommendation is the scoring result: recommend only, never apply.
type Recommendation struct {
	Core       string
	MethodID   int
	Method     string
	Score      float64
	Reason     string
	AutoApply  bool // always false
	ApprovalID string
}

// Weights for the six criteria; higher throughput is better, the rest
// are lower-is-better.
var Weights = map[string]float64{
	"throughput": 0.35,
	"rtt":        0.20,
	"jitter":     0.10,
	"loss":       0.20,
	"reconnects": 0.05,
	"overhead":   0.10,
}

func valueOr(p *float64, fallback float64) float64 {
	if p == nil {
		return fallback
	}
	return *p
}

// Score normalizes each criterion across completed candidates to
// [0,1] and returns the weighted score. Partial candidates keep null
// metrics unmeasured and score only on measured criteria, renormalized.
func Score(candidates []Candidate) []Recommendation {
	var eligible []Candidate
	for _, candidate := range candidates {
		if candidate.Status == "completed" || candidate.Status == "partial" {
			eligible = append(eligible, candidate)
		}
	}
	if len(eligible) == 0 {
		return nil
	}
	type bounds struct{ min, max float64 }
	criteria := map[string]func(Candidate) *float64{
		"throughput": func(c Candidate) *float64 { return c.Throughput },
		"rtt":        func(c Candidate) *float64 { return c.RTTms },
		"jitter":     func(c Candidate) *float64 { return c.Jitterms },
		"loss":       func(c Candidate) *float64 { return c.LossRatio },
		"reconnects": func(c Candidate) *float64 { return c.Reconnects },
		"overhead":   func(c Candidate) *float64 { return c.Overhead },
	}
	ranges := map[string]bounds{}
	for name, get := range criteria {
		b := bounds{min: math.Inf(1), max: math.Inf(-1)}
		for _, candidate := range eligible {
			if v := get(candidate); v != nil {
				b.min = math.Min(b.min, *v)
				b.max = math.Max(b.max, *v)
			}
		}
		ranges[name] = b
	}
	var results []Recommendation
	for _, candidate := range eligible {
		score, weightSum := 0.0, 0.0
		for name, get := range criteria {
			v := get(candidate)
			if v == nil {
				continue // unmeasured stays null, never zero
			}
			b := ranges[name]
			normalized := 1.0
			if b.max > b.min {
				normalized = (*v - b.min) / (b.max - b.min)
				if name != "throughput" {
					normalized = 1 - normalized
				}
			}
			score += Weights[name] * normalized
			weightSum += Weights[name]
		}
		if weightSum > 0 {
			score /= weightSum
		}
		results = append(results, Recommendation{
			Core: candidate.Core, MethodID: candidate.MethodID,
			Method: candidate.Method, Score: score, AutoApply: false,
			Reason: fmt.Sprintf("weighted score %.3f across measured criteria", score),
		})
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return results[i].MethodID < results[j].MethodID
	})
	return results
}

// Recommend returns the best completed candidate, or nil when none
// completed. It never applies anything.
func Recommend(candidates []Candidate) *Recommendation {
	scored := Score(candidates)
	for _, result := range scored {
		for _, candidate := range candidates {
			if candidate.Core == result.Core &&
				candidate.MethodID == result.MethodID &&
				candidate.Status == "completed" {
				recommendation := result
				return &recommendation
			}
		}
	}
	return nil
}

// ValidateApply checks an apply request: employer approval with a
// non-empty approval_id is required; auto-apply is always rejected.
func ValidateApply(recommendation Recommendation, approvalID string) []string {
	var errors []string
	if recommendation.AutoApply {
		errors = append(errors, "auto_apply is forbidden; recommend only")
	}
	if approvalID == "" {
		errors = append(errors, "approval_id required to apply")
	}
	return errors
}
