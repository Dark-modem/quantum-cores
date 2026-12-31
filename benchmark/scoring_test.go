package benchmark

import "testing"

func ptr(v float64) *float64 { return &v }

func completed(core string, id int, method string, throughput, rtt, loss float64) Candidate {
	return Candidate{Core: core, MethodID: id, Method: method, Status: "completed",
		Throughput: ptr(throughput), RTTms: ptr(rtt), Jitterms: ptr(2),
		LossRatio: ptr(loss), Reconnects: ptr(0), Overhead: ptr(40)}
}

func TestRecommendBestCompleted(t *testing.T) {
	candidates := []Candidate{
		completed("ctunnel", 1, "6to4", 100, 80, 0.01),
		completed("frp", 1, "proxy-tcp", 200, 40, 0.001),
	}
	recommendation := Recommend(candidates)
	if recommendation == nil || recommendation.Core != "frp" {
		t.Fatalf("recommendation = %+v, want frp", recommendation)
	}
	if recommendation.AutoApply {
		t.Fatal("auto_apply must be false")
	}
}

func TestNotExecutedNeverScored(t *testing.T) {
	candidates := []Candidate{
		{Core: "udp2raw", MethodID: 1, Method: "faketcp", Status: "not_executed"},
		completed("ctunnel", 1, "6to4", 100, 80, 0.01),
	}
	scored := Score(candidates)
	if len(scored) != 1 || scored[0].Core != "ctunnel" {
		t.Fatalf("scored = %+v", scored)
	}
}

func TestNoCompletedNoRecommendation(t *testing.T) {
	candidates := []Candidate{
		{Core: "ctunnel", MethodID: 1, Method: "6to4", Status: "failed"},
		{Core: "frp", MethodID: 1, Method: "proxy-tcp", Status: "not_executed"},
	}
	if Recommend(candidates) != nil {
		t.Fatal("expected nil recommendation")
	}
}

func TestPartialNullMetricsNotZero(t *testing.T) {
	partial := Candidate{Core: "gost", MethodID: 1, Method: "relay+ws",
		Status: "partial", Throughput: ptr(150)}
	candidates := []Candidate{partial, completed("ctunnel", 1, "6to4", 100, 80, 0.01)}
	scored := Score(candidates)
	if len(scored) != 2 {
		t.Fatalf("scored = %+v", scored)
	}
	// Partial scores only on throughput (best) after renormalization.
	if scored[0].Core != "gost" {
		t.Fatalf("scored[0] = %+v, want gost first", scored[0])
	}
}

func TestTieBreakByMethodID(t *testing.T) {
	candidates := []Candidate{
		completed("ctunnel", 2, "b", 100, 50, 0.01),
		completed("ctunnel", 1, "a", 100, 50, 0.01),
	}
	scored := Score(candidates)
	if scored[0].MethodID != 1 {
		t.Fatalf("tie break = %+v, want method 1 first", scored[0])
	}
}

func TestApplyRequiresApproval(t *testing.T) {
	recommendation := Recommendation{Core: "frp", MethodID: 1, AutoApply: false}
	if len(ValidateApply(recommendation, "")) == 0 {
		t.Fatal("expected error without approval_id")
	}
	if len(ValidateApply(recommendation, "approval-1")) != 0 {
		t.Fatal("expected valid with approval_id")
	}
	auto := Recommendation{Core: "frp", MethodID: 1, AutoApply: true}
	if len(ValidateApply(auto, "approval-1")) == 0 {
		t.Fatal("expected error for auto_apply")
	}
}

func TestEmptyCandidates(t *testing.T) {
	if Score(nil) != nil || Recommend(nil) != nil {
		t.Fatal("expected nil for empty input")
	}
}
