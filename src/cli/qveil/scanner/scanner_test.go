package scanner

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestClassify_PQCReadyByCert(t *testing.T) {
	p := &ProbeResult{LeafSigAlgorithm: "ML-DSA-65"}
	if got := Classify(p); got != ClassPQCReady {
		t.Fatalf("want pqc_ready, got %s", got)
	}
}

func TestClassify_HybridByGroup(t *testing.T) {
	p := &ProbeResult{
		LeafSigAlgorithm: "ECDSA-WITH-SHA256",
		NegotiatedGroup:  "X25519MLKEM768",
	}
	if got := Classify(p); got != ClassHybrid {
		t.Fatalf("want hybrid, got %s", got)
	}
}

func TestClassify_ClassicalOnly(t *testing.T) {
	p := &ProbeResult{LeafSigAlgorithm: "SHA256-RSA", NegotiatedGroup: "X25519"}
	if got := Classify(p); got != ClassClassicalOnly {
		t.Fatalf("want classical_only, got %s", got)
	}
}

func TestClassify_PQCReadyByGroup(t *testing.T) {
	p := &ProbeResult{LeafSigAlgorithm: "SHA256-RSA", NegotiatedGroup: "ML-KEM-768"}
	if got := Classify(p); got != ClassPQCReady {
		t.Fatalf("want pqc_ready, got %s", got)
	}
}

func TestClassify_Error(t *testing.T) {
	p := &ProbeResult{Error: "dial: timeout"}
	if got := Classify(p); got != ClassError {
		t.Fatalf("want error, got %s", got)
	}
}

func TestBuildReport_Counts(t *testing.T) {
	rs := []*ProbeResult{
		{Classification: ClassPQCReady, Endpoint: Endpoint{Name: "a"}},
		{Classification: ClassClassicalOnly, Endpoint: Endpoint{Name: "b", ConnPerMin: 100}},
		{Classification: ClassClassicalOnly, Endpoint: Endpoint{Name: "c", ConnPerMin: 999}},
		{Classification: ClassHybrid, Endpoint: Endpoint{Name: "d"}},
	}
	r := BuildReport("test", rs)
	if r.Total != 4 {
		t.Fatalf("want total 4, got %d", r.Total)
	}
	if r.ByClass["classical_only"] != 2 {
		t.Fatalf("classical_only count wrong: %v", r.ByClass)
	}

	var buf bytes.Buffer
	if err := r.WriteTable(&buf); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "QVeil Migration Scan Report") {
		t.Fatalf("table missing header: %s", out)
	}
	// Top-N must be ranked by ConnPerMin desc → c (999) before b (100).
	idxC := strings.Index(out, " c ")
	idxB := strings.Index(out, " b ")
	if idxC == -1 || idxB == -1 {
		t.Fatalf("top-N not rendered: %s", out)
	}
	if idxC > idxB {
		t.Fatalf("top-N ranking wrong: c (idx=%d) should appear before b (idx=%d)", idxC, idxB)
	}
}

func TestLoadEndpointsFile_Comments(t *testing.T) {
	tmp := t.TempDir() + "/eps.txt"
	body := "# comment\npayment-svc.prod:443 conn/min=1240\nuser-svc.prod:443\n\n"
	if err := writeTestFile(tmp, body); err != nil {
		t.Fatalf("write: %v", err)
	}
	eps, err := LoadEndpointsFile(tmp)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(eps) != 2 {
		t.Fatalf("want 2 endpoints, got %d", len(eps))
	}
	if eps[0].HostPort != "payment-svc.prod:443" || eps[0].ConnPerMin != 1240 {
		t.Fatalf("first endpoint parsed wrong: %+v", eps[0])
	}
}

func writeTestFile(path, contents string) error {
	return os.WriteFile(path, []byte(contents), 0o600)
}
