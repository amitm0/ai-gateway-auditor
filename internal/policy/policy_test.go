package policy

import "testing"

func TestParseDefaults(t *testing.T) {
	p, err := Parse([]byte("name: x\nrequirements:\n  require_https: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Gateway.Provider != "openai" || p.Requirements.MinTLSVersion != "1.2" || p.Requirements.RateLimitProbeRequests != 40 {
		t.Fatalf("defaults not applied: %+v", p)
	}
}

func TestParseRejectsBadTLS(t *testing.T) {
	if _, err := Parse([]byte("requirements:\n  min_tls_version: \"1.0\"\n")); err == nil {
		t.Fatal("expected error for TLS 1.0")
	}
}
