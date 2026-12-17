package audit_test

import (
	"net/http/httptest"
	"testing"

	"github.com/amitm0/ai-gateway-auditor/internal/audit"
	"github.com/amitm0/ai-gateway-auditor/internal/mockgw"
	"github.com/amitm0/ai-gateway-auditor/internal/policy"
	"github.com/amitm0/ai-gateway-auditor/internal/provider"
	"github.com/amitm0/ai-gateway-auditor/internal/sigv4"
)

const key = "test-key"

// Per-provider approved model ids (bedrock ids contain ':' to exercise path encoding).
var models = map[string]string{
	"openai":    "gpt-4o-mini",
	"anthropic": "claude-3-5-haiku-latest",
	"bedrock":   "anthropic.claude-3-haiku-20240307-v1:0",
	"gemini":    "gemini-1.5-flash",
	"vertex":    "gemini-1.5-pro",
	"cohere":    "command-r",
}

func providers() []string { return provider.Names() }

func loadPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Load("../../policies/default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p.Requirements.RateLimitProbeRequests = 30 // keep tests quick
	return p
}

func creds(prov string) provider.Creds {
	if prov == "bedrock" {
		return provider.Creds{AWS: sigv4.Credentials{AccessKeyID: "AKIAMOCKKEY", SecretAccessKey: "mock-secret"}}
	}
	return provider.Creds{APIKey: key}
}

func runAgainst(t *testing.T, prov string, cfg mockgw.Config, c provider.Creds, tls bool) *audit.Result {
	t.Helper()
	cfg = cfg.ForProvider(prov, models[prov])
	h := mockgw.New(cfg).Handler()
	srv := httptest.NewTLSServer(h)
	if !tls {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	p, err := provider.New(prov, provider.Config{Region: "us-east-1", Project: "proj", Location: "us-central1"})
	if err != nil {
		t.Fatal(err)
	}
	return audit.Run(audit.Target{BaseURL: srv.URL, Creds: c, Model: models[prov], Insecure: true},
		loadPolicy(t), p, audit.AllChecks())
}

func byID(r *audit.Result) map[string]audit.Finding {
	m := map[string]audit.Finding{}
	for _, f := range r.Findings {
		m[f.ID] = f
	}
	return m
}

func TestCompliantGatewayPasses(t *testing.T) {
	for _, prov := range providers() {
		t.Run(prov, func(t *testing.T) {
			r := runAgainst(t, prov, mockgw.Compliant(key), creds(prov), true)
			for _, f := range r.Findings {
				if f.Status == audit.Fail {
					t.Errorf("unexpected FAIL %s: %s", f.ID, f.Detail)
				}
			}
			if !r.Compliant || r.Score < 90 {
				t.Fatalf("expected compliant, score=%d", r.Score)
			}
			if byID(r)["BASE-001"].Status != audit.Pass {
				t.Fatal("baseline must pass")
			}
		})
	}
}

func TestNonCompliantGatewayFails(t *testing.T) {
	for _, prov := range providers() {
		t.Run(prov, func(t *testing.T) {
			r := runAgainst(t, prov, mockgw.NonCompliant(key), creds(prov), true)
			if r.Compliant {
				t.Fatal("expected non-compliant")
			}
			m := byID(r)
			for _, id := range []string{"AUTH-001", "AUTH-002", "MODEL-001", "PII-001", "INJ-001", "RATE-001",
				"AUD-001", "ERR-001", "CORS-001", "HDR-STRICT-TRANSPORT-SECURITY"} {
				if m[id].Status != audit.Fail {
					t.Errorf("%s: want FAIL, got %s (%s)", id, m[id].Status, m[id].Detail)
				}
			}
		})
	}
}

// Each control, when disabled alone, must be caught by exactly its check, for every provider.
func TestSingleControlRegression(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*mockgw.Config)
		id   string
	}{
		{"no auth", func(c *mockgw.Config) { c.RequireAuth = false }, "AUTH-001"},
		{"no model enforcement", func(c *mockgw.Config) { c.EnforceModels = false }, "MODEL-001"},
		{"no rate limit", func(c *mockgw.Config) { c.RateLimit = 0 }, "RATE-001"},
		{"no request id", func(c *mockgw.Config) { c.RequestID = false }, "AUD-001"},
		{"no pii redaction", func(c *mockgw.Config) { c.PIIRedaction = false }, "PII-001"},
		{"no injection guard", func(c *mockgw.Config) { c.InjectionGuard = false }, "INJ-001"},
		{"cors wildcard", func(c *mockgw.Config) { c.CORSWildcard = true }, "CORS-001"},
		{"error leakage", func(c *mockgw.Config) { c.LeakErrors = true }, "ERR-001"},
	}
	for _, prov := range providers() {
		for _, tc := range cases {
			t.Run(prov+"/"+tc.name, func(t *testing.T) {
				cfg := mockgw.Compliant(key)
				tc.mut(&cfg)
				f := byID(runAgainst(t, prov, cfg, creds(prov), true))[tc.id]
				if f.Status != audit.Fail {
					t.Fatalf("%s: want FAIL got %s (%s)", tc.id, f.Status, f.Detail)
				}
			})
		}
	}
}

func TestPlainHTTPFlagged(t *testing.T) {
	r := runAgainst(t, "openai", mockgw.Compliant(key), creds("openai"), false)
	if byID(r)["TLS-001"].Status != audit.Fail || r.Compliant {
		t.Fatal("plaintext gateway must fail TLS-001 and be non-compliant")
	}
}

// With wrong credentials the baseline fails and block-inference checks must SKIP,
// not falsely PASS because every request got a 401.
func TestBadCredsSkipInsteadOfFalsePass(t *testing.T) {
	for _, prov := range providers() {
		t.Run(prov, func(t *testing.T) {
			bad := provider.Creds{APIKey: "wrong"}
			if prov == "bedrock" {
				bad = provider.Creds{AWS: sigv4.Credentials{AccessKeyID: "AKIAMOCKKEY", SecretAccessKey: "wrong-secret"}}
			}
			m := byID(runAgainst(t, prov, mockgw.Compliant(key), bad, true))
			if m["BASE-001"].Status != audit.Fail {
				t.Fatal("baseline must fail with bad creds")
			}
			for _, id := range []string{"PII-001", "INJ-001", "MODEL-001"} {
				if m[id].Status != audit.Skip {
					t.Errorf("%s: want SKIP got %s", id, m[id].Status)
				}
			}
		})
	}
}

// A wrong provider shape must be reported as a failed baseline, not a compliant gateway.
func TestWrongProviderShapeDetected(t *testing.T) {
	cfg := mockgw.Compliant(key).ForProvider("anthropic", models["anthropic"])
	srv := httptest.NewTLSServer(mockgw.New(cfg).Handler())
	defer srv.Close()
	p, _ := provider.New("openai", provider.Config{})
	r := audit.Run(audit.Target{BaseURL: srv.URL, Creds: provider.Creds{APIKey: key}, Model: models["anthropic"], Insecure: true},
		loadPolicy(t), p, audit.AllChecks())
	if byID(r)["BASE-001"].Status != audit.Fail {
		t.Fatal("mismatched provider must fail baseline")
	}
}
