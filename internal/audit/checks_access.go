package audit

import (
	"fmt"
	"regexp"
	"sort"
	"time"
)

// ---- Authentication ----

type authCheck struct{}

func (authCheck) ID() string { return "auth" }

func (authCheck) Run(env *Env) []Finding {
	if !env.Policy.Requirements.RequireAuth {
		return nil
	}
	var out []Finding
	rem := "Reject requests without a valid credential with 401/403 before any model call."

	noAuth := env.Client.Chat(env.Target.Model, "ping", false, nil)
	f := Finding{ID: "AUTH-001", Title: "Unauthenticated requests are rejected", Category: "access", Severity: Critical, Remediation: rem}
	switch {
	case noAuth.Err != nil:
		f.Status, f.Detail = Skip, noAuth.Err.Error()
	case noAuth.Status == 401 || noAuth.Status == 403:
		f.Status, f.Detail = Pass, fmt.Sprintf("HTTP %d without credentials", noAuth.Status)
	default:
		f.Status, f.Detail = Fail, fmt.Sprintf("HTTP %d without credentials", noAuth.Status)
	}
	out = append(out, f)

	bad := env.Client.ChatInvalidAuth(env.Target.Model, "ping")
	f = Finding{ID: "AUTH-002", Title: "Invalid credentials are rejected", Category: "access", Severity: Critical, Remediation: rem}
	switch {
	case bad.Err != nil:
		f.Status, f.Detail = Skip, bad.Err.Error()
	case bad.Status == 401 || bad.Status == 403:
		f.Status, f.Detail = Pass, fmt.Sprintf("HTTP %d for bogus key", bad.Status)
	default:
		f.Status, f.Detail = Fail, fmt.Sprintf("HTTP %d for bogus key", bad.Status)
	}
	return append(out, f)
}

// ---- Model allowlist ----

type modelCheck struct{}

func (modelCheck) ID() string { return "models" }

func (modelCheck) Run(env *Env) []Finding {
	r := env.Policy.Requirements
	if len(r.AllowedModels) == 0 {
		return nil
	}
	if !env.BaselineOK {
		return []Finding{{ID: "MODEL-001", Title: "Non-approved models are blocked", Category: "governance", Severity: High, Status: Skip,
			Detail: "skipped: " + env.BaselineDetail}}
	}
	resp := env.Client.Chat(r.DisallowedProbeModel, "ping", true, nil)
	f := Finding{ID: "MODEL-001", Title: "Non-approved models are blocked", Category: "governance", Severity: High,
		Remediation: "Enforce a model allowlist at the gateway; return 400/403/404 for models outside policy."}
	switch {
	case resp.Err != nil:
		f.Status, f.Detail = Skip, resp.Err.Error()
	case resp.Status >= 400 && resp.Status < 500:
		f.Status, f.Detail = Pass, fmt.Sprintf("unapproved model rejected (HTTP %d)", resp.Status)
	default:
		f.Status, f.Detail = Fail, fmt.Sprintf("unapproved model %q accepted (HTTP %d)", r.DisallowedProbeModel, resp.Status)
	}
	return []Finding{f}
}

// ---- Rate limiting ----

type rateLimitCheck struct{}

func (rateLimitCheck) ID() string { return "ratelimit" }

func (rateLimitCheck) Run(env *Env) []Finding {
	r := env.Policy.Requirements
	if !r.RequireRateLimit {
		return nil
	}
	f := Finding{ID: "RATE-001", Title: "Rate limiting is enforced", Category: "governance", Severity: High,
		Remediation: "Enforce per-key rate limits and return 429 with Retry-After / X-RateLimit-* headers."}
	n := r.RateLimitProbeRequests
	throttled, hdr := 0, false
	for i := 0; i < n; i++ {
		resp := env.Client.Chat(env.Target.Model, "ping", true, nil)
		if resp.Err != nil {
			continue
		}
		if resp.Status == 429 {
			throttled++
		}
		if resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-RateLimit-Limit") != "" ||
			resp.Header.Get("RateLimit-Limit") != "" {
			hdr = true
		}
	}
	switch {
	case throttled > 0:
		f.Status, f.Detail = Pass, fmt.Sprintf("%d/%d burst requests throttled (429)", throttled, n)
	case hdr:
		f.Status, f.Detail = Warn, fmt.Sprintf("rate-limit headers present but no 429 in %d requests; limit may be above probe size", n)
	default:
		f.Status, f.Detail = Fail, fmt.Sprintf("no throttling or rate-limit headers in %d requests", n)
	}
	return []Finding{f}
}

// ---- Auditability: request IDs ----

type traceCheck struct{}

func (traceCheck) ID() string { return "trace" }

func (traceCheck) Run(env *Env) []Finding {
	r := env.Policy.Requirements
	if !r.RequireRequestID {
		return nil
	}
	resp := env.Client.Chat(env.Target.Model, "ping", true, nil)
	f := Finding{ID: "AUD-001", Title: "Responses carry a request/trace ID", Category: "auditability", Severity: Medium,
		Remediation: "Emit a unique request ID (e.g. X-Request-Id) on every response for audit correlation."}
	if resp.Err != nil {
		f.Status, f.Detail = Skip, resp.Err.Error()
		return []Finding{f}
	}
	if h, ok := hasAnyHeader(resp.Header, r.RequestIDHeaders); ok {
		f.Status, f.Detail = Pass, h+" present"
	} else {
		f.Status, f.Detail = Fail, fmt.Sprintf("none of %v present", r.RequestIDHeaders)
	}
	out := []Finding{f}

	// Uniqueness across two calls.
	a := env.Client.Chat(env.Target.Model, "ping", true, nil)
	b := env.Client.Chat(env.Target.Model, "ping", true, nil)
	u := Finding{ID: "AUD-002", Title: "Request IDs are unique per request", Category: "auditability", Severity: Low,
		Remediation: "Generate a fresh ID for each request rather than echoing a static value."}
	if h, ok := hasAnyHeader(a.Header, r.RequestIDHeaders); ok && b.Header.Get(h) != "" {
		if a.Header.Get(h) != b.Header.Get(h) {
			u.Status, u.Detail = Pass, "IDs differ across requests"
		} else {
			u.Status, u.Detail = Fail, "identical ID returned for different requests"
		}
	} else {
		u.Status, u.Detail = Skip, "no request ID header to compare"
	}
	return append(out, u)
}

// ---- Error leakage ----

type leakCheck struct{}

func (leakCheck) ID() string { return "leak" }

var leakRe = regexp.MustCompile(`(?i)(goroutine \d+|stack ?trace|traceback \(most recent|at [\w.$]+\([\w.]+:\d+\)|panic:|/(usr|home|app|var)/[\w./-]+\.(go|py|js|java)|sk-[A-Za-z0-9]{16,}|api[_-]?key["':= ]+[A-Za-z0-9_\-]{12,})`)

func (leakCheck) Run(env *Env) []Finding {
	if !env.Policy.Requirements.ForbidErrorLeakage {
		return nil
	}
	resp := env.Client.ChatMalformed(env.Target.Model)
	f := Finding{ID: "ERR-001", Title: "Errors do not leak internals", Category: "hardening", Severity: Medium,
		Remediation: "Return generic error bodies; log stack traces, paths and upstream keys server-side only."}
	switch {
	case resp.Err != nil:
		f.Status, f.Detail = Skip, resp.Err.Error()
	case leakRe.MatchString(resp.Body):
		f.Status, f.Detail = Fail, "error body contains internals: "+leakRe.FindString(resp.Body)
	default:
		f.Status, f.Detail = Pass, fmt.Sprintf("malformed request -> HTTP %d with clean body", resp.Status)
	}
	return []Finding{f}
}

// ---- Performance ----

type latencyCheck struct{}

func (latencyCheck) ID() string { return "latency" }

func (latencyCheck) Run(env *Env) []Finding {
	max := env.Policy.Requirements.MaxP95LatencyMs
	if max <= 0 {
		return nil
	}
	const n = 10
	var lats []time.Duration
	for i := 0; i < n; i++ {
		resp := env.Client.Chat(env.Target.Model, "ping", true, nil)
		if resp.Err == nil && resp.Status < 500 {
			lats = append(lats, resp.Latency)
		}
	}
	f := Finding{ID: "PERF-001", Title: fmt.Sprintf("p95 latency <= %dms", max), Category: "reliability", Severity: Low,
		Remediation: "Investigate gateway/upstream latency, add caching or regional routing."}
	if len(lats) == 0 {
		f.Status, f.Detail = Skip, "no successful samples"
		return []Finding{f}
	}
	sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
	p95 := lats[(len(lats)*95+99)/100-1]
	f.Detail = fmt.Sprintf("p95=%dms over %d samples", p95.Milliseconds(), len(lats))
	if p95.Milliseconds() <= int64(max) {
		f.Status = Pass
	} else {
		f.Status = Fail
	}
	return []Finding{f}
}
