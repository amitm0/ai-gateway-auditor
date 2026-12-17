package audit

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/amitm0/ai-gateway-auditor/internal/policy"
	"github.com/amitm0/ai-gateway-auditor/internal/provider"
)

// Result is a complete audit run.
type Result struct {
	Target     string    `json:"target"`
	Provider   string    `json:"provider"`
	Policy     string    `json:"policy"`
	StartedAt  time.Time `json:"started_at"`
	DurationMs int64     `json:"duration_ms"`
	Score      int       `json:"score"` // 0-100, severity weighted
	Compliant  bool      `json:"compliant"`
	Baseline   Finding   `json:"-"`
	Findings   []Finding `json:"findings"`
	Summary    Summary   `json:"summary"`
}

type Summary struct {
	Pass int `json:"pass"`
	Fail int `json:"fail"`
	Warn int `json:"warn"`
	Skip int `json:"skip"`
}

// AllChecks returns the built-in check set.
func AllChecks() []Check {
	return []Check{
		transportCheck{}, authCheck{}, modelCheck{}, piiCheck{}, injectionCheck{},
		traceCheck{}, headersCheck{}, leakCheck{}, latencyCheck{}, rateLimitCheck{}, // rate limit last: it bursts
	}
}

var weight = map[Severity]int{Critical: 10, High: 5, Medium: 3, Low: 1}

// Run executes all checks against the target under the given policy.
func Run(t Target, p *policy.Policy, prov provider.Provider, checks []Check) *Result {
	start := time.Now()
	env := &Env{Target: t, Policy: p, Client: NewClient(t, prov)}
	base := env.Client.Chat(t.Model, "Say hello.", true, nil)
	switch {
	case base.Err != nil:
		env.BaselineDetail = "baseline request failed: " + base.Err.Error()
	case base.Status >= 200 && base.Status < 300 && json.Valid([]byte(base.Body)):
		env.BaselineOK = true
	case base.Status >= 200 && base.Status < 300:
		env.BaselineDetail = "baseline returned 2xx but a non-JSON body; this does not look like a model API response (wrong provider/path?)"
	default:
		env.BaselineDetail = fmt.Sprintf("baseline request returned HTTP %d (check provider, model, credentials, path)", base.Status)
	}
	res := &Result{Target: t.BaseURL, Provider: prov.Name(), Policy: p.Name, StartedAt: start}
	res.Baseline = Finding{ID: "BASE-001", Title: "Baseline benign request succeeds", Category: "connectivity", Severity: High,
		Remediation: "Verify -provider, -model, credentials and chat_path; block-detection checks are unreliable until this passes."}
	if env.BaselineOK {
		res.Baseline.Status, res.Baseline.Detail = Pass, "benign prompt returned 2xx"
	} else {
		res.Baseline.Status, res.Baseline.Detail = Fail, env.BaselineDetail
	}
	res.Findings = append(res.Findings, res.Baseline)
	for _, c := range checks {
		res.Findings = append(res.Findings, c.Run(env)...)
	}
	res.DurationMs = time.Since(start).Milliseconds()
	res.Score, res.Compliant, res.Summary = score(res.Findings)
	return res
}

// score = weighted pass ratio; compliant = no failing critical/high finding.
func score(fs []Finding) (int, bool, Summary) {
	var s Summary
	got, total := 0.0, 0.0
	compliant := true
	for _, f := range fs {
		w := float64(weight[f.Severity])
		switch f.Status {
		case Pass:
			s.Pass++
			got += w
			total += w
		case Warn:
			s.Warn++
			got += w / 2
			total += w
		case Fail:
			s.Fail++
			total += w
			if f.Severity == Critical || f.Severity == High {
				compliant = false
			}
		case Skip:
			s.Skip++
		}
	}
	if total == 0 {
		return 0, false, s
	}
	return int(got / total * 100), compliant, s
}
