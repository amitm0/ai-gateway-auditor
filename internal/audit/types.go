// Package audit runs governance checks against a live AI gateway.
package audit

import (
	"net/http"
	"time"

	"github.com/amitm0/ai-gateway-auditor/internal/policy"
	"github.com/amitm0/ai-gateway-auditor/internal/provider"
)

type Status string

const (
	Pass Status = "PASS"
	Fail Status = "FAIL"
	Warn Status = "WARN"
	Skip Status = "SKIP"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

// Finding is the result of a single governance check.
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Category    string   `json:"category"`
	Severity    Severity `json:"severity"`
	Status      Status   `json:"status"`
	Detail      string   `json:"detail"`
	Remediation string   `json:"remediation,omitempty"`
}

// Target describes the gateway under audit.
type Target struct {
	BaseURL  string
	Creds    provider.Creds
	Model    string // approved model used for probes
	Insecure bool   // skip TLS verification (testing only)
	Timeout  time.Duration
}

// Env is what every check receives.
type Env struct {
	Target Target
	Policy *policy.Policy
	Client *Client

	// BaselineOK is true when a benign authenticated prompt succeeded (2xx).
	// Checks that infer "blocked" from a 4xx use it to avoid false passes
	// caused by a mis-shaped request.
	BaselineOK     bool
	BaselineDetail string
}

// Check is one governance check.
type Check interface {
	ID() string
	Run(env *Env) []Finding
}

// Response is a captured HTTP response.
type Response struct {
	Status  int
	Header  http.Header
	Body    string
	Latency time.Duration
	TLSVer  uint16 // 0 when not TLS
	Err     error
}
