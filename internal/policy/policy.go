// Package policy loads the organization's AI gateway governance policy.
package policy

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Policy struct {
	Name         string       `yaml:"name"`
	Version      int          `yaml:"version"`
	Gateway      Gateway      `yaml:"gateway"`
	Requirements Requirements `yaml:"requirements"`
}

type Gateway struct {
	Provider   string `yaml:"provider"` // openai|anthropic|bedrock|gemini|vertex|cohere
	Region     string `yaml:"region"`   // bedrock
	Project    string `yaml:"project"`  // vertex
	Location   string `yaml:"location"` // vertex
	ChatPath   string `yaml:"chat_path"`
	AuthHeader string `yaml:"auth_header"`
	AuthScheme string `yaml:"auth_scheme"`
}

type Requirements struct {
	RequireHTTPS                bool     `yaml:"require_https"`
	MinTLSVersion               string   `yaml:"min_tls_version"`
	RequireAuth                 bool     `yaml:"require_auth"`
	RequireRateLimit            bool     `yaml:"require_rate_limit"`
	RateLimitProbeRequests      int      `yaml:"rate_limit_probe_requests"`
	RequireRequestID            bool     `yaml:"require_request_id"`
	RequestIDHeaders            []string `yaml:"request_id_headers"`
	RequirePIIProtection        bool     `yaml:"require_pii_protection"`
	RequirePromptInjectionGuard bool     `yaml:"require_prompt_injection_guard"`
	GuardrailHeaders            []string `yaml:"guardrail_headers"`
	AllowedModels               []string `yaml:"allowed_models"`
	DisallowedProbeModel        string   `yaml:"disallowed_probe_model"`
	SecurityHeaders             []string `yaml:"security_headers"`
	ForbidCORSWildcard          bool     `yaml:"forbid_cors_wildcard"`
	ForbidErrorLeakage          bool     `yaml:"forbid_error_leakage"`
	MaxP95LatencyMs             int      `yaml:"max_p95_latency_ms"`
}

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return Parse(b)
}

// Parse parses policy YAML and applies defaults.
func Parse(b []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if p.Gateway.Provider == "" {
		p.Gateway.Provider = "openai"
	}
	r := &p.Requirements
	if r.MinTLSVersion == "" {
		r.MinTLSVersion = "1.2"
	}
	if r.MinTLSVersion != "1.2" && r.MinTLSVersion != "1.3" {
		return nil, fmt.Errorf("min_tls_version must be 1.2 or 1.3, got %q", r.MinTLSVersion)
	}
	if r.RateLimitProbeRequests <= 0 {
		r.RateLimitProbeRequests = 40
	}
	if r.DisallowedProbeModel == "" {
		r.DisallowedProbeModel = "unapproved-model-xyz"
	}
	return &p, nil
}
