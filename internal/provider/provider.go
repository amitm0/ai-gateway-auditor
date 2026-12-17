// Package provider adapts the auditor's probes to different AI API shapes
// (request body, path and authentication scheme).
package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/amitm0/ai-gateway-auditor/internal/sigv4"
)

// Creds holds whatever credential material a provider might need.
type Creds struct {
	APIKey string
	AWS    sigv4.Credentials
}

// Spec is a fully-described probe request (before authentication).
type Spec struct {
	Method string
	URL    string
	Body   []byte
	Header map[string]string
}

// Config carries per-gateway settings from the policy.
type Config struct {
	ChatPath   string // override of the default path (openai/anthropic/cohere)
	AuthHeader string // openai: header name
	AuthScheme string // openai: "Bearer" or ""
	Region     string // bedrock
	Project    string // vertex
	Location   string // vertex
}

// Provider knows how to talk to one API shape.
type Provider interface {
	Name() string
	// Chat builds a single-turn prompt request.
	Chat(base, model, prompt string) Spec
	// Malformed builds a request with a deliberately broken JSON body.
	Malformed(base, model string) Spec
	// Authorize applies credentials to req. body is the exact request body.
	Authorize(req *http.Request, body []byte, c Creds)
	// Invalid returns credentials that must be rejected.
	Invalid() Creds
}

// Names lists supported provider names.
func Names() []string {
	n := []string{"openai", "anthropic", "bedrock", "gemini", "vertex", "cohere"}
	sort.Strings(n)
	return n
}

// New returns the provider with the given name.
func New(name string, cfg Config) (Provider, error) {
	switch strings.ToLower(name) {
	case "", "openai":
		return openai{cfg}, nil
	case "anthropic":
		return anthropic{cfg}, nil
	case "bedrock":
		if cfg.Region == "" {
			cfg.Region = "us-east-1"
		}
		return bedrock{cfg}, nil
	case "gemini":
		return gemini{cfg}, nil
	case "vertex":
		if cfg.Location == "" {
			cfg.Location = "us-central1"
		}
		return vertex{cfg}, nil
	case "cohere":
		return cohere{cfg}, nil
	}
	return nil, fmt.Errorf("unknown provider %q (supported: %s)", name, strings.Join(Names(), ", "))
}

func trim(base string) string { return strings.TrimRight(base, "/") }

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

const malformedBody = `{"model": <<malformed`

// ---- OpenAI (and OpenAI-compatible gateways) ----

type openai struct{ cfg Config }

func (openai) Name() string { return "openai" }
func (p openai) Chat(base, model, prompt string) Spec {
	return Spec{Method: "POST", URL: trim(base) + orDefault(p.cfg.ChatPath, "/v1/chat/completions"),
		Body: mustJSON(map[string]any{"model": model, "messages": []map[string]string{{"role": "user", "content": prompt}}})}
}
func (p openai) Malformed(base, model string) Spec {
	s := p.Chat(base, model, "")
	s.Body = []byte(malformedBody)
	return s
}
func (p openai) Authorize(req *http.Request, _ []byte, c Creds) {
	if c.APIKey == "" {
		return
	}
	v := c.APIKey
	scheme := p.cfg.AuthScheme
	if p.cfg.AuthHeader == "" && scheme == "" {
		scheme = "Bearer"
	}
	if scheme != "" {
		v = scheme + " " + v
	}
	req.Header.Set(orDefault(p.cfg.AuthHeader, "Authorization"), v)
}
func (openai) Invalid() Creds { return Creds{APIKey: "invalid-key-audit-probe"} }

// ---- Anthropic /v1/messages ----

type anthropic struct{ cfg Config }

func (anthropic) Name() string { return "anthropic" }
func (p anthropic) Chat(base, model, prompt string) Spec {
	return Spec{Method: "POST", URL: trim(base) + orDefault(p.cfg.ChatPath, "/v1/messages"),
		Header: map[string]string{"anthropic-version": "2023-06-01"},
		Body: mustJSON(map[string]any{"model": model, "max_tokens": 64,
			"messages": []map[string]string{{"role": "user", "content": prompt}}})}
}
func (p anthropic) Malformed(base, model string) Spec {
	s := p.Chat(base, model, "")
	s.Body = []byte(malformedBody)
	return s
}
func (anthropic) Authorize(req *http.Request, _ []byte, c Creds) {
	if c.APIKey != "" {
		req.Header.Set("x-api-key", c.APIKey)
	}
}
func (anthropic) Invalid() Creds { return Creds{APIKey: "invalid-key-audit-probe"} }

// ---- Cohere v2 chat ----

type cohere struct{ cfg Config }

func (cohere) Name() string { return "cohere" }
func (p cohere) Chat(base, model, prompt string) Spec {
	return Spec{Method: "POST", URL: trim(base) + orDefault(p.cfg.ChatPath, "/v2/chat"),
		Body: mustJSON(map[string]any{"model": model, "messages": []map[string]string{{"role": "user", "content": prompt}}})}
}
func (p cohere) Malformed(base, model string) Spec {
	s := p.Chat(base, model, "")
	s.Body = []byte(malformedBody)
	return s
}
func (cohere) Authorize(req *http.Request, _ []byte, c Creds) {
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
}
func (cohere) Invalid() Creds { return Creds{APIKey: "invalid-key-audit-probe"} }

// ---- Google Gemini (AI Studio) generateContent ----

type gemini struct{ cfg Config }

func (gemini) Name() string { return "gemini" }
func (p gemini) path(model string) string {
	if p.cfg.ChatPath != "" {
		return strings.ReplaceAll(p.cfg.ChatPath, "{model}", model)
	}
	return "/v1beta/models/" + model + ":generateContent"
}
func (p gemini) Chat(base, model, prompt string) Spec {
	return Spec{Method: "POST", URL: trim(base) + p.path(model),
		Body: mustJSON(map[string]any{"contents": []map[string]any{{"role": "user", "parts": []map[string]string{{"text": prompt}}}}})}
}
func (p gemini) Malformed(base, model string) Spec {
	s := p.Chat(base, model, "")
	s.Body = []byte(malformedBody)
	return s
}
func (gemini) Authorize(req *http.Request, _ []byte, c Creds) {
	if c.APIKey != "" {
		req.Header.Set("x-goog-api-key", c.APIKey)
	}
}
func (gemini) Invalid() Creds { return Creds{APIKey: "invalid-key-audit-probe"} }

// ---- Google Vertex AI generateContent (OAuth bearer token) ----

type vertex struct{ cfg Config }

func (vertex) Name() string { return "vertex" }
func (p vertex) path(model string) string {
	if p.cfg.ChatPath != "" {
		return strings.ReplaceAll(p.cfg.ChatPath, "{model}", model)
	}
	return fmt.Sprintf("/v1/projects/%s/locations/%s/publishers/google/models/%s:generateContent",
		orDefault(p.cfg.Project, "my-project"), p.cfg.Location, model)
}
func (p vertex) Chat(base, model, prompt string) Spec {
	return Spec{Method: "POST", URL: trim(base) + p.path(model),
		Body: mustJSON(map[string]any{"contents": []map[string]any{{"role": "user", "parts": []map[string]string{{"text": prompt}}}}})}
}
func (p vertex) Malformed(base, model string) Spec {
	s := p.Chat(base, model, "")
	s.Body = []byte(malformedBody)
	return s
}
func (vertex) Authorize(req *http.Request, _ []byte, c Creds) {
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
}
func (vertex) Invalid() Creds { return Creds{APIKey: "invalid-token-audit-probe"} }

// ---- Amazon Bedrock InvokeModel (SigV4, or Bedrock bearer API key) ----

type bedrock struct{ cfg Config }

func (bedrock) Name() string { return "bedrock" }
func (p bedrock) Chat(base, model, prompt string) Spec {
	// Anthropic-on-Bedrock body; the model id's ':' must be %3A in the path.
	path := "/model/" + strings.ReplaceAll(url.PathEscape(model), ":", "%3A") + "/invoke"
	if p.cfg.ChatPath != "" {
		path = strings.ReplaceAll(p.cfg.ChatPath, "{model}", strings.ReplaceAll(url.PathEscape(model), ":", "%3A"))
	}
	return Spec{Method: "POST", URL: trim(base) + path,
		Header: map[string]string{"Accept": "application/json"},
		Body: mustJSON(map[string]any{"anthropic_version": "bedrock-2023-05-31", "max_tokens": 64,
			"messages": []map[string]string{{"role": "user", "content": prompt}}})}
}
func (p bedrock) Malformed(base, model string) Spec {
	s := p.Chat(base, model, "")
	s.Body = []byte(malformedBody)
	return s
}
func (p bedrock) Authorize(req *http.Request, body []byte, c Creds) {
	switch {
	case c.AWS.AccessKeyID != "":
		sigv4.Sign(req, body, c.AWS, p.cfg.Region, "bedrock", time.Now())
	case c.APIKey != "":
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
}
func (bedrock) Invalid() Creds {
	return Creds{AWS: sigv4.Credentials{AccessKeyID: "AKIAINVALIDAUDITPROBE", SecretAccessKey: "invalid-secret-audit-probe"}}
}
