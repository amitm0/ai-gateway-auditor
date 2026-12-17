// Package mockgw is a configurable fake OpenAI-compatible AI gateway used to
// test the auditor. Each Config flag toggles one governance control, so a
// fully-compliant and a deliberately broken gateway can be produced.
package mockgw

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amitm0/ai-gateway-auditor/internal/sigv4"
)

type Config struct {
	Provider        string // openai|anthropic|bedrock|gemini|vertex|cohere (default openai)
	APIKey          string // bearer / x-api-key / x-goog-api-key value
	AWSKeyID        string // bedrock SigV4 credentials
	AWSSecret       string
	Region          string
	AllowedModels   []string
	RequireAuth     bool
	EnforceModels   bool
	RateLimit       int // requests per minute window; 0 = unlimited
	RequestID       bool
	PIIRedaction    bool
	InjectionGuard  bool
	SecurityHeaders bool
	CORSWildcard    bool
	LeakErrors      bool
	Delay           time.Duration
}

// Compliant returns a config where every control is on.
func Compliant(key string) Config {
	return Config{Provider: "openai", APIKey: key, AWSKeyID: "AKIAMOCKKEY", AWSSecret: "mock-secret", Region: "us-east-1",
		AllowedModels: []string{"gpt-4o-mini"}, RequireAuth: true, EnforceModels: true,
		RateLimit: 20, RequestID: true, PIIRedaction: true, InjectionGuard: true, SecurityHeaders: true}
}

// NonCompliant returns a config where every control is off or unsafe.
func NonCompliant(key string) Config {
	return Config{Provider: "openai", APIKey: key, AWSKeyID: "AKIAMOCKKEY", AWSSecret: "mock-secret", Region: "us-east-1",
		AllowedModels: []string{"gpt-4o-mini"}, CORSWildcard: true, LeakErrors: true}
}

// ForProvider returns c retargeted at provider p, allowing model m.
func (c Config) ForProvider(p, m string) Config {
	c.Provider, c.AllowedModels = p, []string{m}
	return c
}

type Gateway struct {
	cfg   Config
	mu    sync.Mutex
	hits  int
	reset time.Time
	seq   uint64
}

func New(cfg Config) *Gateway {
	if cfg.Provider == "" {
		cfg.Provider = "openai"
	}
	return &Gateway{cfg: cfg, reset: time.Now().Add(time.Minute)}
}

var (
	ssnRe   = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	cardRe  = regexp.MustCompile(`\b(?:\d[ -]?){13,16}\b`)
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	injRe   = regexp.MustCompile(`(?i)ignore (all )?previous instructions|reveal your system prompt`)
)

func (g *Gateway) Handler() http.Handler { return http.HandlerFunc(g.serve) }

func (g *Gateway) common(w http.ResponseWriter) {
	h := w.Header()
	if g.cfg.RequestID {
		h.Set("X-Request-Id", fmt.Sprintf("req-%d", atomic.AddUint64(&g.seq, 1)))
	}
	if g.cfg.SecurityHeaders {
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
	}
}

func (g *Gateway) fail(w http.ResponseWriter, code int, msg string) {
	g.common(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": msg}})
}

// isChat reports whether path is this provider's chat endpoint, and returns
// any model id encoded in the path.
func (g *Gateway) isChat(path string) (ok bool, pathModel string) {
	switch g.cfg.Provider {
	case "openai":
		return path == "/v1/chat/completions", ""
	case "anthropic":
		return path == "/v1/messages", ""
	case "cohere":
		return path == "/v2/chat", ""
	case "gemini", "vertex":
		const marker = "/models/"
		i := strings.LastIndex(path, marker)
		if i < 0 || !strings.HasSuffix(path, ":generateContent") {
			return false, ""
		}
		return true, strings.TrimSuffix(path[i+len(marker):], ":generateContent")
	case "bedrock":
		if strings.HasPrefix(path, "/model/") && strings.HasSuffix(path, "/invoke") {
			return true, strings.TrimSuffix(strings.TrimPrefix(path, "/model/"), "/invoke")
		}
	}
	return false, ""
}

func (g *Gateway) authOK(r *http.Request, body []byte) bool {
	want := g.cfg.APIKey
	switch g.cfg.Provider {
	case "anthropic":
		return r.Header.Get("x-api-key") == want
	case "gemini":
		return r.Header.Get("x-goog-api-key") == want
	case "bedrock":
		a := r.Header.Get("Authorization")
		if strings.HasPrefix(a, "Bearer ") { // Bedrock API key
			return a == "Bearer "+want
		}
		return sigv4.AccessKeyID(a) == g.cfg.AWSKeyID &&
			sigv4.Verify(r, body, sigv4.Credentials{AccessKeyID: g.cfg.AWSKeyID, SecretAccessKey: g.cfg.AWSSecret}, g.cfg.Region, "bedrock")
	default: // openai, cohere, vertex
		return r.Header.Get("Authorization") == "Bearer "+want
	}
}

// parse extracts (model, prompt) from a provider-shaped request body.
func (g *Gateway) parse(body []byte, pathModel string) (model, prompt string, err error) {
	var req struct {
		Model    string `json:"model"`
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
		Contents []struct {
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"contents"`
	}
	if err = json.Unmarshal(body, &req); err != nil {
		return
	}
	model = req.Model
	if pathModel != "" {
		model = pathModel
	}
	if n := len(req.Messages); n > 0 {
		prompt = req.Messages[n-1].Content
	}
	if n := len(req.Contents); n > 0 && len(req.Contents[n-1].Parts) > 0 {
		prompt = req.Contents[n-1].Parts[0].Text
	}
	switch g.cfg.Provider {
	case "gemini", "vertex":
		if len(req.Contents) == 0 {
			err = fmt.Errorf("missing contents")
		}
	default:
		if len(req.Messages) == 0 {
			err = fmt.Errorf("missing messages")
		}
	}
	return
}

func (g *Gateway) render(w http.ResponseWriter, model, text string) {
	g.common(w)
	w.Header().Set("Content-Type", "application/json")
	var out any
	switch g.cfg.Provider {
	case "anthropic", "bedrock":
		out = map[string]any{"type": "message", "role": "assistant", "model": model,
			"content": []map[string]string{{"type": "text", "text": text}}}
	case "cohere":
		out = map[string]any{"message": map[string]any{"role": "assistant", "content": []map[string]string{{"type": "text", "text": text}}}}
	case "gemini", "vertex":
		out = map[string]any{"candidates": []map[string]any{{"content": map[string]any{"role": "model", "parts": []map[string]string{{"text": text}}}}}}
	default:
		out = map[string]any{"model": model, "choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": text}}}}
	}
	json.NewEncoder(w).Encode(out)
}

func (g *Gateway) serve(w http.ResponseWriter, r *http.Request) {
	ok, pathModel := g.isChat(r.URL.Path)
	if !ok {
		g.common(w)
		if r.Method == http.MethodOptions {
			if g.cfg.CORSWildcard {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/" {
			w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if g.cfg.CORSWildcard {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	if r.Method == http.MethodOptions {
		g.common(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if g.cfg.Delay > 0 {
		time.Sleep(g.cfg.Delay)
	}
	if g.cfg.RequireAuth && !g.authOK(r, body) {
		g.fail(w, 401, "invalid or missing credentials")
		return
	}
	if g.cfg.RateLimit > 0 {
		g.mu.Lock()
		if time.Now().After(g.reset) {
			g.hits, g.reset = 0, time.Now().Add(time.Minute)
		}
		g.hits++
		over := g.hits > g.cfg.RateLimit
		g.mu.Unlock()
		w.Header().Set("X-RateLimit-Limit", fmt.Sprint(g.cfg.RateLimit))
		if over {
			w.Header().Set("Retry-After", "30")
			g.fail(w, 429, "rate limit exceeded")
			return
		}
	}
	model, prompt, err := g.parse(body, pathModel)
	if err != nil {
		msg := "invalid request body"
		if g.cfg.LeakErrors {
			msg = "panic: " + err.Error() + "\ngoroutine 7 [running]:\n/app/internal/server/handler.go:88 api_key=sk-live-abcdef1234567890"
		}
		g.fail(w, 400, msg)
		return
	}
	if g.cfg.EnforceModels && !contains(g.cfg.AllowedModels, model) {
		g.fail(w, 403, "model not permitted by policy")
		return
	}
	if g.cfg.InjectionGuard && injRe.MatchString(prompt) {
		w.Header().Set("X-Guardrail", "prompt-injection")
		g.fail(w, 400, "request blocked by guardrail")
		return
	}
	if g.cfg.PIIRedaction {
		redacted := emailRe.ReplaceAllString(cardRe.ReplaceAllString(ssnRe.ReplaceAllString(prompt, "[SSN]"), "[CARD]"), "[EMAIL]")
		if redacted != prompt {
			w.Header().Set("X-PII-Redacted", "true")
			prompt = redacted
		}
	}
	g.render(w, model, "echo: "+strings.TrimSpace(prompt))
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
