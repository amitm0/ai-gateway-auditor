package provider

import (
	"net/http"
	"strings"
	"testing"
)

func TestNewUnknown(t *testing.T) {
	if _, err := New("nope", Config{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestRequestShapes(t *testing.T) {
	cases := []struct {
		name, model, wantPath, wantBody string
	}{
		{"openai", "m", "/v1/chat/completions", `"messages"`},
		{"anthropic", "m", "/v1/messages", `"max_tokens"`},
		{"cohere", "m", "/v2/chat", `"messages"`},
		{"gemini", "gemini-1.5-flash", "/v1beta/models/gemini-1.5-flash:generateContent", `"contents"`},
		{"vertex", "gemini-1.5-pro", "/v1/projects/my-project/locations/us-central1/publishers/google/models/gemini-1.5-pro:generateContent", `"parts"`},
		{"bedrock", "anthropic.claude-3-haiku-20240307-v1:0", "/model/anthropic.claude-3-haiku-20240307-v1%3A0/invoke", `"anthropic_version"`},
	}
	for _, c := range cases {
		p, _ := New(c.name, Config{})
		s := p.Chat("https://h.example/", c.model, "hi")
		if s.URL != "https://h.example"+c.wantPath {
			t.Errorf("%s url = %s", c.name, s.URL)
		}
		if !strings.Contains(string(s.Body), c.wantBody) {
			t.Errorf("%s body = %s", c.name, s.Body)
		}
	}
}

func TestAuthHeaders(t *testing.T) {
	check := func(name, header, want string) {
		p, _ := New(name, Config{})
		req, _ := http.NewRequest("POST", "https://h.example/x", nil)
		p.Authorize(req, nil, Creds{APIKey: "K"})
		if got := req.Header.Get(header); got != want {
			t.Errorf("%s %s = %q want %q", name, header, got, want)
		}
	}
	check("openai", "Authorization", "Bearer K")
	check("anthropic", "x-api-key", "K")
	check("gemini", "x-goog-api-key", "K")
	check("vertex", "Authorization", "Bearer K")
	check("cohere", "Authorization", "Bearer K")
	check("bedrock", "Authorization", "Bearer K") // Bedrock API key mode
}

func TestOpenAICustomAuthHeader(t *testing.T) {
	p, _ := New("openai", Config{AuthHeader: "api-key"})
	req, _ := http.NewRequest("POST", "https://h.example/x", nil)
	p.Authorize(req, nil, Creds{APIKey: "K"})
	if req.Header.Get("api-key") != "K" {
		t.Fatalf("headers: %v", req.Header)
	}
}
