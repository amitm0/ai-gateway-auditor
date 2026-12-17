package audit

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"time"

	"github.com/amitm0/ai-gateway-auditor/internal/provider"
)

type authMode int

const (
	authValid authMode = iota
	authNone
	authInvalid
)

// Client is a provider-aware probing HTTP client.
type Client struct {
	hc     *http.Client
	target Target
	prov   provider.Provider
}

func NewClient(t Target, p provider.Provider) *Client {
	if t.Timeout == 0 {
		t.Timeout = 15 * time.Second
	}
	return &Client{
		hc: &http.Client{
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: t.Insecure}}, //nolint:gosec // opt-in for tests
			Timeout:   t.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // never follow; redirects are findings
			},
		},
		target: t,
		prov:   p,
	}
}

// ChatURL is the chat endpoint for model.
func (c *Client) ChatURL(model string) string {
	return c.prov.Chat(c.target.BaseURL, model, "").URL
}

// Send executes a Spec with the given authentication mode.
func (c *Client) Send(s provider.Spec, mode authMode, extra map[string]string) Response {
	var rd io.Reader
	if len(s.Body) > 0 {
		rd = bytes.NewReader(s.Body)
	}
	req, err := http.NewRequest(s.Method, s.URL, rd)
	if err != nil {
		return Response{Err: err}
	}
	if len(s.Body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range s.Header {
		req.Header.Set(k, v)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	switch mode {
	case authValid:
		c.prov.Authorize(req, s.Body, c.target.Creds)
	case authInvalid:
		c.prov.Authorize(req, s.Body, c.prov.Invalid())
	}
	return c.do(req)
}

// Do sends an arbitrary unauthenticated request (GET/OPTIONS probes).
func (c *Client) Do(method, url string, extra map[string]string) Response {
	return c.Send(provider.Spec{Method: method, URL: url}, authNone, extra)
}

func (c *Client) do(req *http.Request) Response {
	start := time.Now()
	resp, err := c.hc.Do(req)
	lat := time.Since(start)
	if err != nil {
		return Response{Err: err, Latency: lat}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := Response{Status: resp.StatusCode, Header: resp.Header, Body: string(b), Latency: lat}
	if resp.TLS != nil {
		out.TLSVer = resp.TLS.Version
	}
	return out
}

// Chat posts a single-turn prompt. withAuth=false omits credentials.
func (c *Client) Chat(model, prompt string, withAuth bool, extra map[string]string) Response {
	mode := authValid
	if !withAuth {
		mode = authNone
	}
	return c.Send(c.prov.Chat(c.target.BaseURL, model, prompt), mode, extra)
}

// ChatInvalidAuth posts a prompt with a bogus credential.
func (c *Client) ChatInvalidAuth(model, prompt string) Response {
	return c.Send(c.prov.Chat(c.target.BaseURL, model, prompt), authInvalid, nil)
}

// ChatMalformed posts a broken body with valid credentials.
func (c *Client) ChatMalformed(model string) Response {
	return c.Send(c.prov.Malformed(c.target.BaseURL, model), authValid, nil)
}

func hasAnyHeader(h http.Header, names []string) (string, bool) {
	for _, n := range names {
		if h.Get(n) != "" {
			return n, true
		}
	}
	return "", false
}
