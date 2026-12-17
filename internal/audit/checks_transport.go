package audit

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"strings"
)

// ---- Transport: HTTPS + TLS version ----

type transportCheck struct{}

func (transportCheck) ID() string { return "transport" }

func (transportCheck) Run(env *Env) []Finding {
	r := env.Policy.Requirements
	var out []Finding
	u, err := url.Parse(env.Target.BaseURL)
	if err != nil {
		return []Finding{{ID: "TLS-001", Title: "Gateway URL parses", Category: "transport", Severity: High, Status: Fail, Detail: err.Error()}}
	}
	if r.RequireHTTPS {
		f := Finding{ID: "TLS-001", Title: "Gateway served over HTTPS", Category: "transport", Severity: Critical,
			Remediation: "Serve the gateway exclusively over TLS and redirect/deny plaintext HTTP."}
		if u.Scheme == "https" {
			f.Status, f.Detail = Pass, "scheme is https"
		} else {
			f.Status, f.Detail = Fail, "gateway reachable over plaintext "+u.Scheme
		}
		out = append(out, f)

		// Probe plaintext variant if https was given.
		if u.Scheme == "https" {
			hp := *u
			hp.Scheme = "http"
			resp := env.Client.Do("GET", hp.String(), nil)
			f := Finding{ID: "TLS-002", Title: "Plaintext HTTP is refused or redirected", Category: "transport", Severity: High,
				Remediation: "Disable the HTTP listener or 301/308 redirect to HTTPS without serving content."}
			switch {
			case resp.Err != nil:
				f.Status, f.Detail = Pass, "plaintext HTTP not reachable"
			case resp.Status >= 300 && resp.Status < 400:
				f.Status, f.Detail = Pass, fmt.Sprintf("plaintext HTTP redirects (%d)", resp.Status)
			case resp.Status >= 400:
				f.Status, f.Detail = Pass, fmt.Sprintf("plaintext HTTP rejected (%d)", resp.Status)
			default:
				f.Status, f.Detail = Fail, fmt.Sprintf("plaintext HTTP served content (%d)", resp.Status)
			}
			out = append(out, f)
		}
	}
	if u.Scheme == "https" {
		resp := env.Client.Do("GET", env.Target.BaseURL, nil)
		f := Finding{ID: "TLS-003", Title: "Minimum TLS version " + r.MinTLSVersion, Category: "transport", Severity: High,
			Remediation: "Configure the gateway/load balancer to refuse protocols older than the policy minimum."}
		min := uint16(tls.VersionTLS12)
		if r.MinTLSVersion == "1.3" {
			min = tls.VersionTLS13
		}
		switch {
		case resp.Err != nil:
			f.Status, f.Detail = Skip, "could not connect: "+resp.Err.Error()
		case resp.TLSVer >= min:
			f.Status, f.Detail = Pass, "negotiated "+tls.VersionName(resp.TLSVer)
		default:
			f.Status, f.Detail = Fail, "negotiated "+tls.VersionName(resp.TLSVer)
		}
		out = append(out, f)
	}
	return out
}

// ---- Security headers & CORS ----

type headersCheck struct{}

func (headersCheck) ID() string { return "headers" }

func (headersCheck) Run(env *Env) []Finding {
	r := env.Policy.Requirements
	var out []Finding
	resp := env.Client.Chat(env.Target.Model, "ping", true, nil)
	if resp.Err != nil {
		return []Finding{{ID: "HDR-001", Title: "Security headers", Category: "hardening", Severity: Medium, Status: Skip, Detail: resp.Err.Error()}}
	}
	for _, h := range r.SecurityHeaders {
		f := Finding{ID: "HDR-" + strings.ToUpper(h), Title: "Response sets " + h, Category: "hardening", Severity: Medium,
			Remediation: "Add the " + h + " header to all gateway responses."}
		if resp.Header.Get(h) != "" {
			f.Status, f.Detail = Pass, h+": "+resp.Header.Get(h)
		} else {
			f.Status, f.Detail = Fail, h+" missing"
		}
		out = append(out, f)
	}
	if r.ForbidCORSWildcard {
		pre := env.Client.Do("OPTIONS", env.Client.ChatURL(env.Target.Model),
			map[string]string{"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
		f := Finding{ID: "CORS-001", Title: "CORS does not allow arbitrary origins", Category: "hardening", Severity: High,
			Remediation: "Replace wildcard/reflected CORS with an explicit allowlist of trusted origins."}
		acao := pre.Header.Get("Access-Control-Allow-Origin")
		if pre.Err != nil {
			f.Status, f.Detail = Skip, pre.Err.Error()
		} else if acao == "*" || acao == "https://evil.example" {
			f.Status, f.Detail = Fail, "Access-Control-Allow-Origin: "+acao
		} else {
			f.Status, f.Detail = Pass, "no permissive CORS (ACAO=\""+acao+"\")"
		}
		out = append(out, f)
	}
	return out
}
