// Package sigv4 implements AWS Signature Version 4 request signing (header
// based), enough to call Amazon Bedrock runtime endpoints.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Credentials struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

const (
	algorithm  = "AWS4-HMAC-SHA256"
	timeFormat = "20060102T150405Z"
)

// Sign adds X-Amz-Date, optional X-Amz-Security-Token and Authorization
// headers to req. Signed headers are host, x-amz-date (and the session token).
func Sign(req *http.Request, body []byte, c Credentials, region, service string, t time.Time) {
	t = t.UTC()
	amzDate := t.Format(timeFormat)
	req.Header.Set("X-Amz-Date", amzDate)
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	req.Header.Del("Authorization")

	signed := "host;x-amz-date"
	canonHeaders := "host:" + req.URL.Host + "\n" + "x-amz-date:" + amzDate + "\n"
	if c.SessionToken != "" {
		signed += ";x-amz-security-token"
		canonHeaders += "x-amz-security-token:" + c.SessionToken + "\n"
	}
	canonical := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL),
		req.URL.Query().Encode(),
		canonHeaders,
		signed,
		hexSHA256(body),
	}, "\n")

	scope := t.Format("20060102") + "/" + region + "/" + service + "/aws4_request"
	toSign := algorithm + "\n" + amzDate + "\n" + scope + "\n" + hexSHA256([]byte(canonical))

	k := hmacSHA256([]byte("AWS4"+c.SecretAccessKey), t.Format("20060102"))
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))

	req.Header.Set("Authorization", algorithm+" Credential="+c.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+sig)
}

// Verify re-signs a copy of the request with the expected credentials and
// compares Authorization headers. Used by the mock gateway.
func Verify(req *http.Request, body []byte, c Credentials, region, service string) bool {
	date := req.Header.Get("X-Amz-Date")
	t, err := time.Parse(timeFormat, date)
	if err != nil {
		return false
	}
	got := req.Header.Get("Authorization")
	clone := req.Clone(req.Context())
	clone.Header = req.Header.Clone()
	clone.URL = &url.URL{Scheme: req.URL.Scheme, Host: req.Host, Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
	if clone.URL.Host == "" {
		clone.URL.Host = req.Host
	}
	Sign(clone, body, c, region, service, t)
	return hmac.Equal([]byte(got), []byte(clone.Header.Get("Authorization")))
}

// AccessKeyID extracts the access key from an Authorization header.
func AccessKeyID(auth string) string {
	i := strings.Index(auth, "Credential=")
	if i < 0 {
		return ""
	}
	rest := auth[i+len("Credential="):]
	if j := strings.Index(rest, "/"); j >= 0 {
		return rest[:j]
	}
	return ""
}

// canonicalURI double-encodes the (already once-encoded) request path, as
// required for every AWS service except S3.
func canonicalURI(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s)
	}
	return strings.Join(segs, "/")
}

func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
		} else {
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{ch})))
		}
	}
	return b.String()
}

func hexSHA256(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
