package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// AWS Signature V4 test suite: get-vanilla.
func TestGetVanillaVector(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	Sign(req, nil, Credentials{"AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", ""},
		"us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

func TestVerifyRoundTripAndTamper(t *testing.T) {
	c := Credentials{"AKIATEST", "secret", ""}
	body := []byte(`{"a":1}`)
	req, _ := http.NewRequest("POST", "https://h.example/model/anthropic.claude-3-haiku-20240307-v1%3A0/invoke", strings.NewReader(string(body)))
	Sign(req, body, c, "us-east-1", "bedrock", time.Now())
	req.Host = req.URL.Host
	if !Verify(req, body, c, "us-east-1", "bedrock") {
		t.Fatal("valid signature rejected")
	}
	if Verify(req, body, Credentials{"AKIATEST", "wrong", ""}, "us-east-1", "bedrock") {
		t.Fatal("wrong secret accepted")
	}
	if Verify(req, []byte(`{"a":2}`), c, "us-east-1", "bedrock") {
		t.Fatal("tampered body accepted")
	}
}
