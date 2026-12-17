// mockgw runs a fake AI gateway for local testing of the auditor.
package main

import (
	"flag"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"

	"github.com/amitm0/ai-gateway-auditor/internal/mockgw"
)

func main() {
	addr := flag.String("addr", ":8089", "listen address")
	mode := flag.String("mode", "compliant", "compliant | noncompliant")
	key := flag.String("key", "test-key", "API key the gateway accepts")
	prov := flag.String("provider", "openai", "API shape to mimic: openai|anthropic|bedrock|gemini|vertex|cohere")
	model := flag.String("model", "gpt-4o-mini", "the one approved model id")
	useTLS := flag.Bool("tls", false, "serve with a self-signed TLS certificate (random port; use with -insecure)")
	flag.Parse()
	cfg := mockgw.Compliant(*key)
	if *mode == "noncompliant" {
		cfg = mockgw.NonCompliant(*key)
	}
	cfg = cfg.ForProvider(*prov, *model)
	if *useTLS {
		srv := httptest.NewTLSServer(mockgw.New(cfg).Handler())
		log.Printf("mock gateway (%s) TLS at %s, key=%q  (audit with -insecure)", *mode, srv.URL, *key)
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		<-c
		srv.Close()
		return
	}
	log.Printf("mock gateway (%s) on %s, key=%q", *mode, *addr, *key)
	log.Fatal(http.ListenAndServe(*addr, mockgw.New(cfg).Handler()))
}
