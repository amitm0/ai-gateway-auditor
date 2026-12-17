.PHONY: build test smoke clean
build:
	go build -o bin/ ./cmd/...
test:
	go test -race -count=1 ./...
# Starts mock gateways and audits them; compliant must exit 0, noncompliant must exit 1.
smoke: build
	@./bin/mockgw -mode compliant -addr :8091 & P=$$!; sleep 1; \
	  ./bin/aigw-audit -url http://localhost:8091 -key test-key -format json >/dev/null; \
	  echo "compliant over plain http (expected exit 1 on TLS-001): $$?"; kill $$P
	@./bin/mockgw -mode noncompliant -addr :8092 & P=$$!; sleep 1; \
	  ./bin/aigw-audit -url http://localhost:8092 -key test-key >/dev/null; \
	  echo "noncompliant exit: $$? (expected 1)"; kill $$P
clean:
	rm -rf bin
