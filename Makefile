.PHONY: build test check

build:
	go build -o bin/vuln-go ./cmd/vuln-go

test:
	go test ./...

check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...
	go test ./...
