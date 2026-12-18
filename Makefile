.PHONY: build test lint

build:
	CGO_ENABLED=0 go build ./cmd/...

test:
	go test -race ./...

lint:
	go vet ./...
