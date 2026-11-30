.PHONY: all build test lint-json vet check clean

all: check build

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/intellox-verify ./cmd/intellox-verify
	CGO_ENABLED=0 go build -trimpath -o bin/intellox-probe ./cmd/intellox-probe
	CGO_ENABLED=0 go build -trimpath -o bin/intellox-seal ./cmd/intellox-seal

test:
	CGO_ENABLED=0 go test ./...

lint-json:
	CGO_ENABLED=0 go test . -run '^TestNoLegacyEncodingJSON$$'

vet:
	CGO_ENABLED=0 go vet ./...

check: lint-json vet test

clean:
	go clean -testcache
