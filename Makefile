.PHONY: all build release checksums sbom fmt-check test lint-json vet check test-probe-integration clean

GO ?= go
TOOLCHAIN := go1.27.4
GO_ENV = env -u GOFIPS140 CGO_ENABLED=0 GOTOOLCHAIN=$(TOOLCHAIN) GOFLAGS=-buildvcs=false
GO_CMD = $(GO_ENV) $(GO)
RELEASE_TARGETS := darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64
RELEASE_PROGRAMS := intellox-probe intellox-verify ix
SBOM_TOOL := github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod
SBOM_VERSION := v$(shell cat VERSION)
VERSION ?= $(shell cat VERSION)
LDFLAGS := -X github.com/intellox-ai/intellox-proof-oss/internal/buildinfo.Version=$(VERSION)

all: check build

build:
	mkdir -p bin
	$(GO_CMD) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ix ./cmd/ix
	$(GO_CMD) build -trimpath -ldflags "$(LDFLAGS)" -o bin/intellox-verify ./cmd/intellox-verify
	$(GO_CMD) build -trimpath -ldflags "$(LDFLAGS)" -o bin/intellox-probe ./cmd/intellox-probe
	$(GO_CMD) build -trimpath -ldflags "$(LDFLAGS)" -o bin/intellox-seal ./cmd/intellox-seal

release:
	@set -eu; \
	for target in $(RELEASE_TARGETS); do \
		os="$${target%-*}"; \
		arch="$${target#*-}"; \
		mkdir -p "bin/dist/$$target"; \
		for program in $(RELEASE_PROGRAMS); do \
			suffix=""; \
			case "$$target" in windows-*) suffix=".exe" ;; esac; \
			$(GO_ENV) GOOS="$$os" GOARCH="$$arch" $(GO) build -trimpath \
				-ldflags "$(LDFLAGS)" \
				-o "bin/dist/$$target/$$program$$suffix" "./cmd/$$program"; \
		done; \
	done

checksums: release
	@find bin/dist -type f -print | LC_ALL=C sort | while IFS= read -r file; do \
		sha256sum "$$file"; \
	done > SHA256SUMS

# cyclonedx-gomod is pinned by go.mod's tool directive. It is not imported by
# any shipped package. An isolated Git tag supplies the main-module version
# without host revisions or pseudo-versions; v1.12.0 has no mod version flag.
# Generator executable hashes are host-specific and are not module hashes.
sbom:
	@set -eu; \
	directory="$$(mktemp -d /tmp/intellox-sbom.XXXXXX)"; \
	trap 'rm -rf "$$directory"' EXIT HUP INT TERM; \
	tar -cf - --exclude='./.git' --exclude='./bin' --exclude='./sbom.json' . | \
		tar -xf - -C "$$directory"; \
	cd "$$directory"; \
	git init --quiet; \
	git add --all; \
	GIT_AUTHOR_DATE=2000-01-01T00:00:00Z GIT_COMMITTER_DATE=2000-01-01T00:00:00Z \
		git -c core.hooksPath=/dev/null -c user.name='SBOM Generator' \
		-c user.email='sbom@localhost' commit --quiet --no-gpg-sign -m 'SBOM source'; \
	git tag "$(SBOM_VERSION)"; \
	$(GO_CMD) run $(SBOM_TOOL) mod -json -output-version 1.5 -short-purls \
		-noserial -notimestamp -output "$(CURDIR)/sbom.json" .; \
	python3 -c 'import json, sys; path = sys.argv[1]; stream = open(path, encoding="utf-8"); document = json.load(stream); stream.close(); [tool.pop("hashes", None) for tool in document.get("metadata", {}).get("tools", [])]; stream = open(path, "w", encoding="utf-8"); json.dump(document, stream, ensure_ascii=False, indent=2); stream.write("\n"); stream.close()' "$(CURDIR)/sbom.json"

fmt-check:
	@files="$$(find . -name '*.go' -not -path './.git/*' -not -path './bin/*' -print)"; \
	diff="$$(gofmt -d $$files)"; \
	if [ -n "$$diff" ]; then \
		printf '%s\n' "$$diff"; \
		exit 1; \
	fi

test:
	$(GO_CMD) test ./...

lint-json:
	$(GO_CMD) test . -run '^TestNoLegacyEncodingJSON$$'

vet:
	$(GO_CMD) vet ./...

check: fmt-check lint-json vet test

test-probe-integration:
	$(GO_CMD) test -tags=integration ./tests -run '^TestProbeDockerIntegration$$' -v -count=1 -timeout=20m

clean:
	$(GO_CMD) clean -testcache
