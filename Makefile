.PHONY: all build release checksums sbom fmt-check test lint-json vet check test-probe-integration clean

GO ?= go
TOOLCHAIN := go1.27.4
GO_ENV = env -u GOFIPS140 CGO_ENABLED=0 GOTOOLCHAIN=$(TOOLCHAIN) GOFLAGS=-buildvcs=false
GO_CMD = $(GO_ENV) $(GO)
RELEASE_TARGETS := darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64
RELEASE_PROGRAMS := intellox-probe intellox-verify
SBOM_TOOL := github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod

all: check build

build:
	mkdir -p bin
	$(GO_CMD) build -trimpath -o bin/intellox-verify ./cmd/intellox-verify
	$(GO_CMD) build -trimpath -o bin/intellox-probe ./cmd/intellox-probe
	$(GO_CMD) build -trimpath -o bin/intellox-seal ./cmd/intellox-seal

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
				-o "bin/dist/$$target/$$program$$suffix" "./cmd/$$program"; \
		done; \
	done

checksums: release
	@find bin/dist -type f -print | LC_ALL=C sort | while IFS= read -r file; do \
		sha256sum "$$file"; \
	done > SHA256SUMS

# cyclonedx-gomod is pinned by go.mod's tool directive. It is not imported by
# any shipped package. A temporary source copy without .git avoids self-
# referential versions; short PackageURLs and no serial/timestamp keep output
# stable across commits and build hosts.
sbom:
	@set -eu; \
	directory="$$(mktemp -d /tmp/intellox-sbom.XXXXXX)"; \
	trap 'rm -rf "$$directory"' EXIT HUP INT TERM; \
	tar -cf - --exclude='./.git' --exclude='./bin' --exclude='./sbom.json' . | \
		tar -xf - -C "$$directory"; \
	cd "$$directory"; \
	$(GO_CMD) run $(SBOM_TOOL) mod -json -output-version 1.5 -short-purls \
		-noserial -notimestamp -output "$(CURDIR)/sbom.json" .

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
