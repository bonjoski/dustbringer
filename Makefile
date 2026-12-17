BINARY := dustbringer
VERSION ?= $(shell cat VERSION)
LDFLAGS := -s -w -X github.com/bonjoski/dustbringer/pkg/version.Version=$(VERSION)

.PHONY: build test vulncheck package clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/dustbringer

test:
	go test -race -count=1 ./...

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

package: clean
	mkdir -p dist
	for pair in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do \
		os=$${pair%/*}; arch=$${pair#*/}; \
		stage="dist/$(BINARY)_$(VERSION)_$${os}_$${arch}"; \
		mkdir -p "$$stage"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o "$$stage/$(BINARY)" ./cmd/dustbringer; \
		cp LICENSE README.md "$$stage/"; \
		tar -C dist -czf "dist/$(BINARY)_$(VERSION)_$${os}_$${arch}.tar.gz" "$(BINARY)_$(VERSION)_$${os}_$${arch}"; \
		rm -rf "$$stage"; \
	done
	cd dist && if command -v sha256sum >/dev/null 2>&1; then sha256sum *.tar.gz > checksums.txt; else shasum -a 256 *.tar.gz > checksums.txt; fi

clean:
	rm -rf $(BINARY) dist
