export CGO_ENABLED := 0

GO ?= go
VERSION ?= v3.1.1
LDFLAGS ?= -s -w -X main.version=$(VERSION)
BIN_DIR := bin

.PHONY: all build build-ui test lint clean bench release

all: lint test build

build-ui:
	pnpm install --frozen-lockfile
	pnpm --filter @siembox/web build
	mkdir -p internal/api/ui/dist
	rm -rf internal/api/ui/dist/*
	cp -r web/dist/* internal/api/ui/dist/

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/siemboxd ./cmd/siemboxd
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/siembox ./cmd/siembox
	CGO_ENABLED=0 $(GO) build ./...

test:
	CGO_ENABLED=0 $(GO) test -count=1 ./...
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

bench:
	CGO_ENABLED=0 $(GO) test -bench=. ./...

lint:
	CGO_ENABLED=0 $(GO) vet ./...

clean:
	rm -rf $(BIN_DIR) dist coverage.txt

release:
	./scripts/release.sh $(VERSION)
