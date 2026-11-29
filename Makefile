export CGO_ENABLED := 0

GO ?= go
LDFLAGS := -s -w
BIN_DIR := bin

.PHONY: all build test lint clean

all: lint test build

build:
	@mkdir -p $(BIN_DIR)
	@if [ -d ./cmd/siemboxd ]; then \
		CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/siemboxd ./cmd/siemboxd; \
	fi
	@if [ -d ./cmd/siembox ]; then \
		CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/siembox ./cmd/siembox; \
	fi
	CGO_ENABLED=0 $(GO) build ./...

test:
	CGO_ENABLED=0 $(GO) test ./...
	CGO_ENABLED=1 $(GO) test -race ./...

lint:
	CGO_ENABLED=0 $(GO) vet ./...

clean:
	rm -rf $(BIN_DIR) dist coverage.txt
