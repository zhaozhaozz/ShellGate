VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all web server dev test smoke clean

all: web server

web:                      ## build the React UI and embed it
	cd web && npm ci --no-audit --no-fund && npm run build
	rm -rf internal/webembed/dist && cp -r web/dist internal/webembed/dist

server:                   ## build shellgate + sgsh binaries into bin/
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/shellgate ./cmd/shellgate
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/sgsh ./cmd/sgsh

dev:                      ## run the API on :8080 with data in ./data (UI: cd web && npm run dev)
	SHELLGATE_DATA_DIR=./data SHELLGATE_LOG_LEVEL=debug go run ./cmd/shellgate

test:
	go vet ./... && go test ./...

smoke: server             ## end-to-end check against a local shell on a free port
	./scripts/smoke.sh

clean:
	rm -rf bin web/dist internal/webembed/dist
