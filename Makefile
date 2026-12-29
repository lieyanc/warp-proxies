BINARY      := warp-proxies
VERSION     ?= $(shell git describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$$' || echo dev)
COMMIT      ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
BUILD_TIME  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSION_PKG := github.com/lieyan/warp-proxies/internal/version
LDFLAGS     := -s -w \
               -X $(VERSION_PKG).Version=$(VERSION) \
               -X $(VERSION_PKG).Commit=$(COMMIT) \
               -X $(VERSION_PKG).BuildTime=$(BUILD_TIME)

DIST_DIR    := internal/web/dist
WEB_STAMP   := web/node_modules/.modules.yaml

.PHONY: web web-dev build build-linux build-linux-arm64 build-windows test test-go vet clean distclean

$(WEB_STAMP): web/package.json web/pnpm-lock.yaml
	@command -v pnpm >/dev/null || { echo 'error: pnpm is required to build the web UI' >&2; exit 1; }
	pnpm -C web install --frozen-lockfile
	@touch $@

web: $(WEB_STAMP)
	pnpm -C web build

web-dev: $(WEB_STAMP)
	pnpm -C web dev

build: web
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

build-linux: web
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-linux-amd64 .

build-linux-arm64: web
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-linux-arm64 .

build-windows: web
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-windows-amd64.exe .

test: web
	pnpm -C web test
	$(MAKE) test-go

test-go:
	go test ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY) $(BINARY)-*
	find $(DIST_DIR) -mindepth 1 ! -name .gitkeep -delete

distclean: clean
	rm -rf web/node_modules
