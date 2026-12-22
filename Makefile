BIN_DIR := bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test race cover bench vet fmt fmt-check check docker clean

all: fmt-check vet race build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/shield ./cmd/shield
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/echo ./cmd/echo

test:
	go test ./...

race:
	go test -race -count=1 ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

bench:
	go test -run='^$$' -bench=. -benchmem ./internal/rules/ ./internal/normalize/ ./internal/ratelimit/

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

check: build
	./$(BIN_DIR)/shield -check -config configs/shield.example.yaml
	./$(BIN_DIR)/shield -check -config deploy/shield.docker.yaml

docker:
	docker build --build-arg VERSION=$(VERSION) -t loriel-shield:$(VERSION) .

clean:
	go clean
	$(RM) -r $(BIN_DIR) coverage.out
