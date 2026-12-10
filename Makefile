# Release builds turn on GOEXPERIMENT=runtimesecret, so that on linux/amd64
# and linux/arm64 the memory used while handling secrets is erased (see
# internal/secretmem).  The experiment cannot be set in go.mod, so a plain
# "go build" or "go install" builds without it: "jwt version" says which.

GO      ?= go
BINARY  ?= jwt
GOFLAGS_RELEASE = -trimpath

.PHONY: build release test test-secret lint

build:
	$(GO) build -o $(BINARY) ./cmd/jwt

release:
	GOEXPERIMENT=runtimesecret CGO_ENABLED=0 $(GO) build $(GOFLAGS_RELEASE) -o $(BINARY) ./cmd/jwt
	./$(BINARY) version

test:
	$(GO) test ./...

test-secret:
	GOEXPERIMENT=runtimesecret $(GO) test ./...

lint:
	$(GO) vet ./...
	golangci-lint run ./...
