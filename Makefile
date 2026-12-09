.PHONY: all build test smoke-test test-all clean help

# Build variables
BINARY_NAME=agentmesh
MOCK_SERVER=mock_server
GO=go
GOFLAGS=-v
BUILD_DIR=.
POLICY_DIR=./policies/rego

# Version info
VERSION?=0.3.0
BUILD_TIME=$(shell date -u '+%Y-%m-%d_%H:%M:%S')

all: build

# Build AgentMesh binary
build:
	@echo "Building $(BINARY_NAME)..."
	$(GO) build $(GOFLAGS) -ldflags "-X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME)" \
		-o $(BUILD_DIR)/$(BINARY_NAME) cmd/agentmesh/main.go
	@echo "✓ Built $(BINARY_NAME)"

# Build mock server for testing
build-mock:
	@echo "Building mock MCP server..."
	$(GO) build $(GOFLAGS) -o $(BUILD_DIR)/$(MOCK_SERVER) evaluation/scripts/mock_mcp_server.go
	@echo "✓ Built $(MOCK_SERVER)"

# Run unit tests
test:
	@echo "Running unit tests..."
	$(GO) test $(GOFLAGS) ./pkg/...
	@echo "✓ Unit tests passed"

# Run OPA policy tests
test-policies:
	@echo "Running OPA policy tests..."
	opa test $(POLICY_DIR) -v
	@echo "✓ Policy tests passed"

# Run Go smoke tests
test-smoke-go:
	@echo "Running Go smoke tests..."
	$(GO) test $(GOFLAGS) -run . ./test/smoke/
	@echo "✓ Go smoke tests passed"

# Run shell smoke tests
smoke-test: build build-mock
	@echo "Running shell smoke tests..."
	@./evaluation/scripts/smoke_test.sh
	@echo "✓ Shell smoke tests passed"

# Run all tests (unit + policy + smoke)
test-all: test test-policies smoke-test
	@echo ""
	@echo "========================================="
	@echo "All tests passed!"
	@echo "  - Unit tests: ✓"
	@echo "  - Policy tests: ✓"
	@echo "  - Smoke tests: ✓"
	@echo "========================================="

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -f $(BUILD_DIR)/$(BINARY_NAME)
	rm -f $(BUILD_DIR)/$(MOCK_SERVER)
	rm -f /tmp/agentmesh.log
	rm -f /tmp/mock_server.log
	@echo "✓ Cleaned"

# Run linter
lint:
	@echo "Running golangci-lint..."
	golangci-lint run ./...

# Format code
fmt:
	@echo "Formatting code..."
	$(GO) fmt ./...
	@echo "✓ Code formatted"

# Run AgentMesh locally
run: build
	@echo "Starting AgentMesh..."
	./$(BINARY_NAME) \
		-listen :9090 \
		-upstream localhost:8080 \
		-policies $(POLICY_DIR) \
		-log-level debug

# Run mock server
run-mock: build-mock
	@echo "Starting mock MCP server..."
	./$(MOCK_SERVER) 8080

# Quick development cycle: format, build, test
dev: fmt build test
	@echo "✓ Development cycle complete"

# CI/CD target: build + all tests
ci: build test-all
	@echo "✓ CI pipeline complete"

# Help target
help:
	@echo "AgentMesh Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  build          - Build AgentMesh binary"
	@echo "  build-mock     - Build mock MCP server"
	@echo "  test           - Run unit tests"
	@echo "  test-policies  - Run OPA policy tests"
	@echo "  test-smoke-go  - Run Go smoke tests"
	@echo "  smoke-test     - Run shell smoke tests (builds binaries + runs tests)"
	@echo "  test-all       - Run all tests (unit + policy + smoke)"
	@echo "  clean          - Remove build artifacts"
	@echo "  lint           - Run linter"
	@echo "  fmt            - Format code"
	@echo "  run            - Run AgentMesh locally"
	@echo "  run-mock       - Run mock MCP server"
	@echo "  dev            - Quick dev cycle (format + build + test)"
	@echo "  ci             - CI pipeline (build + all tests)"
	@echo "  help           - Show this help"
	@echo ""
	@echo "Examples:"
	@echo "  make build"
	@echo "  make test-all"
	@echo "  make smoke-test"
	@echo "  make ci"
