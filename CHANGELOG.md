# Changelog

All notable changes to AgentMesh are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## 0.3.0 - Unreleased

### Added

- Agent registry as data: per-agent tool rules live in a JSON registry file (`--registry`) instead of policy source, and are applied to the running policy engine.
- Admin API and an embedded management console (`--admin`, `--admin-token-file`), off by default. The console is written in TypeScript with shadcn/ui and includes a try-a-tool-call panel backed by `POST /api/evaluate`.
- Caller authentication with SPIFFE mutual TLS on the proxy listener (`--mtls` and related flags). The caller's SPIFFE ID is the identity policy sees. Gateway mode refuses to start without it unless `--insecure-no-mtls` is given.
- `--max-message-size` to cap the size of one JSON-RPC message.
- The standard MCP handshake methods are allowed by policy.

### Changed

- Every MCP message gets a policy decision, in both directions, whatever its method.
- Parsing is strict: messages the parser cannot read unambiguously are refused instead of forwarded.
- Each client connection uses its own upstream connection.
- The mock MCP server moved to `cmd/mock-mcp-server` and the smoke script to `test/smoke`; the smoke script is aligned with policy.
- Documentation rewritten as a product README, community files and a split threat model.

### Fixed

- Docker image build.
- Lint findings; `admin` added to the blocked argument names.

### Removed

- A tracked binary and `.gitmodules`.
- Research material from the repository tree.
