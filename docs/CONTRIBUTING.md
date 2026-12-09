# Contributing to AgentMesh

Thank you for your interest in contributing to AgentMesh!

## Development Setup

### Prerequisites

- Go 1.24+
- Docker 20.10+
- Make

### Build from Source

```bash
git clone https://github.com/arunsanna/agentmesh
cd agentmesh
make build
```

### Run Tests

```bash
# Unit tests
make test

# Policy tests (OPA)
make test-policies

# Smoke tests (end-to-end)
make smoke-test

# All tests
make test-all
```

## Code Style

- Follow Go standard formatting (`gofmt`)
- Run `go vet ./...` before committing
- Add tests for new functionality
- Keep functions under 50 lines where possible

## Pull Request Process

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Make your changes
4. Run tests (`make test-all`)
5. Commit with descriptive message
6. Push to your fork
7. Open a Pull Request

### Commit Message Format

```
type(scope): description

[optional body]
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`

Example:
```
feat(policy): add LDAP injection detection

Adds new Rego policy for detecting LDAP injection attacks
in MCP tool arguments.
```

## Adding New Policies

1. Create policy file in `policies/rego/`
2. Follow existing naming convention (`attack_type.rego`)
3. Add unit tests in the same file
4. Add test cases to `evaluation/datasets/`
5. Run `make test-policies` to verify

### Policy Template

```rego
package agentmesh.authz

import rego.v1

# Detect [attack type]
detect_attack if {
    input.method == "tools/call"
    some arg_value in object.values(input.params.arguments)
    # Add detection logic
}
```

## Reporting Issues

- Use GitHub Issues
- Include reproduction steps
- Provide relevant logs
- Specify environment (OS, Go version)

## Security Vulnerabilities

See [SECURITY.md](SECURITY.md) for responsible disclosure process.

## License

By contributing, you agree that your contributions will be licensed under the Apache 2.0 License.
