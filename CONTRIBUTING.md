# Contributing to AgentMesh

Thank you for helping with AgentMesh. This page covers how to propose a change.

## Development setup

All building, testing and running happens in containers, so you do not need Go, OPA or Node installed on your machine. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the exact commands (build, vet, tests, lint, policy tests, console build and smoke tests).

The quickest check that your checkout works is the quick start in [docs/QUICKSTART.md](docs/QUICKSTART.md).

## Making a change

1. Fork the repository and create a branch from `main`.
2. Keep the change to one concern. Open one pull request per change.
3. Add or update tests for what you change.
4. Run the checks from [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) before you push.
5. Open a pull request and fill in the template. CI must be green before it is merged.

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/), in the present tense:

```
type(scope): short description
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `ci`.

Example: `feat(policy): add LDAP injection detection`

### Code style

- Go: standard formatting (`gofmt`), `go vet` clean, and the repository's `.golangci.yml` lint rules.
- Console (`pkg/admin/web`): TypeScript; build, typecheck and lint must pass.
- Documentation: Markdown files stay under 500 lines; split long ones into linked files.

## Adding a policy

1. Create `policies/rego/<attack_type>.rego` with `package agentmesh.authz` and `import rego.v1`. Contribute `deny contains msg if { ... }` rules; the decision logic in `main.rego` combines them.
2. Create `policies/rego/<attack_type>_test.rego` with tests: at least one request the policy must deny and one clean request it must allow.
3. Run the OPA tests (see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)) and the Go tests, because some Go tests load the whole policy directory.
4. Describe the policy in [policies/README.md](policies/README.md).

```rego
package agentmesh.authz

import rego.v1

deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    contains(value, "<pattern>")
    msg := "<attack type> detected"
}
```

## Reporting issues

Use GitHub Issues for bugs and feature requests. Include reproduction steps, relevant logs and your environment. Report security problems privately; see [SECURITY.md](SECURITY.md).

## Conduct and licence

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Contributions are licensed under the Apache License 2.0, the same as the project.
