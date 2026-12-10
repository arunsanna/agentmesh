# Development

Every check in this project runs in a container. You need Docker with the
compose plugin and nothing else: no Go, Node, OPA or linter on your machine.

Run each command from the repository root. They mount the working tree into a
throwaway container, so they check exactly the files you have on disk.

## Go: build, vet and race tests

```bash
docker run --rm -v "$PWD":/src -w /src -e GOFLAGS=-buildvcs=false \
  golang:1.24 sh -c 'go build ./... && go vet ./... && go test -race -count=1 ./...'
```

The tests take a few minutes. To run one package, replace the last command, for
example `go test -race -count=1 ./pkg/policy/...`.

## Lint

```bash
docker run --rm -v "$PWD":/src -w /src -e GOFLAGS=-buildvcs=false \
  golangci/golangci-lint:v2.16.0 golangci-lint run
```

The configuration is `.golangci.yml`. A clean run prints `0 issues.`

## Policy tests

```bash
docker run --rm -v "$PWD":/src:ro openpolicyagent/opa:1.11.0 test /src/policies/rego
```

Add `-v` after `test` to list each test.

## Console: install, build, typecheck and lint

```bash
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/pkg/admin":/admin -w /admin/web node:22 \
  sh -c 'npm ci && npm run build && npm run typecheck && npm run lint'
```

The console sources are in `pkg/admin/web`. The build writes to
`pkg/admin/static/dist`, which is why the mount is `pkg/admin` and not
`pkg/admin/web`. It also creates `pkg/admin/web/node_modules` in your tree; both
paths are ignored by git.

## Images

```bash
docker build -f docker/Dockerfile -t agentmesh:dev .
docker build -f docker/Dockerfile.mock -t agentmesh-mock:dev .
```

The first image builds the console and the proxy; the second builds the mock tool
server used by the quick start and the smoke tests. Both build from the
repository root.

## Smoke test

```bash
docker run --rm -e GOFLAGS=-buildvcs=false -v "$PWD":/src:ro golang:1.24 sh -c \
  'apt-get update -qq >/dev/null && apt-get install -y -qq netcat-openbsd curl >/dev/null \
   && cp -r /src /tmp/w && cd /tmp/w && make smoke-test'
```

This is `make smoke-test`: it builds the proxy and the mock server, starts them
and runs `test/smoke/smoke_test.sh`. The copy to `/tmp/w` keeps the build
output out of your tree. See [SMOKE_TESTS.md](SMOKE_TESTS.md) for what the
checks cover.

## Quick start stack

The quick start in [QUICKSTART.md](QUICKSTART.md) is also the end-to-end check
of the images. With a unique project name and a clean teardown:

```bash
docker compose -p amdev -f docker/docker-compose.yaml up --build -d --wait
docker compose -p amdev -f docker/docker-compose.yaml run --rm demo
docker compose -p amdev -f docker/docker-compose.yaml down -v
```

The demo exits non-zero if either verdict is not the documented one.

## Continuous integration

`.github/workflows/ci.yml` runs the same checks on every pull request and push
to `main`: Go tests, lint, console, build, image build, secret scanning, policy
tests, the smoke test and the quick start.
