# Console stage: builds the web console (needs only Docker, no local Node)
FROM node:22-alpine AS web

WORKDIR /web
COPY pkg/admin/web/package.json pkg/admin/web/package-lock.json ./
RUN npm ci
COPY pkg/admin/web/ ./
# The build writes to ../static/dist, which is /static/dist here.
RUN npm run build

# Build stage
FROM golang:1.24-alpine AS builder

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git ca-certificates

# Copy go mod files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Embed the console build in the binary (pkg/admin embeds static/dist)
COPY --from=web /static/dist /app/pkg/admin/static/dist

# Tidy modules
RUN go mod tidy

# Build binary with version info
ARG VERSION=dev
ARG BUILD_TIME=unknown
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags "-s -w -X main.version=${VERSION} -X main.buildTime=${BUILD_TIME} -X github.com/arunsanna/agentmesh/pkg/admin.Version=${VERSION}" \
    -o /agentmesh ./cmd/agentmesh/

# Runtime stage
FROM alpine:3.25

# Install CA certificates for HTTPS
RUN apk add --no-cache ca-certificates

# Create non-root user
RUN addgroup -S agentmesh && adduser -S agentmesh -G agentmesh

# Copy binary
COPY --from=builder /agentmesh /usr/local/bin/agentmesh

# Copy default policies
COPY policies/rego /policies/rego

# Set ownership
RUN chown -R agentmesh:agentmesh /policies

# Use non-root user
USER agentmesh

# Default environment
ENV LISTEN_ADDR=":9090"
ENV UPSTREAM_ADDR="localhost:8080"
ENV POLICY_PATH="/policies/rego"
ENV LOG_LEVEL="info"

# Expose ports
EXPOSE 9090

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:9091/health || exit 1

# Entrypoint
ENTRYPOINT ["/usr/local/bin/agentmesh"]
CMD ["--listen", ":9090", "--policies", "/policies/rego"]
