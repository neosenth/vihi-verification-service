# Build stage
FROM golang:1.25.6-alpine3.23 AS builder

# Install git and ca-certificates (needed for fetching dependencies)
RUN apk add --no-cache git ca-certificates tzdata

# Set working directory
WORKDIR /app

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies
ENV GOPRIVATE=github.com/neosenth/* GONOSUMDB=github.com/neosenth/*
# The gen-go module path is github.com/neosenth/vihi-gen-go, but the canonical
# repo is neosenth/pivot-vihi-gen-go (the un-prefixed repo is a stale duplicate).
# Rewrite the fetch URL here so the build does not depend on host git config.
RUN git config --global \
      url."https://github.com/neosenth/pivot-vihi-gen-go".insteadOf \
      "https://github.com/neosenth/vihi-gen-go"
# Private modules auth via BuildKit secret (never baked into layers)
RUN --mount=type=secret,id=netrc,target=/root/.netrc go mod download

# Copy source code
COPY . .

# Build the application
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /app/bin/vihi-verification-service ./cmd/server

# Migrate stage - get golang-migrate binary
FROM migrate/migrate:v4.19.1 AS migrate

# Final stage
FROM alpine:3.23

# Install ca-certificates for HTTPS requests
RUN apk --no-cache add ca-certificates tzdata

# Create non-root user
RUN addgroup -g 1001 -S vihi && \
    adduser -u 1001 -S vihi -G vihi

# Set working directory
WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/bin/vihi-verification-service .

# Copy migrations (for running migrations)
COPY --from=builder /app/migrations ./migrations

# Copy migrate binary for init container usage
COPY --from=migrate /usr/local/bin/migrate /usr/local/bin/migrate

# Change ownership to non-root user
RUN chown -R vihi:vihi /app

# Switch to non-root user
USER vihi

# Expose port
EXPOSE 8022

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8022/health || exit 1

# Run the application
ENTRYPOINT ["./vihi-verification-service"]
