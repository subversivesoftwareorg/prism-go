# Build stage
FROM golang:1.26-alpine AS builder

WORKDIR /build

# Copy go mod files first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o prism .

# Runtime stage
FROM alpine:3.19

# Install ca-certificates for HTTPS proxying
RUN apk --no-cache add ca-certificates

# Create non-root user
RUN adduser -D -u 1000 prism

# Create log directory
RUN mkdir -p /data/logs && chown prism:prism /data/logs

WORKDIR /app
COPY --from=builder /build/prism .

USER prism

EXPOSE 8080

# Default to env var config; override with -config for file-based config
ENTRYPOINT ["./prism"]
