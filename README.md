# Prism

An HTTP/HTTPS proxy server with per-user traffic logging. Prism authenticates users via HTTP Basic Auth (Proxy-Authorization) and logs each user's traffic to separate JSON Lines files.

## Features

- HTTP and HTTPS (CONNECT) proxy support
- Per-user authentication using bcrypt password hashes
- Separate log files per user (JSON Lines format)
- Configurable via YAML file or environment variables
- Docker support with multi-stage build
- Graceful shutdown handling

## Quick Start

### Using a Config File

1. Generate a password hash:
   ```bash
   go run . hash-password
   ```

2. Create `config.yaml`:
   ```yaml
   server:
     address: ":8080"

   logging:
     directory: "./logs"
     extra_headers:
       - "Accept-Language"
       - "Referer"

   users:
     alice:
       password_hash: "$2a$10$..."  # paste hash from step 1
   ```

3. Start the proxy:
   ```bash
   go run . -config config.yaml
   ```

### Using Environment Variables

```bash
# Generate password hash first
go run . hash-password

# Start with env vars
PRISM_USERS="alice:\$2a\$10\$..." go run .
```

### Using Docker

```bash
# Build the image
docker build -t prism .

# Generate a password hash
docker run --rm -it prism hash-password

# Run with environment variables
docker run -p 8080:8080 \
  -e PRISM_USERS="alice:\$2a\$10\$..." \
  -v ./logs:/data/logs \
  prism
```

Or use Docker Compose:

```bash
# Set PRISM_USERS in your environment or .env file
export PRISM_USERS="alice:\$2a\$10\$..."

docker-compose up -d
```

## Configuration

### Config File (YAML)

```yaml
server:
  address: ":8080"              # Listen address (default: ":8080")

logging:
  directory: "./logs"           # Log directory (default: "/data/logs")
  extra_headers:                # Additional headers to log
    - "Accept-Language"
    - "Referer"

users:
  username:
    password_hash: "$2a$10$..." # bcrypt hash
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `PRISM_ADDRESS` | Listen address | `:8080` |
| `PRISM_LOG_DIR` | Log directory | `/data/logs` |
| `PRISM_EXTRA_HEADERS` | Comma-separated headers to log | (none) |
| `PRISM_USERS` | Users as `user1:hash1,user2:hash2` | (required) |

## Log Format

Logs are written as JSON Lines to `<log_dir>/<username>.jsonl`:

```json
{"timestamp":"2024-01-15T10:30:00Z","method":"GET","host":"example.com","path":"/api/data","user_agent":"curl/8.0"}
{"timestamp":"2024-01-15T10:30:05Z","method":"CONNECT","host":"secure.example.com:443","user_agent":"Mozilla/5.0"}
```

Fields:
- `timestamp` - UTC timestamp (RFC3339)
- `method` - HTTP method (GET, POST, CONNECT, etc.)
- `host` - Target host
- `path` - Request path (HTTP only, not available for CONNECT)
- `user_agent` - User-Agent header
- `headers` - Additional configured headers (if present)

## Using the Proxy

Configure your HTTP client to use the proxy with Basic authentication:

```bash
# curl
curl -x http://alice:password@localhost:8080 http://example.com

# Environment variable
export http_proxy=http://alice:password@localhost:8080
export https_proxy=http://alice:password@localhost:8080
```

## Building

```bash
# Build binary
go build -o prism .

# Run tests
go test ./...
```

## License

MIT
