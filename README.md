# Auth Proxy for Terraform Registry

A lightweight, security-hardened authentication proxy designed for providing namespace-level access control to a Terraform registry (or any HTTP upstream).

## Security Features

This proxy has been hardened against common web vulnerabilities:

- **Path Traversal Protection (CWE-22):** All incoming request paths are normalized and cleaned using `path.Clean`. This prevents authorization bypass attempts like `/client1/../client2/secret`.
- **Timing Attack Mitigation (CWE-208):** API key validation uses `crypto/subtle.ConstantTimeCompare`, ensuring that valid tokens cannot be guessed character-by-character via response time measurements.
- **Resource Exhaustion Protection (CWE-400):** Incoming request bodies are strictly limited to 10MB to prevent Denial of Service (DoS) attacks.
- **Robust Header Parsing:** Handles `Authorization: Bearer <token>` case-insensitively and gracefully manages extra whitespace or missing prefixes.
- **Default Deny:** Any path not explicitly matched by a rule or listed in `public_paths` is blocked with a `403 Forbidden` response.

## Getting Started

### Prerequisites
- Docker and Docker Compose

### Running the Test Environment
1. Start the services:
   ```bash
   docker-compose up --build
   ```
2. The proxy will be available at `http://localhost:8080`.

### Testing Authentication

**Access Client 1's Namespace (Success):**
```bash
curl -H "Authorization: Bearer client1-secret-key" http://localhost:8080/test/client1
```

**Access Client 2's Namespace with Client 1's Key (Denied):**
```bash
curl -H "Authorization: Bearer client1-secret-key" http://localhost:8080/test/client2
```

**Path Traversal Bypass Attempt (Blocked):**
```bash
# This will be normalized to /test/client2 and blocked because Client 1 doesn't have access to /test/client2
curl -H "Authorization: Bearer client1-secret-key" http://localhost:8080/test/client1/../client2
```

**Public Path (No Auth Required):**
```bash
curl http://localhost:8080/health
```

## Configuration

The proxy is configured via `config.yaml`. It supports environment variable expansion (e.g., `${MY_SECRET_KEY}`).

```yaml
listen: ":8080"
upstream: "http://your-registry:80"
api_key_header: "Authorization"

rules:
  - path: "/namespace1/**"
    keys:
      - "key-1"
  - path: "/shared/**"
    keys:
      - "key-1"
      - "key-2"

public_paths:
  - "/health"
```
