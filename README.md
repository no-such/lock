# Lock

Minimal, zero-leak Password + optional TOTP 2FA handler module for [Caddy](https://caddyserver.com/) (`http.handlers.lock`).

- **Always requires a password:** accepts Caddy hashes (`caddy hash-password --algorithm argon2id` or `bcrypt`) or a plaintext secret (`12..512` chars).
- **Automatic 2FA:** enabled whenever a second Base32 RFC 6238 TOTP argument is provided.
- **Stateless & zero-leak:** runs `before redir`, needs no volumes, uses a single `__Host-sid` cookie (`30d`), Go 1.25 `CrossOriginProtection`, global brute-force cooldown, and a minimal symbol-only HTML login form directly on the requested URL.
- **Logout:** `POST /__lock/logout` (same-origin) clears `__Host-sid` (`204` for `fetch`, `303 /` for browser nav).

## Caddyfile

```caddyfile
# Behind cloudflared:
{
	servers {
		trusted_proxies static private_ranges
	}
}

http://app.example.com {
	lock {
		password {file./run/secrets/password}
		totp     {file./run/secrets/totp}
		title    Portal
	}
	reverse_proxy app:8000
}

# Direct domain HTTPS (1-line shorthand; omit 2nd arg to disable 2FA):
app.example.com {
	lock $argon2id$v=19$...
	reverse_proxy app:8000
}
```

## Helpers

```bash
# Generate 160-bit Base32 TOTP secret:
openssl rand 20 | base32 | tr -d '='

# Hash a password with Caddy's built-in Argon2id:
docker run --rm -i ghcr.io/no-such/lock:latest caddy hash-password --algorithm argon2id
```

## Build & test

```bash
go vet ./...
go test -race -count=1 ./...
docker build -t lock:local .
```
