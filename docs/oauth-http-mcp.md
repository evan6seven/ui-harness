# Streamable HTTP MCP with OAuth 2.1 (OIDC Proxy)

`ui-harness mcp` supports Streamable HTTP transport protected by a built-in OAuth 2.1 authorization server that delegates authentication to an upstream OIDC provider (such as Tailscale `tsidp`).

## Features

- **Streamable HTTP MCP** at `/mcp` (`--stateless`, default `true`, suitable for ChatGPT and other cloud MCP clients).
- **Discovery:**
  - RFC 9728 Protected Resource Metadata at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`
  - RFC 8414 Authorization Server Metadata at `/.well-known/oauth-authorization-server` (and `/.well-known/openid-configuration`)
- **Client registration & identification:**
  - RFC 7591 Dynamic Client Registration (`POST /register`) supporting `none`, `client_secret_post`, and `client_secret_basic`
  - Client Identifier Metadata Documents (CIMD) for allowlisted URLs (`--allowed-cimd-url`), supporting both `none` and `private_key_jwt` (`RS256`, `ES256`, `EdDSA`) with SSRF protection and `jti` replay detection
- **OAuth 2.1 security:**
  - PKCE `S256` required on all authorization code flows
  - CSRF-protected HTML consent screen (`/consent`) before redirecting to the upstream OIDC provider
  - Upstream OIDC `id_token` signature verification via JWKS (`RS256`, `ES256`, `EdDSA`), `iss`/`aud`/`exp`/`nonce` validation, and optional `--owner-subject` enforcement
  - Signed HS256 JWT access tokens and rotating refresh tokens persisted (hashed) in `--state-dir`
  - `Host` header allowlist (configured `--public-url` host + loopback) to block DNS rebinding

## Quick Start

1. Register an OIDC client with your upstream provider (e.g., Tailscale `tsidp`) using callback URL `https://<your-host>/auth/callback` and save `{"client_id":"...","client_secret":"..."}` to a `0600` file (e.g. `~/.config/ui-harness/oauth/oidc-client.json`).

2. Run `ui-harness mcp` in HTTP mode:

```sh
ui-harness mcp \
  --http 127.0.0.1:8790 \
  --public-url https://ui-harness-mcp.example.ts.net \
  --oidc-issuer https://idp.example.ts.net \
  --oidc-client-file ~/.config/ui-harness/oauth/oidc-client.json \
  --owner-subject-file ~/.config/ui-harness/oauth/owner-subject \
  --state-dir ~/.config/ui-harness/oauth \
  --allowed-redirect-uri 'https://chatgpt.com/connector_platform_oauth_redirect' \
  --allowed-redirect-uri 'https://chatgpt.com/connector/oauth/*' \
  --allowed-cimd-url 'https://chatgpt.com/oauth/client.json' \
  --allowed-cimd-url 'https://chatgpt.com/oauth/*/client.json'
```

Every flag also reads a matching `UI_HARNESS_*` environment variable (run `ui-harness mcp --help` for the full list).

3. Expose `127.0.0.1:8790` over HTTPS at `--public-url` (for example via a dedicated Tailscale Funnel sidecar), then add `https://<your-host>/mcp` in ChatGPT (OAuth authentication, leaving client ID/secret blank).
