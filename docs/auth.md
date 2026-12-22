# Authentication

← [Back to README](../README.md)

## Auth Inspector

After a successful connection, an **Auth Inspector** section appears in the sidebar. It shows the full details of the active authentication — useful for troubleshooting auth failures and verifying that credentials are being sent as expected.

### What is displayed

| Section | Content |
|---------|---------|
| **Auth method** | Badge showing the active method (SSO (PKCE) / Bearer Token / OAuth CC / Custom Header / None) |
| **Headers sent** | The exact HTTP headers sent to the MCP server. Bearer / SSO access tokens are partially masked; click **show** to reveal the full value or **copy** to copy it |
| **Access token claims** | If the token is a JWT, decoded claims are shown: `exp` (expiry with time remaining — yellow if < 10 min, red if expired), `iss`, `sub`, `scope`, `aud` |
| **OAuth metadata** | For SSO and OAuth CC: the discovered or configured `issuer`, authorization endpoint, token endpoint, client ID, how the client was registered (CIMD / CIMD with an entered URL / DCR / manual), the `resource` sent, and which of CIMD and DCR the authorization server supports |
| **Access token validity** | For OAuth CC: the token lifetime reported by the authorization server (`expires_in`) |

> **Note:** "Access token" is used throughout Auth Inspector to distinguish OAuth credentials from the AI input tokens counted in the Token Summary card.

### SSO access token caching

After a successful SSO login, the access token is cached in `sessionStorage` keyed by the MCP server URL. On subsequent connections to the same server:

- If the cached token is still valid (with a 60-second buffer before expiry), the OAuth browser popup is **skipped** and the cached token is used directly. The sidebar shows `Using cached access token (expires in Xh Xm)`.
- If the token has expired, the full SSO flow runs again automatically.
- Click **Force re-auth** in the Auth Inspector to clear the cached token and trigger a fresh login regardless of expiry.

The cache is stored in `sessionStorage` under the key `mcp-token-cache`. It is scoped to the current browser tab and is automatically cleared when the tab or window is closed.

## Auth Methods

### None
No authentication headers are added.

### Bearer Token
Adds `Authorization: Bearer <token>` to every MCP request.

### OAuth2 Client Credentials (OAuth CC)
Fetches a token from a token endpoint using the client credentials grant, then uses it as a Bearer token.

| Field | Required |
|-------|----------|
| Token Endpoint URL | ✓ |
| Client ID | ✓ |
| Client Secret | ✓ |
| Scope | optional |

### SSO (OAuth2 Authorization Code + PKCE)
Opens a browser popup for interactive SSO login. No manual Client ID is required if the server supports Client ID Metadata Documents (CIMD) or Dynamic Client Registration (DCR).

**Automatic flow:**

```
Connect clicked
  → Discover OAuth metadata from MCP server
      (401 WWW-Authenticate chain  or  /.well-known/oauth-authorization-server;
       an issuer with a path is looked up as in RFC 8414 and OpenID Connect Discovery)
  → Obtain a client ID  ← no manual Client ID needed
      1. CIMD, if the server advertises client_id_metadata_document_supported
      2. otherwise Dynamic Client Registration (RFC 7591)
  → Generate PKCE code_verifier / code_challenge
  → Add the resource parameter (RFC 8707), if the server publishes resource metadata
  → Open browser popup → user logs in → redirect to localhost/oauth/callback
  → Exchange code for token
  → Connect to MCP with Bearer token
```

**Advanced Settings** (expand the *▶ Advanced Settings* section) let you override any field manually — useful when the server doesn't support auto-discovery, CIMD or dynamic registration.

#### Client ID Metadata Documents (CIMD)

With CIMD the client ID is an HTTPS URL, and the authorization server fetches the client's metadata from it. Which document MCP Tester uses depends on where it runs:

| Where MCP Tester runs | Client ID (document URL) |
|-----------------------|--------------------------|
| `localhost:8080` / `127.0.0.1:8080` | <https://ytkoka.github.io/mcp-tester/oauth/client-metadata.json> ([source](oauth/client-metadata.json)) |
| Public HTTPS (the live demo, a hosted copy) | `https://<its host>/oauth/client-metadata.json`, served by MCP Tester itself |
| `MCP_TESTER_CIMD_URL` set | That URL, in every case |

**Client registration** in Advanced Settings selects the method:

| Setting | Behavior |
|---------|----------|
| **Auto** (default) | CIMD if the server advertises it, otherwise DCR. Also falls back to DCR if the metadata document is unusable; the reason is shown in Auth Inspector |
| **CIMD only** | Fails with the reason if CIMD can't be used |
| **DCR only** | Skips CIMD |

A value in **Client ID** takes precedence over this setting. Entering an HTTPS metadata document URL there uses it as is, without checking it first; Auth Inspector shows it as *CIMD (entered URL)*, and notes it when the server does not advertise CIMD.

Before using its own document, MCP Tester fetches it and checks what an authorization server would reject: HTTP 200 without redirects, at most 5 KB, a `client_id` matching its URL, and the redirect URI listed. A document without `client_name` is still used, with a note in Auth Inspector.

An authorization server can advertise CIMD and still refuse a client ID, for example one outside the domains it trusts. It reports that on its own page, in the login popup. When the server also supports DCR, the login overlay and the error message offer **Retry with DCR**, and Auth Inspector records the retry.

**Other local ports and hosts:** the redirect URI has to be listed in the document, and the published one covers only `localhost:8080` and `127.0.0.1:8080`. For anything else, publish your own copy with your `client_id` URL and `redirect_uris`, and set `MCP_TESTER_CIMD_URL` to its URL. Behind a reverse proxy, the self-served document needs the proxy to pass the original `Host` header and set `X-Forwarded-Proto: https`.

#### Resource indicator (RFC 8707)

When the MCP server publishes Protected Resource Metadata (RFC 9728), MCP Tester sends the `resource` parameter in the authorization and token requests, as the MCP authorization spec (2025-06-18 and later) requires. Its value is the `resource` from that metadata when it covers the MCP server URL, otherwise the MCP server URL itself (lowercase scheme and host, no trailing slash). It is not sent when the server was found only through `/.well-known/oauth-authorization-server` or configured by hand, since some older authorization servers reject it. To leave it out anyway, untick **Send `resource` parameter** in Advanced Settings.

### Custom Header
Adds a single arbitrary header (e.g. `X-API-Key: abc123`) to MCP requests.
