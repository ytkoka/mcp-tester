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
| **OAuth metadata** | For SSO and OAuth CC: the discovered or configured `issuer`, authorization endpoint, token endpoint, client ID, and whether Dynamic Client Registration was used |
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
Opens a browser popup for interactive SSO login. No manual Client ID is required if the server supports Dynamic Client Registration.

**Automatic flow:**

```
Connect clicked
  → Discover OAuth metadata from MCP server
      (/.well-known/oauth-authorization-server  or  401 WWW-Authenticate chain)
  → Register client via Dynamic Client Registration (RFC 7591)  ← no Client ID needed
  → Generate PKCE code_verifier / code_challenge
  → Open browser popup → user logs in → redirect to localhost/oauth/callback
  → Exchange code for token
  → Connect to MCP with Bearer token
```

**Advanced Settings** (expand the *▶ Advanced Settings* section) let you override any field manually — useful when the server doesn't support auto-discovery or dynamic registration.

### Custom Header
Adds a single arbitrary header (e.g. `X-API-Key: abc123`) to MCP requests.
