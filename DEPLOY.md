# Running Parro MCP as a remote server

Locally `parro_mcp.py` is a stdio server. Remotely it runs as
`parro_mcp.py serve`: streamable HTTP on `127.0.0.1:8000`, **one Parro login per
person**. In front of it sits [mcp-auth-proxy](https://github.com/sigbit/mcp-auth-proxy);
`start.sh` runs both. The proxy does two jobs:

1. **Identity.** People log in with Google. The proxy validates each call's
   token and passes the caller's e-mail address (the JWT subject) to Python in
   `X-Parro-User`, after deleting any `X-Parro-User` the client sent itself.
   Python keeps a token file per address under `/data/users/`, so everyone sees
   only their own children. The header is trusted blindly, which is safe only
   because Python listens on loopback - keep it there.
2. **Authorization.** It is an OAuth 2.1 authorization server *and* resource
   server: it publishes `/.well-known/oauth-protected-resource` and
   `/.well-known/oauth-authorization-server`, supports PKCE (S256) and dynamic
   client registration, and rejects unauthenticated calls to `/mcp` with a 401.
   Claude registers itself, sends you through a login page, and gets a token.

Without that second part the endpoint would be an open door to your children's
school information for anyone who guesses the hostname.

## Deploying on Dokploy

Create an **Application**, provider **GitHub**, this repository. Two build types
work; pick one:

| Build type | Container port | Notes |
| --- | --- | --- |
| **Nixpacks** (`nixpacks.toml`) | `8080` | No Dockerfile involved. Read the comments in `nixpacks.toml` before changing it - the Python venv and the libstdc++ path are both easy to break silently. |
| **Dockerfile** | `80` | Shorter and less magic. |

Both produce the same thing: mcp-auth-proxy in front of `parro_mcp.py`. If you
edit one, keep the other in step.

**Domain** - add the hostname (e.g. `parro.example.com`), the container port
from the table above, HTTPS on with Let's Encrypt. Traefik terminates TLS; the
container itself serves plain HTTP and must not try to get its own certificate,
hence `NO_AUTO_TLS` below.

**Volume** - mount a volume at `/data`. Skip this and every redeploy throws away
both the OAuth state (all clients must reconnect) and the Parro tokens (you must
log in to Parro again).

**Environment**

| Variable | Value | Why |
| --- | --- | --- |
| `EXTERNAL_URL` | `https://parro.example.com` | Goes into the OAuth metadata; must match the real hostname exactly or the flow breaks. |
| `NO_AUTO_TLS` | `true` | Traefik already handles TLS. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | from Google Cloud | OAuth client of type *Web application*, redirect URI `https://parro.example.com/.auth/google/callback`, scopes `openid email profile`. |
| `GOOGLE_ALLOWED_USERS` | `a@gmail.com,b@gmail.com` | Who may connect. Python reads the same list and refuses everyone else, including tokens issued before the list changed. Leave it empty and set `PARRO_ALLOWED_USERS=*` to let in whoever gets past Google - with the Google app in *Testing* mode, that is its list of test users, managed in Google Cloud Console. |
| `PARRO_CLIENT_ID` / `PARRO_REDIRECT_URI` | `wfK7SFH8gojFJpREk5bx` / `parro://oauth2` | The app client: 60-day logins. See below. |
| `PARRO_LOGIN_PAGE_URL` | `https://parro.example.com/parro-login` | Where people enter their Parro login once. Needs its own domain entry (port 8081). |
| `PARRO_OWNER` | your Google address | The one person allowed to use `PARRO_USERNAME` / `PARRO_PASSWORD_FILE` and `/data/parro-tokens.json`. |
| `TRUSTED_PROXIES` | Traefik's subnet | So the proxy sees the real client IP and scheme instead of Traefik's. |

Do **not** set `PASSWORD` / `PASSWORD_HASH`: a shared password gives everyone
the same identity (`password_user`). To add a colleague, append their address to
`GOOGLE_ALLOWED_USERS` and redeploy. Every command-line flag of mcp-auth-proxy
has an environment variable: uppercase, dashes to underscores.

## Connecting Claude

Add a custom connector pointing at `https://parro.example.com/mcp`. Claude
discovers the metadata, registers itself, and opens the login page. After that
the 16 Parro tools appear.

## Logging in to Parro itself

Two separate logins live here: one into *this server* (above), and one into
*Parro* (below).

The container ships no Parro credentials. **Which Parro client the server
poses as decides how long a login lasts**, measured 2026-12-01:

| Client | `PARRO_CLIENT_ID` / `PARRO_REDIRECT_URI` | Refresh token |
| --- | --- | --- |
| web (talk.parro.com), the default | `MQygAaSBUcAgPU2WInKt` / `https://talk.parro.com/oauth2` | 8 hours from login, refreshing does not extend it |
| app | `wfK7SFH8gojFJpREk5bx` / `parro://oauth2` | 60 days, a new one on every refresh |

So run the server as the app client, and set `PARRO_LOGIN_PAGE_URL` (e.g.
`https://parro.example.com/parro-login`). In Dokploy, add a second domain entry
for the same host with path `/parro-login` and container port `8081`: that path
goes straight to Python's login page, past the OAuth proxy.

Everyone except the owner then calls `parro_login_url`, which returns a one-time
link (15 minutes, two attempts) to that page. They type their Parro e-mail and
password there once; the server logs in, keeps the tokens in
`/data/users/<hash>.json` and forgets the password. A background thread renews
every login daily, so it never lapses. (The app client redirects to
`parro://`, which a desktop browser cannot show - that is why the
copy-the-address flow of `parro_login_finish` only works with the web client.)

For unattended login of the owner, set `PARRO_USERNAME` and point
`PARRO_PASSWORD_FILE` at a file on the `/data` volume holding the password.
Note the IdP locks the account after a few failed attempts, so a typo there is
costly - and Dokploy will hand you one for free if you use `PARRO_PASSWORD`
instead: it strips everything from a `#` onwards, quoted or not, so a password
containing one arrives truncated and every login attempt burns a try. The file
keeps the password out of Dokploy's database and out of the image layers too.

Check what actually arrived before trusting it:

```bash
docker exec <container> /opt/venv/bin/python -c \
  "import os,hashlib; p=open(os.environ['PARRO_PASSWORD_FILE']).read().strip(); \
   print(len(p), hashlib.sha256(p.encode()).hexdigest()[:16])"
```

## Notes

- The base image is pinned to `:latest`. Pin a release tag if you want
  reproducible builds.
- The 401 from `/mcp` does not carry the `WWW-Authenticate: Bearer
  resource_metadata=...` header the MCP spec asks for. Claude discovers the
  metadata through the well-known path anyway, but a stricter client might not.
