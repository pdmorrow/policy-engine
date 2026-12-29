# API Authentication

By default policy-engine runs with no authentication — any client that can
reach the HTTP port can execute GraphQL queries and mutations.  This is
intentional for local development and lab use, where the server typically
listens on `127.0.0.1`.

For production deployments the daemon supports **Bearer token authentication**
controlled by a single environment variable.

## Enabling authentication

Set `POLICY_ENGINE_API_TOKEN` in the daemon's environment. With the Debian packages, put
it in a file that only root can read, and point the service at that file:

```bash
sudo install -d /etc/policy-engine
echo "POLICY_ENGINE_API_TOKEN=$(openssl rand -hex 32)" \
  | sudo install -m 600 /dev/stdin /etc/policy-engine/api-token.env

# Leave out policy-node-agent if the node isn't managed by a controller
for service in policy-engine policy-node-agent; do
  printf '[Service]\nEnvironmentFile=/etc/policy-engine/api-token.env\n' \
    | sudo install -D -m 644 /dev/stdin /etc/systemd/system/$service.service.d/api-token.conf
done
sudo systemctl daemon-reload
sudo systemctl restart policy-engine policy-node-agent
```

(`export` in a shell has no effect on a systemd service.)

When the variable is set the daemon logs:

```
Bearer token authentication enabled
```

When it is absent:

```
Bearer token authentication disabled (POLICY_ENGINE_API_TOKEN not set)
```

## Making authenticated requests

Include the token in every request as an HTTP `Authorization` header:

```
Authorization: Bearer <token>
```

### curl examples

```bash
# GraphQL query
curl -s http://localhost:8080/graphql \
  -H "Authorization: Bearer $POLICY_ENGINE_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ status { version uptime_secs } }"}'

# Prometheus metrics scrape
curl -s http://localhost:8080/metrics \
  -H "Authorization: Bearer $POLICY_ENGINE_API_TOKEN"

# Schema SDL export
curl -s http://localhost:8080/schema.graphql \
  -H "Authorization: Bearer $POLICY_ENGINE_API_TOKEN"
```

### policy-client CLI

Pass the token via the `--token` flag or the `POLICY_ENGINE_API_TOKEN`
environment variable (the client reads it automatically if set):

```bash
policy-client --token "$POLICY_ENGINE_API_TOKEN" status
# or
POLICY_ENGINE_API_TOKEN=... policy-client status
```

Prefer the environment variable: other users on the machine can see command-line
arguments.

### policy-node-agent

The agent reads the same `POLICY_ENGINE_API_TOKEN` variable and sends the token with
every request to its local engine: GraphQL, `/metrics` and the WebSockets. It logs
`Using an API token for the local policy-engine` at startup.

If the agent's token is missing or wrong, the node still shows as online on the
controller, but the engine rejects everything the agent asks for. The agent's log then
shows `401 Unauthorized`.

### GraphQL Playground

The playground (`/playground`) requires auth when a token is configured.  Open
the playground in a browser and add the header in the **HTTP HEADERS** panel:

```json
{
  "Authorization": "Bearer <your-token>"
}
```

## Web UI

The web UI's static files (`/`, `/index.html`, `/assets/*`, and any SPA route)
are always served without a token — the browser has to load the UI before it
can ask you for one. They hold no data. When the engine answers a GraphQL
request with 401, the UI shows a token prompt. It checks the token you enter,
keeps it in the browser's `localStorage`, and sends it as
`Authorization: Bearer` on GraphQL requests and as `?token=` on WebSocket URLs.

## WebSockets

Browsers cannot set headers on a WebSocket upgrade, so `/ws/*` endpoints also
accept the token as a query parameter:

```
ws://localhost:8080/ws/events?token=<token>
```

An `Authorization: Bearer` header works too. The query form is accepted on
`/ws/*` only. Query strings are more likely to be logged than headers (proxy
access logs, for example), so check your proxy's logging before relying on it.

## CORS

CORS runs before authentication. Preflight (`OPTIONS`) requests are answered
without a token, and 401 responses carry CORS headers, so a browser on another
origin sees the 401 rather than an opaque CORS failure.

## Public endpoints

The `/health` endpoint is always accessible without a token, regardless of
configuration.  This allows load-balancer health checks to work without
embedding a secret. The web UI's static files are public too (see above).

Every API route requires a valid token when auth is configured: `/graphql`,
`/playground`, `/schema.graphql`, `/metrics`, and `/ws/*`. A request needs a
token if its path matches a registered route, so any route added later is
protected by default.

## Token management

The daemon does not manage token lifecycle — rotation is done by restarting the
service with a new value of `POLICY_ENGINE_API_TOKEN`. Restart `policy-node-agent`
too, as it reads the token only at startup. For secrets management
in production, the recommended approach is to store the token in a secrets
manager (e.g. HashiCorp Vault, AWS Secrets Manager) and inject it into the
systemd units of both services via a drop-in override:

```ini
# /etc/systemd/system/policy-engine.service.d/auth.conf
# /etc/systemd/system/policy-node-agent.service.d/auth.conf
[Service]
EnvironmentFile=/run/secrets/policy-engine
```

Where `/run/secrets/policy-engine` contains:

```
POLICY_ENGINE_API_TOKEN=<token>
```

Then restrict permissions:

```bash
chmod 600 /run/secrets/policy-engine
chown root:root /run/secrets/policy-engine
```

## Security notes

- Token comparison is constant-time: the presented and configured tokens are
  both hashed with SHA-256 and the digests compared with a timing-safe
  equality, so neither the token's contents nor its length leak through
  response timing. Tokens should still be long (≥ 32 random bytes / 64 hex
  characters).
- If `POLICY_ENGINE_API_TOKEN` is set but empty, the daemon fails closed: it
  logs a warning and rejects every authenticated request (an empty
  `Authorization: Bearer ` header does not match).
- The daemon does not support multiple tokens, roles, or per-client
  authorisation.  All authenticated clients have full read/write access.
- The daemon supports native TLS — see [tls.md](tls.md).  A reverse proxy
  (nginx, Caddy, HAProxy) is still a valid option but is no longer required.
- The Bearer token is visible in server logs if your proxy logs full request
  headers.  Ensure proxy log sanitisation is in place.
