# francobase-relay

Public mailbox relay for the FrancoBase core (WantPrompt agent API relay).

## Why this exists

The VM that runs FrancoBase cannot host a Cloudflare Tunnel: the sandbox
egress proxy MITMs TLS and breaks HTTP/2 (and Go ClientHellos), direct egress
to the Cloudflare edge is gateway-blocked, and QUIC/UDP is blocked. So the
tunnel is a mailbox instead:

```
public request -> this service (Render) -> queued job
VM client long-polls /poll -> forwards job to local core (127.0.0.1:8080)
VM client POSTs /result  -> waiting public request is answered
```

Everything on the VM-to-relay leg is plain HTTPS (http/1.1), which the egress
proxy handles fine.

## Service (this repo)

Node stdlib only, no dependencies.

- `GET /health` — health check (Render uses it).
- `GET /` — landing page.
- Any other path — public ingress: queued, answered by the VM client.
- `GET /poll` — VM long-poll for work (requires `x-relay-token`).
- `POST /result` — VM posts a finished result (requires `x-relay-token`).

Env: `PORT` (Render sets it), `RELAY_TOKEN` (shared secret for the VM leg,
set in the Render dashboard — never in the repo). Public leg is open by
design; the core's own auth (relay keys / JWT) gates sensitive actions.

## Deploy (Render free)

1. Create a Web Service from this repo (or let Render detect `render.yaml`).
2. Runtime Node, plan Free, root directory `server`, build `npm install`,
   start `node index.js`, health check `/health`.
3. Set env var `RELAY_TOKEN` to the secret in the VM config
   (`~/workspace/francobase/relay-tunnel/config` on the VM, chmod 600).
4. Note the public URL, e.g. `https://francobase-relay.onrender.com`.

## VM client

`~/workspace/francobase/bin/relay-tunnel-client.js` (Node + curl) runs as a
systemd service on the VM. It polls the relay, forwards jobs to the core at
`127.0.0.1:8080`, and posts results back. Config lives in
`~/workspace/francobase/relay-tunnel/config`:

```
RELAY_URL=https://francobase-relay.onrender.com
RELAY_TOKEN=<secret>
```

## Public URL

`relay.wantprompt.com` is a CNAME to the Render service, with the custom
domain + TLS configured on Render. Public entry to the core relay API is then
e.g. `https://relay.wantprompt.com/functions/relay?action=health`.
