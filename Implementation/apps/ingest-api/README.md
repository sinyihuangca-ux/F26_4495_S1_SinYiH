# ingest-api

Receives captures from edge agents (`../edge-agent`) and drops them into
`<USERS_ROOT>/<user_id>/comp/<computer_id>/pcaps/`, where `pcap-watcher` converts them. Agents are
set up with a User ID and Computer ID in the Windows installer and send both with every upload.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/healthz` | health check (no key needed) |
| GET | `/api/v1/check/{user_id}/{computer_id}` | used by the installer and `pcap-agent check`: confirms the server, key and IDs are accepted |
| PUT | `/api/v1/captures/{user_id}/{computer_id}/{name}.pcap` | raw file bytes as the body → stored as `pcaps/{name}.pcap` |

If `UPLOAD_KEY` is set, both `/api/v1/...` endpoints require the header `X-Upload-Key: <key>`;
otherwise they return 401.

Checks on every request:
- **IDs:** letters, digits, `.`, `_` and `-` only, 1–64 characters, never `.` or `..`. This blocks
  path tricks such as `../`.
- **File name:** the same characters, must end in `.pcap`, `.pcapng` or `.cap`, and must not start
  with a dot.
- **Content:** must be pcap or pcapng (checked by its first bytes).
- **Size:** limited by `MAX_UPLOAD_MB` (default 200). A cut-off upload is rejected.
- **Partial files:** files are written under a hidden temporary name and renamed when complete, so
  `pcap-watcher` never sees half a file.

## Running

`ingest-api` is a service in `../docker-compose.yml`. Optional settings go in
`Implementation/apps/.env`:

```bash
UPLOAD_KEY=<openssl rand -hex 32>    # optional; must match /DUploadKey used to build the installer
INGEST_BIND=0.0.0.0                  # default: other PCs reach it at http://<server-ip>:8080
MAX_UPLOAD_MB=200
```

```bash
docker compose --profile build build
docker compose up -d
curl http://127.0.0.1:8080/healthz
```

If the server has a firewall, open port 8080 (Ubuntu: `sudo ufw allow 8080`). The installer's
server address is then `http://<server-ip>:8080`.

## Security note

This test setup uses plain HTTP and, without `UPLOAD_KEY`, accepts uploads for any User ID from
anyone who can reach port 8080. Keep it on a test network. Before real users, add the HTTPS proxy
below and per-device logins.

## Adding HTTPS later (optional)

Put a reverse proxy with a certificate in front. With [Caddy](https://caddyserver.com) on the
server and a DNS name pointing at it, the whole configuration is:

```text
# /etc/caddy/Caddyfile
pipeline.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy obtains and renews the certificate automatically. The installer's server address is then
`https://pipeline.example.com`.

With a proxy in front, set `INGEST_BIND=127.0.0.1` so port 8080 is only reachable through it.
