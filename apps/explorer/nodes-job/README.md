# Node map feed

`cmfd-nodes.py` builds the feed behind the explorer's node map (`/nodes`, `/api/nodes`).

- Every two minutes it reads the relay's own `/v1/status` and takes the peers the relay has completed a session with. Addresses that were only advertised, or that never answered, are ignored.
- It keeps each peer for 24 hours after its last completed session, so a relay restart does not empty the map.
- It looks up each address in the DB-IP City Lite file and writes `nodes.json`: one entry per place with the number of nodes there, how many accept connections, and how many were at the chain tip when last seen.
- `nodes.json` holds places and counts only. Addresses stay in the state file, which only the service user can read.

A node "accepts connections" when the relay connected out to it. A node is "at the tip" when its height was within 5 blocks of the relay's during a session in the last five minutes. The feed is what one relay sees: nodes that never talk to it are missing, and nodes behind one public address count once.

## Configuration

`/etc/cmfd-nodes/nodes.conf` (0640, group `cmfd-nodes`):

```ini
[observer]
name = Singapore relay
address = <this relay's public IP>

# Nodes shown by name on the map.
[labels]
<public IP> = Singapore relay
<public IP> = Seed

# Addresses published at region level only (no city, position rounded to a degree).
[coarse]
<public IP>
```

## Deployment (Singapore, beside the relay)

- `useradd --system --no-create-home --shell /usr/sbin/nologin cmfd-nodes`
- Script: `/opt/cmfd-nodes/cmfd-nodes.py`
- State: `/var/lib/cmfd-nodes/state` (0700) and `/var/lib/cmfd-nodes/public` (0755). Both are owned by the service user.
- Location file: `/var/lib/cmfd-nodes/geo/dbip-city-lite.csv.gz`, the monthly "IP to City Lite" CSV from https://db-ip.com/db/download/ip-to-city-lite (CC BY 4.0; the explorer page carries the credit). Replace it to update; cached lookups refresh as nodes leave the 24-hour window.
- Service: `cmfd-nodes.service`. It reads `http://127.0.0.1:29443/v1/status`.
- nginx: add `nginx-location.conf` to the TLS site, then run `nginx -t && systemctl reload nginx`.

If a status read fails, the last feed stays in place. The Worker stops serving a feed older than 15 minutes.

Tests: `python -m unittest test_cmfd_nodes` (stdlib only, made-up peers).
