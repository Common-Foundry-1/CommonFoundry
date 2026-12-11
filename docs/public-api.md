# Public mainnet API

Read-only HTTPS endpoints for mining calculators, listing sites, exchanges and
other tools. They are served by the mainnet explorer at
`https://explorer.commonfoundry.ai`, need no key and accept `GET` only. The
`/api/*` endpoints send `Access-Control-Allow-Origin: *`. The `/v1/*`
endpoints reject any query string.

Amounts ending in `_atoms` are exact integers sent as strings; 1 CMFD is
100,000,000 atoms. The matching field without the suffix is the same amount in
CMFD with eight decimal places.

## Mining

`GET /api/mining` — cached for 30 seconds.

```json
{
  "network": "mainnet",
  "height": 85683,
  "tip": "92b1ce4ba3e9830e6c7c672e6598f84a449d7608dbda5333cd8a694e5717bc72",
  "last_block_time": 1796189071,
  "algorithm": "ForgeMatrix-v4 transparent BaseFold",
  "target": "0000c3cbd0aaeaa1bb124cc7c47af7ab8bd0e0dd34c04d7d7e3ae89d03ba832c",
  "difficulty": 85687,
  "network_hashrate": 1428.1166666666666,
  "hashrate_unit": "FW/s",
  "block_time_seconds": 60,
  "next_block_height": 85684,
  "block_reward": "483.69805936",
  "block_reward_atoms": "48369805936",
  "miner_reward": "338.58864156",
  "miner_reward_atoms": "33858864156",
  "definition": "..."
}
```

| Field | Meaning |
| --- | --- |
| `height`, `tip` | Height and ID of the newest accepted block |
| `last_block_time` | That block's timestamp in Unix seconds, or `null` |
| `target` | Target the next block must meet, 64 hex characters |
| `difficulty` | Nonce evaluations a block takes on average at that target: `floor(2^256 / (target + 1))` |
| `network_hashrate` | `difficulty / 60`, in Forge Work per second (FW/s). One FW is one complete nonce evaluation. This is the rate the current difficulty implies, not a measurement of recent blocks |
| `block_time_seconds` | Target block time |
| `block_reward` | Whole subsidy of the next block |
| `miner_reward` | Part of that subsidy paid to the block's miner. The steward and community funds receive 25% and 5% of each block until the tail emission begins at height 2,628,001 |

Transaction fees are burned and are not part of any reward. A miner's expected
income per day at a rate of `r` FW/s is
`r / network_hashrate * 1440 * miner_reward`.

## Supply

| Endpoint | Response |
| --- | --- |
| `GET /api/supply` | JSON: height, total and circulating supply, the fund balances left out of circulating supply, and fees burned |
| `GET /api/supply/total` | Total supply in CMFD as plain text |
| `GET /api/supply/circulating` | Circulating supply in CMFD as plain text |

Cached for 30 seconds. There is no maximum supply: emission ends in a
permanent tail.

## Market price

`GET /api/price` — JSON with the last CMFD/USDT trade on TidoEx. Cached for 60
seconds. Answers `503` when the exchange feed is unavailable.

## Rich list

`GET /api/richlist` — JSON with the largest balances at a stated block. Cached
for 60 seconds.

## Node map

`GET /api/nodes` — JSON with the places where mainnet nodes were seen in the
last 24 hours: node counts by city, how many of them listen for connections and
how many are at the chain tip. It holds no addresses. Cached for 60 seconds.
Answers `503` when the feed is missing or more than 15 minutes old. Places come
from [IP Geolocation by DB-IP](https://db-ip.com).

## Explorer

| Endpoint | Response |
| --- | --- |
| `GET /v1/explorer` | Chain snapshot: height, tip, next target, cumulative work, total supply, mempool size, and the latest blocks and transactions |
| `GET /v1/explorer/block/{height-or-id}` | One block: ID, parent, target, timestamp, nonce, size, coinbase and its transactions |
| `GET /v1/explorer/transaction/{txid}` | One transaction |
| `GET /v1/explorer/address/{key}` | Balance and recent activity of a 64-hex-character address key |

An address response that has more history carries `next_cursor`. To read the
next page, request `/v1/explorer/address/{key}/{tip}.{next_cursor}` with the
current `tip` from `/v1/explorer`. A cursor built on an older tip answers
`409`; read the tip again and retry.

## Errors

| Status | Meaning |
| --- | --- |
| `404` | Unknown path, block or transaction. An address with no history answers `200` with zero balances |
| `405` | Method other than `GET` |
| `409` | Stale address cursor |
| `503` | The node or an upstream feed is unavailable; retry later |
