# Mainnet pool protocol (version 2)

This page specifies the miner-to-pool protocol spoken by the Common Foundry
mainnet pool (`cmfd-node pool-serve`) and the official miner (`cmfd-miner
pool`). It is a Common Foundry protocol, not Bitcoin Stratum. The reference
implementation is `crates/cmfd-node/src/pool.rs` at the release tags; this
page matches releases v1.0.21 through v1.0.24, which use identical messages.

## Pool URL

```text
cmfd+tls://NUMERIC_IP:PORT?pin=64_HEX
```

- `NUMERIC_IP` is an IPv4 address or a bracketed IPv6 address. The official
  miner rejects host names.
- The mainnet default pool port is `29445`. Operators may use another port.
- `pin` is the lowercase hex SHA-256 of the pool's exact leaf-certificate DER
  bytes.

## Transport

- TCP, then TLS 1.3 only. The client sends no client certificate and no SNI
  host name.
- The client accepts the server only if SHA-256 of the leaf certificate DER
  equals the pin, byte for byte. There is no CA chain, expiry or host-name
  check. The TLS 1.3 handshake signature is still verified against the pinned
  certificate's key.
- `cmfd-node pool-certificate` generates a self-signed ECDSA P-256
  (`ecdsa_secp256r1_sha256`) certificate. Pools should use ECDSA P-256 so that
  miners built on any TLS stack, including Windows SChannel, can connect.
  Replacing a pool's certificate changes its pin, so every miner must be given
  the new URL.

## Framing

Every message in both directions is one frame:

```text
u32 big-endian body length | body
```

- The body is one UTF-8 JSON object. Its length must be 1 to 16,384 bytes.
  A frame outside that range closes the connection.
- Every object has a `"type"` field naming the message.
- Unknown fields and unknown message types are rejected, and the connection is
  closed. Do not add fields to v2 messages.

### Encoding rules

| Rust type | JSON form |
| --- | --- |
| `[u8; 32]` (IDs, keys, targets, nonces) | array of 32 integers, each 0 to 255 |
| `Vec<u8>` (`payout_signature`) | array of integers, each 0 to 255 |
| `u64` (`nonce`, `height`, counters) | JSON integer |
| `u16` | JSON integer |

A `u64` nonce can exceed 2^53. JavaScript and other parsers that read JSON
numbers as doubles lose precision; parse and emit these values as 64-bit
integers.

Targets and digests compare as 256-bit big-endian integers, which is the same
as comparing the 32 bytes lexicographically. A digest meets a target when
`digest <= target`.

## Session flow

```text
client                                   server
  | ---- TCP + TLS 1.3 (pinned) ------------> |
  | <--------------------- auth_challenge --- |
  | --- hello ------------------------------> |   within 5 s of connecting
  | <-------------------------- hello_ack --- |
  | <-------------------------------- job --- |
  | --- submit_share -----------------------> |
  | <-------------- job (only if changed) --- |
  | <----------------------- share_result --- |
  | --- work_progress (optional) -----------> |
  | <-------------------- job (new tip) ----- |   pushed at any time
```

1. The server sends `auth_challenge` immediately after TLS completes.
2. The client checks `protocol_version`, `network_id` and
   `consensus_fingerprint`, then sends `hello`. The server must receive it
   within 5 seconds of accepting the TCP connection; the TLS handshake counts
   toward that time.
3. The server answers `hello_ack` and then the current `job`.
4. The client searches the job and sends `submit_share` for each nonce whose
   digest meets `share_target`. The server answers every submission with one
   `share_result`. If the job changed, the new `job` frame is sent before that
   `share_result`.
5. The server also pushes a new `job` as soon as the chain tip changes. Stop
   searching the old job when it arrives; shares for it return `stale_job`.

A second `hello` closes the session with `unexpected_hello`. Any other first
message closes it with `hello_required`.

## Messages

### `auth_challenge` (server to client)

| Field | Type | Meaning |
| --- | --- | --- |
| `protocol_version` | u16 | `2` |
| `network_id` | [u8; 32] | Mainnet: `88296bc39c10e8bc1dd4818d4d42412fe5f08210651110377f495da299812f62` |
| `consensus_fingerprint` | [u8; 32] | Rules the pool's current job is built under |
| `nonce` | [u8; 32] | Fresh random challenge for this connection |

The mainnet consensus fingerprint since block 67,535 is
`9009948f6eab38b5b3dcee13eda9f6ef03e0db863c435cb97c1d4c3e124eb360`. Before
that height it was
`e9d81f15c580031302656609eb24fa8351efe0a34135ad894c793f3dd9044079`. A client
should accept only fingerprints it knows and echo the received value in
`hello`. If the pool's rules change during a session, the
server closes the connection and the client reconnects.

### `hello` (client to server)

| Field | Type | Meaning |
| --- | --- | --- |
| `protocol_version` | u16 | `2` |
| `network_id` | [u8; 32] | Must equal the challenge value |
| `consensus_fingerprint` | [u8; 32] | Must equal the challenge value |
| `worker` | string | 1 to 32 bytes of `A-Z a-z 0-9 . _ -` |
| `payout` | [u8; 32] | x-only secp256k1 public key that a `cmfd1...` address encodes |
| `payout_signature` | byte array | 64-byte signature, or empty |

**Address-only hello.** An empty `payout_signature` identifies the payout key
without proving possession of it. Mainnet pools started with
`--allow-address-only-payouts` (the packaged mainnet service passes it) accept
it. The official standalone miner sends this form.

**Signed hello.** A 64-byte BIP340 Schnorr signature proves control of the
payout key for this session:

```text
digest = BLAKE3-derive-key("CMFD/POOL/PAYOUT-AUTH/V1",
           u16_le(2) || network_id || consensus_fingerprint || challenge_nonce
           || u64_le(len(worker)) || worker_bytes || payout)
payout_signature = BIP340-Sign(payout_secret_key,
                     message = SHA-256(digest), aux_rand = 32 zero bytes)
```

The server verifies the BIP340 signature over `SHA-256(digest)`. Any valid
BIP340 signature verifies; the zero `aux_rand` is only what the reference
signer uses.

Server checks, in order, and the error each one sends before closing:

| Check | Error `code` |
| --- | --- |
| `protocol_version == 2` | `protocol_mismatch` |
| `network_id` matches | `network_mismatch` |
| `consensus_fingerprint` matches | `fingerprint_mismatch` |
| `worker` is valid | connection closed without an error frame |
| `payout` is a valid x-only key | `payout_authentication_failed` |
| signature valid, or empty and address-only allowed | `payout_authentication_failed` |

### `hello_ack` (server to client)

| Field | Type | Meaning |
| --- | --- | --- |
| `protocol_version` | u16 | `2` |
| `network_id` | [u8; 32] | Same as the challenge |
| `consensus_fingerprint` | [u8; 32] | Same as the challenge |
| `session_id` | u64 | Session number; a reconnecting worker with the same payout may get its old one back |
| `accounting_semantics` | string | Human-readable description of the pool's accounting |
| `persistence` | string | Human-readable description of the pool's ledger storage |

### `job` (server to client)

```json
{"type":"job","job":{"job_id":[...32],"challenge":{...},"share_target":[...32]}}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `job.job_id` | [u8; 32] | Server-issued job ID, shared by all sessions |
| `job.challenge.network_id` | [u8; 32] | Network ID |
| `job.challenge.previous_block` | [u8; 32] | Parent block ID |
| `job.challenge.transaction_root` | [u8; 32] | Committed transaction root |
| `job.challenge.height` | u64 | Block height being mined |
| `job.challenge.timestamp` | u64 | Block timestamp, Unix seconds |
| `job.challenge.target` | [u8; 32] | Chain target |
| `job.share_target` | [u8; 32] | Share target, always easier than or equal to the chain target |

The reference pool can publish a replacement job while a share is waiting for
verification or being verified. On a tip change it removes queued checks for
the retired job. Running checks still finish and go through the usual parent
and credit checks. A client can therefore receive a new `job` before the
`share_result` for an earlier submission.

The miner evaluates the ForgeMatrix work relation for `challenge` and a
candidate nonce, exactly as for solo mining, and obtains a 32-byte work
digest. The work relation is defined by the consensus specification and the
reference miner, not by this protocol.

**Nonce origin.** All sessions mine the same `job_id`, and a nonce already
credited on a job by any session is rejected as `duplicate_share`. To avoid
overlap, start each session's search at:

```text
origin = u64_le(BLAKE3-derive-key("CMFD/DEVNET-POOL/NONCE-ORIGIN/V1",
                  job_id || u64_le(session_id))[0..8])
```

The reference miner uses this origin on the first search for a challenge.
It keeps the next nonce for the eight most recent challenges in memory.
If the same challenge returns after a disconnect or under another job ID,
the miner resumes there to avoid repeating completed work. A partial GPU
batch advances no nonces. The server does not enforce the choice of origin.

### `submit_share` (client to server)

| Field | Type | Meaning |
| --- | --- | --- |
| `job_id` | [u8; 32] | Job the nonce was found for |
| `nonce` | u64 | Nonce whose digest meets `share_target` |

The submission carries no digest or proof. The server recomputes the work
digest itself, compares it with `share_target`, and separately with the chain
target. A digest that also meets the chain target becomes a block, which the
pool proves and submits through ordinary node validation.

### `work_progress` (client to server, optional)

| Field | Type | Meaning |
| --- | --- | --- |
| `completed_work` | u64 | Cumulative nonces evaluated in this session |
| `search_micros` | u64 | Cumulative search time in microseconds |

The pool uses progress only for the dashboard hashrate. It sends no
acknowledgment. It may push a replacement job when it receives progress.

### `share_result` (server to client)

| Field | Type | Meaning |
| --- | --- | --- |
| `result.job_id` | [u8; 32] | Echo of the submission |
| `result.nonce` | u64 | Echo of the submission |
| `result.accepted` | bool | Share was credited |
| `result.block_accepted` | bool | Share also produced an accepted block |
| `result.code` | string | Outcome, see below |
| `result.session` | object | Session totals: `session_id`, `connected`, `worker`, `payout` (hex string), `accepted_shares`, `rejected_shares`, `pool_blocks`, `credited_devnet_atoms` |

`credited_devnet_atoms` keeps its historical name; on mainnet it counts credit
in atoms (1 CMFD = 100,000,000 atoms).

| `code` | `accepted` | Retry? | Meaning |
| --- | --- | --- | --- |
| `share_accepted` | true | | Share credited |
| `block_accepted` | true | | Share credited and its block accepted |
| `stale_job` | false | no | Job is no longer current |
| `low_difficulty_share` | false | no | Digest does not meet `share_target` |
| `duplicate_share` | false | no | Nonce already credited on this job |
| `job_share_limit` | false | no | Job reached 65,536 credited shares |
| `invalid_chain_proof` | false | no | Block-level proof failed |
| `share_rate_limited` | false | yes | Per-session rate limit hit |
| `share_verifier_busy` | false | yes | Share-check queue full or wait exceeded |
| `verifier_busy` | false | yes | Node block verifier busy |

On a retryable reply the reference miner waits at least 250 ms and retries
only while the job is current. It checks for replacement jobs while waiting.
A rate limit applies to the whole connection. A busy verifier gets one
ordinary retry at a time. Another busy reply restarts the wait for all
ordinary retries on that job. The miner matches receipts by job ID and
nonce even after a job change and tracks outstanding submissions separately
from unsent hits.

### `error` (server to client)

| Field | Type | Meaning |
| --- | --- | --- |
| `code` | string | `protocol_mismatch`, `network_mismatch`, `fingerprint_mismatch`, `payout_authentication_failed`, `hello_required`, `unexpected_hello` or `message_count_limit` |
| `message` | string | Human-readable text |

The server closes the connection after sending `error`.

## Difficulty

Version 2 has no difficulty negotiation. The share target is one pool-wide
setting (`--share-leading-zero-bits`, 0 to 7, default 7) and the client
cannot request another one. The pool weights each accepted share by the work
its share target represents, so a later protocol version can add
per-connection difficulty without changing PPLNS accounting.

## Server limits

Defaults for release v1.0.24. Operators can change the configurable ones.

| Limit | Default | Configurable |
| --- | --- | --- |
| Frame size | 16,384 bytes | no |
| Time to send `hello` | 5 s from connection accept | no |
| Messages per session | 1,000,000, then `message_count_limit` | no |
| Share submissions | burst of 8, then 1 per 250 ms | no |
| Credited nonces per job | 65,536 | no |
| Connections | 256 | `--pool-max-connections`, up to 4,096 |
| Connections per source IP | 64 | `--pool-max-connections-per-source`, up to 256 |
| Concurrent share checks | 1 | `--pool-max-concurrent-share-verifications`, up to 8 |
| Queued share checks | 8, each waiting up to 5 s | `--pool-max-queued-share-verifications`, up to 64 |
| Source backoff | 4 protocol or authentication failures in 60 s block the source IP for 60 s | no |

A connection over the total limit, over the per-source limit, or from a
source in backoff is closed at TCP level with no TLS handshake and no `error`
frame. Reconnect with a delay.

Pools with several GPUs can run one share-check worker per GPU
(`--production-v4-pool-replay-gpu`, repeatable).

## Versioning

`protocol_version` is `2`. Because unknown fields and message types are
rejected, any change to a message, field or meaning requires a new version
number. A server that adds a version should keep accepting version 2 so that
existing miners keep working.

## Test vectors

Generated by serializing the reference implementation's message types. Each
frame is the 4-byte length prefix followed by the JSON body shown. Inputs:

| Input | Value |
| --- | --- |
| payout secret key | 32 bytes of `0x11` |
| payout (x-only public key) | `4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa` |
| challenge nonce | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| worker | `rig01` |
| network ID, fingerprint | mainnet values above |

Payout authentication:

| Value | Hex |
| --- | --- |
| BLAKE3 digest | `124ef9614732af56db25d7981dff5452c94a65bb57a2f84822e2e2a5fd9da349` |
| SHA-256(digest), the BIP340 message | `8fac50d77736a2ecaa1791f6db281b26038af6da226d7ac90a8296ba7cd07483` |
| signature (aux_rand zero) | `aa701c3e7527572508d2928913197c768394bb980b0f851b38e9d6c9ab8c6a6afe6068beb3b0fcf1451f333fc6077a82795d3ec09be60d3a8bac6556d27f6f54` |

Nonce origin for job ID `a1a2...c0` (bytes 0xa1 through 0xc0) and session 7:
`14717289378212294996`.

`auth_challenge`, length prefix `00000199`:

```json
{"type":"auth_challenge","protocol_version":2,"network_id":[136,41,107,195,156,16,232,188,29,212,129,141,77,66,65,47,229,240,130,16,101,17,16,55,127,73,93,162,153,129,47,98],"consensus_fingerprint":[144,9,148,143,110,171,56,181,179,220,238,19,237,169,246,239,3,224,219,134,60,67,92,185,124,29,76,62,18,78,179,96],"nonce":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31]}
```

Signed `hello`, length prefix `000002b8`:

```json
{"type":"hello","protocol_version":2,"network_id":[136,41,107,195,156,16,232,188,29,212,129,141,77,66,65,47,229,240,130,16,101,17,16,55,127,73,93,162,153,129,47,98],"consensus_fingerprint":[144,9,148,143,110,171,56,181,179,220,238,19,237,169,246,239,3,224,219,134,60,67,92,185,124,29,76,62,18,78,179,96],"worker":"rig01","payout":[79,53,91,220,183,204,10,247,40,239,60,206,185,97,93,144,104,75,181,178,202,95,133,154,176,240,183,4,7,88,113,170],"payout_signature":[170,112,28,62,117,39,87,37,8,210,146,137,19,25,124,118,131,148,187,152,11,15,133,27,56,233,214,201,171,140,106,106,254,96,104,190,179,176,252,241,69,31,51,63,198,7,122,130,121,93,62,192,155,230,13,58,139,172,101,86,210,127,111,84]}
```

Address-only `hello`, length prefix `000001d3`:

```json
{"type":"hello","protocol_version":2,"network_id":[136,41,107,195,156,16,232,188,29,212,129,141,77,66,65,47,229,240,130,16,101,17,16,55,127,73,93,162,153,129,47,98],"consensus_fingerprint":[144,9,148,143,110,171,56,181,179,220,238,19,237,169,246,239,3,224,219,134,60,67,92,185,124,29,76,62,18,78,179,96],"worker":"rig01","payout":[79,53,91,220,183,204,10,247,40,239,60,206,185,97,93,144,104,75,181,178,202,95,133,154,176,240,183,4,7,88,113,170],"payout_signature":[]}
```

`hello_ack`, length prefix `00000231`:

```json
{"type":"hello_ack","protocol_version":2,"network_id":[136,41,107,195,156,16,232,188,29,212,129,141,77,66,65,47,229,240,130,16,101,17,16,55,127,73,93,162,153,129,47,98],"consensus_fingerprint":[144,9,148,143,110,171,56,181,179,220,238,19,237,169,246,239,3,224,219,134,60,67,92,185,124,29,76,62,18,78,179,96],"session_id":7,"accounting_semantics":"durable PPLNS accounting; each mature pool block is distributed over its discovery-time rolling share window after the disclosed operator fee","persistence":"durable two-slot ledger; network-bound and checksummed"}
```

`job` with the default seven-bit share target, length prefix `0000036b`:

```json
{"type":"job","job":{"job_id":[161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192],"challenge":{"network_id":[136,41,107,195,156,16,232,188,29,212,129,141,77,66,65,47,229,240,130,16,101,17,16,55,127,73,93,162,153,129,47,98],"previous_block":[67,39,95,214,46,60,14,130,195,100,111,27,144,88,64,198,142,112,34,206,192,65,26,18,15,35,35,96,176,83,15,177],"transaction_root":[196,65,79,109,175,128,121,247,154,247,228,95,164,124,165,118,183,195,36,255,139,18,172,73,25,177,35,66,181,192,225,213],"height":85650,"timestamp":1796187600,"target":[0,0,205,63,9,114,12,183,230,234,34,52,247,182,5,15,159,247,144,203,175,63,138,119,235,253,141,203,245,94,67,167]},"share_target":[1,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255]}}
```

`submit_share` with a nonce above 2^53, length prefix `000000bf`:

```json
{"type":"submit_share","job_id":[161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192],"nonce":18446744073709551000}
```

`work_progress`, length prefix `00000049`:

```json
{"type":"work_progress","completed_work":120000,"search_micros":60000000}
```

`share_result`, length prefix `000001e4`:

```json
{"type":"share_result","result":{"job_id":[161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192],"nonce":18446744073709551000,"accepted":true,"block_accepted":false,"code":"share_accepted","session":{"session_id":7,"connected":true,"worker":"rig01","payout":"4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa","accepted_shares":1,"rejected_shares":0,"pool_blocks":0,"credited_devnet_atoms":0}}}
```

`error`, length prefix `00000056`:

```json
{"type":"error","code":"protocol_mismatch","message":"pool protocol version mismatch"}
```
