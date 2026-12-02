# The model bank

Every node, wallet and miner holds the same file: the ForgeMatrix model bank.
This page explains what it is, why it is downloaded instead of generated on
each machine, and how the download is checked.

## What it is

The bank holds the weights of the proof-of-work function. It is a 184-byte
header, a 524,288-byte base table and 384 weight matrices of 4,096 by 4,096
one-byte entries: 6,442,975,416 bytes in total, about 6.4 GB.

Each nonce is evaluated through all 384 matrices in order. A layer is a
matrix product of the current activations with one weight matrix, plus a
mask derived from the block challenge, then a cube, all in the KoalaBear field
([white paper](whitepaper.md), section 6.5). GPU miners carry out the products
as signed 8-bit integer matrix multiplications and reduce the results into the
field. The whole bank is used for every nonce, not a sample of it.

The bank is fixed. It does not change from block to block and does not grow
with height. Each release pins its identity, and replacing it would be a
consensus change.

## Why it is not generated locally

Ethash miners build their DAG on their own machine, because the DAG is
expanded from a short seed that every node can compute. The model bank has no
such seed. Its bytes are the data itself, published once, and the
[ForgeMatrix v2 specification](consensus/forgematrix-v2.md#model-artifact-and-its-two-commitments)
forbids a short public generation seed in the activated manifest.

That is a design choice. A seed would be a much smaller form of the same
data: an implementation could regenerate each matrix when it needs it instead
of holding the bank. Publishing the bytes without a seed removes that
shortcut, so the bank is a resource that miners and verifiers both hold.

Two consequences follow:

- There is no seed or recipe to rebuild the bank from. A machine gets it by
  copying it.
- It is a one-time download. There are no epochs, and nothing is regenerated
  later.

## How the download is checked

The launchers fetch the bank in four parts of at most 1,610,743,854 bytes
each. Parts download in parallel, and an interrupted part resumes where it
stopped.

Each part has a pinned length and SHA-256 digest in the package's chunk
manifest, and a part that does not match is discarded. The assembled file is
checked against its own pinned length and SHA-256 digest before it is used,
and the node, wallet and miner then authenticate the bank against the identity
pinned by the release.

Parts come from `downloads.commonfoundry.ai`, with the
`JustAResearcher/CommonFoundry-Binaries` release on GitHub as the second
source. Because every part is checked against a pinned digest, the source of
the bytes does not have to be trusted.

Pool miners, nodes and wallets need only the bank. Solo miners and pool
operators build block proofs, so they also need the fixed prover inputs, about
61 GB with the bank included, fetched and checked the same way.
