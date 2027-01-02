# Common Foundry for HiveOS

This is the NVIDIA mainnet custom-miner package. Version 1.0.30 keeps the search
of 1.0.26, which is faster: the GPU keeps searching while shares are with the pool, and the search
kernel is newer. The speed-up was measured on an RTX 4070 Ti SUPER, an
RTX 4090 and an RTX 5070 Ti; other cards were not measured. Pools, shares and proofs are
unchanged. Leave the GPU memory clock at stock: a low memory clock lock, such
as 810 MHz, halves the rate.

In your flight sheet, choose **Custom** and use the installation URL for
`commonfoundry-mainnet-hiveos-1.0.30.tar.gz` from the official release.

- **Wallet template:** `%WAL%` (your CMFD receive address: a checksummed `cmfd1...` address or the 64-character destination public key)
- **Pool URL:** the complete `cmfd+tls://IP:PORT?pin=...` URL supplied by the pool
- **Hash algorithm:** `forgematrix_v4`
- **Extra config:** optional JSON, for example `{"gpus":[0,2]}`

By default, the wrapper starts one worker for each NVIDIA GPU. Each worker gets
its own scratch directory and the native miner's `.gpu0`, `.gpu1`, etc. suffix. Extra config can set
`gpus`, `worker` (up to 24 characters), `model_dir`, `state_dir`, and `local_source`.

Versions after 1.0.30 accept `local_source`; 1.0.30 and older refuse it and do not
start. With several rigs it copies the 6.4 GB model from a computer on your
network instead of downloading it again. On a rig that already mines, run

```sh
cd /hive/miners/custom/commonfoundry-data/production-v4 && python3 -m http.server 8090
```

and give the other rigs its address: `{"local_source":"http://192.168.1.50:8090"}`.
Use it on a home or office network only, and press Ctrl+C when the rigs are done.
The copy is checked like a download, and the download site is used when that
computer is off or lacks the file.

HiveOS installs the package directly at:

```text
/hive/miners/custom/commonfoundry-mainnet-hiveos/
```

There is no extra version directory. `h-manifest.conf`, `h-config.sh`, `h-run.sh`,
`h-stats.sh`, and the binaries are all in that directory. The archive's top-level
directory is exactly `commonfoundry-mainnet-hiveos`, which matches HiveOS's
`custom-get` name parsing.

The generated flight-sheet config is `miner.json` in the installation directory.
Model files default to `/hive/miners/custom/commonfoundry-data/production-v4`;
scratch files default to `/hive/miners/custom/commonfoundry-data/mainnet`.
Both are outside the directory that HiveOS removes during a miner upgrade.
Allow at least 15 GB of free storage for the pool-miner model and download staging.
The installer verifies model hashes before use.

Logs are under `/var/log/miner/commonfoundry-mainnet-hiveos/`. The stats callback
reports GPU work rates, temperatures, fans, accepted/rejected shares and PCI bus
numbers. Rates use ForgeWork per second, exposed through HiveOS's `hs` unit.
Stopped workers and stale logs do not continue reporting an old hashrate.

The package needs `python3`, `curl`, `jq`, NVIDIA drivers, and the same GPU/runtime
requirements as the mainnet Linux miner. The CUDA runtime is included. A mainnet
wallet address and the correct pool certificate pin are required.

For manual installation, run HiveOS's own installer with the official asset URL:

```sh
/hive/miners/custom/custom-get 'https://github.com/Common-Foundry-1/CommonFoundry-Binaries/releases/download/v1.0.30/commonfoundry-mainnet-hiveos-1.0.30.tar.gz'
```

Verify the archive against the release's signed checksum manifest. Allow the
watchdog enough time for first-start model preparation.
