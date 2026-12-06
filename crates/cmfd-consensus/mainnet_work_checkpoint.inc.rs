// Mainnet work checkpoint. Until the release cut fills it, this is `None` and
// the network has no work rule. A later build that moves the checkpoint forward
// (for example a wallet and miner package cut later) exports again at its own
// height and replaces all three fields.
//
// Export the list from a stopped full node that tracks the canonical chain, or
// from a copy of its data directory (the export opens the data directory
// exclusively), with C at least 100 blocks below the tip:
//   cmfd-node work-checkpoint export --height C --out mainnet-work-checkpoint-v1.ids
// Cross-check the printed checkpoint_block_id and ids_blake3 against a second
// independent full node, place the file at crates/cmfd-consensus/data/mainnet-work-checkpoint-v1.ids
// and replace `None` with (the include path is relative to this file):
//   Some(WorkCheckpointPin {
//       height: C,
//       block_id: [/* checkpoint_block_id printed by the export */],
//       ids: include_bytes!("data/mainnet-work-checkpoint-v1.ids"),
//       ids_blake3: [/* ids_blake3 printed by the export */],
//   })
// The cmfd-node build gate refuses a production-mainnet build while this is `None`.
Some(WorkCheckpointPin {
    height: 67534,
    block_id: [
        0xae, 0x0e, 0xb8, 0x60, 0xdc, 0xa3, 0x7d, 0xe9, 0x7c, 0x32, 0x6a, 0x46, 0x4f, 0x80, 0x43, 0xbb,
        0xf0, 0x3a, 0xf9, 0xba, 0x05, 0xc2, 0x5e, 0xf2, 0xfc, 0x15, 0x09, 0x76, 0x9f, 0x26, 0xbc, 0x87,
    ],
    ids: include_bytes!("data/mainnet-work-checkpoint-v1.ids"),
    ids_blake3: [
        0x4d, 0xa0, 0x68, 0xc8, 0x86, 0x2d, 0x95, 0x42, 0xad, 0x97, 0x93, 0x0b, 0x80, 0x2b, 0xb6, 0x0a,
        0xe8, 0x38, 0x97, 0xbf, 0xc8, 0x31, 0x0d, 0x0e, 0xbc, 0x58, 0x8e, 0x2c, 0xca, 0x28, 0x2e, 0x7c,
    ],
})
