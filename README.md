# Postfiatd Escrow and Payment-Channel Pack

[![CI](https://github.com/araupooo/postfiatd-escrow-payment-channel/actions/workflows/ci.yml/badge.svg)](https://github.com/araupooo/postfiatd-escrow-payment-channel/actions/workflows/ci.yml)

Source-referenced assessment of postfiatd escrow creation/finish/cancel,
crypto-conditions, and payment-channel create/fund/claim lifecycle,
pinned to `0085a1ff885d6a446369cf73a4430f75af22be55`.

- [Report](escrow-report.md) — findings C1-C21
- [Inventory](escrow-inventory.md) — script-extracted surface
- [Claim-evidence index](claim-evidence-index.md)
- [Permalinks](PERMALINKS.md)
- [Fresh-clone reproduction](fresh-clone-repro.md)
- Logs: [extract_inventory.log](scripts/outputs/extract_inventory.log),
  [escrow_harness.log](scripts/outputs/escrow_harness.log),
  [SHA256SUMS](scripts/outputs/SHA256SUMS),
  [inventories.json](scripts/outputs/inventories.json)

Reproduce: `cd scripts && sh run_all.sh --verify-digests`
(222 harness cases, 0 failures, 222 distinct digests; inventory
regenerated from pinned git objects with empty diff; tamper and
shrunk-manifest negative tests rejected.)
