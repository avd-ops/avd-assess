<!-- avd-estate-card-json
{"assess_refs":["dim:density.load-balancing","ref:amba-avd#host-pool-capacity"],"body_sha256":"7bbe707d83738b7d0f7580255db30b3baaf7603d3722634b209ea9e8b9300c55","card_type":"host-pool","entity_id":"hp-a1b2c3d4e5f60718","estate_id":"est-0123456789abcdef","metadata_sha256":"4e0a1bf70d260b1cc6b43aba1c9a000a51c87e141c18511f330a560de07743ac","privacy_mode":"redacted","provenance_tiers":["approved","observed"],"schema":"avd-estate-card/v1","schema_version":"1.0.0","snapshot_id":"20261222T160000Z-a1b2c3d4e5f6","structured_source_contracts":["C11","C21","C25"],"tags":["eastus","gpu-none","pooled"],"vault_sources":["vault-c18","vault-raid"]}
-->

# Host Pool `hp-a1b2c3d4e5f60718` (`20261222T160000Z-a1b2c3d4e5f6`)

- **Facts (`C11`, `observed`):** type=`pooled`, region=`eastus`, session_hosts=`6`, max_session_limit=`12`, drain_mode_count=`1`.
- **Findings (`C21`, `observed`):** `1` pass (`asm-pooled-host-redundancy`), `1` warn (`asm-entra-ca-avd-mfa`).
- **Benchmarks (`C25`, `observed`):** latest logon P95 `38.40s` (target ref: `ref:amba-avd#host-pool-capacity`).
- **Why & RAID (`vault-c18`/`vault-raid`, `approved`):** linked decisions `dec-004`, open risk `raid-r-012`.
- **Tag summary (allowlisted enum/token only in `redacted`):** `{"env_class":"prod","tag_digest":"tg-9f8e7d6c5b4a3210"}`
