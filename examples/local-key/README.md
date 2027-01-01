# Examples signed with a local key (not a public proof)

These three files were signed with a key held by the author, not through
Sigstore. Checking them shows the file format works. It does not show who
signed, so they are not counted by `make verify-examples`.

- `harness-config.intoto.jsonl` with `harness-config.verify-key.pem`: the older
  local-key twin of the keyless harness-config seal in `../artifacts/`.
- `field-manual.intoto.jsonl` with `field-manual.verify-key.pem`: vouches for a
  private manual (sha256 starting `3f755a52`) that is **not in this repo**, so
  it cannot be fully checked by anyone else. It stays as a format example only.

```bash
checkseal verify examples/local-key/harness-config.intoto.jsonl \
  --subject examples/artifacts/harnessbench-semantic-clean-room.config-manifest.json \
  --pubkey examples/local-key/harness-config.verify-key.pem --proof-root .
```
