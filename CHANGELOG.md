# Changelog

## 0.1.2

- The `vl` extra (`pip install 'checkseal[vl]'`) is now part of the published package. It installs `verification-ledger` for the ledger-backed seal store. Version 0.1.1 did not carry it.
- A publish workflow tests, builds and publishes in separate jobs. Only the build tool from the lock file, checked by hash, runs next to the released files. It rebuilds from a fresh clone to compare hashes, writes an SBOM, installs the finished wheel with its `vl` extra on a clean machine, attests provenance and the SBOM, and publishes through the `pypi` environment.
- Docs: the skillscan report contract names the current scanner command, `mcp-audit skills scan`.
- Tests: an enforced claim whose report has no real score never resolves.
