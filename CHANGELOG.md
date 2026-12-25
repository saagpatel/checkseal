# Changelog

## 0.1.2

- The `vl` extra (`pip install 'checkseal[vl]'`) is now part of the published package. It installs `verification-ledger` for the ledger-backed seal store. Version 0.1.1 did not carry it.
- A publish workflow builds the wheel and sdist, rebuilds from a fresh clone to check the hashes match, takes the build tools from the lock file with their hashes, installs the built wheel with its `vl` extra, writes an SBOM, attests provenance and the SBOM, and publishes through the `pypi` environment.
- Docs: the skillscan report contract names the current scanner command, `mcp-audit skills scan`.
- Tests: an enforced claim whose report has no real score never resolves.
