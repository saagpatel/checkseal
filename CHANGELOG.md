# Changelog

## 0.1.2

**Can affect you**

- Verification is stricter, in the command line tool and in the browser verifier. A seal is refused when its JSON has duplicate members, numbers that are not finite, or very deep nesting; when its base64 is not canonical; or when its predicate lacks a required field or has an unknown one.
- An enforced claim is refused when its HarnessBench report measured no harmless request. Such a report has no real score, although older versions print 1.0. A seal that relied on one now verifies as unproven.
- The `keyless` extra now needs `sigstore` 4.5.1 or later, below 5. It was 3.x. The newer version drops a vulnerable dependency.

**New**

- `checkseal seal-skillscan` seals the result of a scan of agent tooling. It works out the subject's identity from the files itself and refuses a report that does not match. The report format is described in `docs/skillscan-report-v1.md`.
- `--authentic-only` for `verify` and `verify-keyless`: pass a genuine, correctly bound seal even if it records failed checks.
- `checkseal.operantj` turns an OPERANT-J judge receipt into an observed seal.
- The `vl` extra (`pip install 'checkseal[vl]'`) installs `verification-ledger` for the ledger-backed seal store.

**Releases**

- Releases are built and published from GitHub, with PyPI's build provenance. The build tool comes from the lock file, checked by hash, and a second build from a fresh clone must give the same files.
