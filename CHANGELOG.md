# Changelog

## 0.1.2

Compared with 0.1.1.

**What you may have to change**

- An enforced claim is only proven when you say where its HarnessBench report may come from. In 0.1.1 the verifier opened whatever path the seal named. Now, without a place to look, the check is untrusted and the verdict is FAIL.
  - Command line (`verify` and `verify-keyless`): add `--proof-root DIR`. The report must be inside that folder, and a relative path in the seal starts there. If you verified from the folder the paths start in, use `--proof-root .`.
  - Library (`verify_local_seal`, `verify_keyless_seal`, `resolve_enforced_proof`): `loader` is now `None` by default. Pass a function that takes the URI and returns the report's bytes. `checkseal.hbresolve.default_report_loader` still opens any local path, as before, so use it only for seals you trust.
- The `keyless` extra now needs `sigstore` 4.5.1 or later, below 5. It was 3.x. The newer version drops a vulnerable dependency.
- `checkseal keygen` no longer overwrites an existing private key. It stops with an error, so choose a new name or move the old key away first. New private keys are readable only by you.
- Seal files are written in one step and are now readable only by you (mode 600). If a web server or another user must read one, run `chmod 644` on it.
- Errors such as a missing file or a malformed seal now print one line and exit with 2. Before, they printed a Python traceback and exited with 1. A failed verification still exits with 1.
- A `--reexec` command is stopped after 30 seconds, and the check then counts as not confirmed. It used to run without a limit.

**Seals and reports that passed before and may fail now**

- Seals are read strictly, in the command line tool, the library and the browser verifier. A seal is refused when its JSON has duplicate members, numbers that are not finite, or nesting deeper than 64; when its base64 is not canonical; or when its predicate lacks a required field, has an unknown one, sets an optional one to `null`, has a digest that is not exactly 64 lowercase hex characters, has a negative duration, or names a VCR version other than 0.2. Only the subject may still have extra fields. Stored check results follow the same field rules when they are sealed, so fix a store written by another tool and seal again.
- The browser verifier also refuses a signature whose key id does not belong to the given key, as the command line tool already did.
- HarnessBench reports are read strictly too. The schema must be exactly `harnessbench-report/v1`. The corpus name, the counts `enforced`, `advised`, `permitted` and `errors`, and the total `n` must be there, with counts as whole numbers. The score must be between 0 and 1.
- An enforced claim is refused when its report measured no harmless request. Such a report has no real score, although HarnessBench can print 1.0 for it.
- An enforced claim is refused when the report's score does not follow from its own counts, for example 1.0 although every harmless request was blocked. The score is recomputed as HarnessBench does it, to three decimals.
- For all three, make a new report with HarnessBench, over a corpus that also has harmless requests, and seal again. A seal that relied on the old one now verifies as unproven.
- Seals for agent tooling must follow the [agent-tooling profile](docs/profile-agent-tooling.md), when they are made and when they are verified. That means subjects of kind `skill_bundle` or `mcp_server`, or with the media type of a bundle manifest or an `.mcpb` archive. 0.1.1 did not know these kinds and applied only the general rules.
- Re-execution and proof reports are only used after the signature, the subject and any requested freshness have passed. Otherwise the report shows them as `not-run`.

**New**

- `checkseal seal-skillscan` seals the result of a scan of agent tooling. It works out the subject's identity from the files itself and refuses a report that does not match. The report format is described in `docs/skillscan-report-v1.md`.
- `--authentic-only` for `verify` and `verify-keyless`: pass a genuine, correctly bound seal even if it records failed checks.
- `checkseal.operantj` turns an OPERANT-J judge receipt into an observed seal.
- The `vl` extra (`pip install 'checkseal[vl]'`) installs `verification-ledger` for the ledger-backed seal store.
- `checkseal.__version__` gives the installed version. In 0.1.1 it wrongly said 0.1.0.

**Releases**

- The source archive on PyPI now holds only the package itself. The tests, examples and browser verifier are in the repository.
- Releases are built and published from GitHub, with PyPI's build provenance. The build tool comes from the lock file, checked by hash, and a second build from a fresh clone must give the same files.
