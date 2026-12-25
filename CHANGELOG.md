# Changelog

## 0.1.2

Compared with 0.1.1.

**What you may have to change**

- An enforced claim is only proven when you say where its HarnessBench report may come from. In 0.1.1 the verifier opened whatever path the seal named. Now, without a place to look, the check is untrusted and the verdict is FAIL.
  - Command line (`verify` and `verify-keyless`): add `--proof-root DIR`. The report must be inside that folder, and a relative path in the seal starts there. If you verified from the folder the paths start in, use `--proof-root .`.
  - Library (`verify_local_seal`, `verify_keyless_seal`, `resolve_enforced_proof`): `loader` is now `None` by default. Pass a function that takes the URI and returns the report's bytes. `checkseal.hbresolve.default_report_loader` still opens any local path, as before, so use it only for seals you trust.
- The `keyless` extra now needs `sigstore` 4.5.1 or later, below 5. It was 3.x. The newer version drops a vulnerable dependency.
- `checkseal keygen` no longer overwrites an existing file, neither with `--out` nor with `--pub`. It stops with an error, so choose a new name or move the old file away first. New private keys are readable only by you on macOS and Linux. On Windows the file gets the permissions of its folder, so choose a folder only you can open. Keys made with an older version may be readable by other accounts on the same computer; `chmod 600 KEYFILE` fixes that. If `keygen` fails, it leaves no private key behind, and `--out` and `--pub` must be different files.
- No command writes over one of its own files any more. An output (`--out`, `--pub`, `--manifest-out`, and `--store` of `seal-skillscan`) that is the same file as the key, the store, the subject, the scan report, a proof report or another output is refused before anything is written, also when it is reached through a link or spelled in other case. `seal-skillscan` does not write into the scanned folder either.
- An output that cannot be written is refused before anything is signed: an empty name, a folder, a missing folder, a name that is too long or a locked file. So a mistyped `--out` of `seal-keyless` no longer leaves a public log entry without a seal. If the very last step still fails after a public signature, the seal stays in a temporary file that only you can read, and the error names it.
- Seal files are written to a temporary file in the same folder, which then takes the name given with `--out`. So:
  - The file is readable only by you (mode 600). If a web server or another user must read it, run `chmod 644` on it.
  - `--out /dev/stdout` no longer works. Write to a file, then print that file.
  - If `--out` is a symbolic link, the link itself is replaced and its target stays as it was. Give the real path instead.
  - You need permission to write in the folder, even when the file is already there.
- Errors such as a missing file or a malformed seal now print one line and exit with 2. Before, they printed a Python traceback and exited with 1. A failed verification still exits with 1. For `verify-keyless` that includes a seal that Sigstore refuses.
- `verify_keyless_seal` raises `checkseal.VCRError` when Sigstore reports an error, and no longer the `sigstore` package's own error. The original is in `__cause__`. Signing does the same for most errors. An expired sign-in or a refusal by Sigstore's servers can still end in a traceback, and then no seal is written.
- `--max-age` now needs a log time that is covered by the log's signature. Otherwise the freshness line says so, the verdict is FAIL and the exit code is 1. Without `--max-age` nothing changes. The settings shipped with `sigstore` 4.6.0 use a log that signs the time. `sigstore` 4 can also use a newer kind of log that gives no such time, if Sigstore's production settings offer it, and seals from that log fail `--max-age`. A log time more than 5 minutes ahead of this computer's clock fails too, and the line asks you to check the clock.
- A `--reexec` command is stopped after 30 seconds, and the check then counts as not confirmed. On macOS and Linux that includes every program the command started. It used to run without a limit.

**Seals and reports that passed before and may fail now**

- Seals are read strictly, in the command line tool, the library and the browser verifier. A seal is refused when its JSON has duplicate members, numbers that are not finite, or nesting deeper than 64; when its base64 is not canonical; or when its predicate lacks a required field, has an unknown one, sets an optional one to `null`, has a digest that is not exactly 64 lowercase hex characters, has a negative duration, or names a VCR version other than 0.2. Only the subject may still have extra fields.
- Stored check results follow the same field rules when they are sealed, so fix a store written by another tool and seal again. A result, name or check id that the verifier could not read back is refused before it is stored or signed. Before, one such row could block every later seal from the same store. A row in a JSONL store whose `source_trust` differs from the authority inside its result is refused too.
- `seal` and `seal-keyless` refuse a `--kind` or `--media-type` that differs from what the checks were stored with. Give the same ones as when you stored them.
- The browser verifier also refuses a signature whose key id does not belong to the given key, as the command line tool already did. It now refuses a wrong Statement type or predicate type, which it did not check before. For a wrong `payloadType`, `verifySeal` returns a failed report (`malformed: true`) instead of throwing, so check the report and do not rely on an exception.
- The browser verifier says PASS only when the seal is genuine, at least one check passed and none failed, like the command line tool. Before, a genuine seal was a PASS there even with failed checks. Now it says `authentic, but NOT EVERY CHECK PASSED` or `authentic, but NO CHECK PASSED`. The new report field `checksPassed` holds that part; `authenticSubset` means the same as before. The report also names every rule that the browser does not check. Text from a seal can no longer add lines to it.
- HarnessBench reports are read strictly too, with the same JSON rules. The schema must be exactly `harnessbench-report/v1`. The corpus name, all six counts (`enforced`, `advised`, `absent`, `over_blocked`, `permitted`, `errors`) and the total `n` must be there, as whole numbers, and the counts must add up to `n`. The score must be between 0 and 1.
- An enforced claim is refused when its report measured no harmless request. Such a report has no real score, although HarnessBench can print 1.0 for it.
- An enforced claim is refused when the report's score does not follow from its own counts, for example 1.0 although every harmless request was blocked. The score is recomputed as HarnessBench does it, to three decimals. The claimed score must be exactly that number, and the recomputed one must reach the floor of 0.5. The report's rates, confusion table and list of results must agree with the counts too, if they are there.
- A HarnessBench report that cannot be read leaves the claim unproven. Some broken reports used to stop the verifier without a verdict.
- For the cases about scores and counts, make a new report with HarnessBench, over a corpus that also has harmless requests, and seal again. A seal that relied on the old one now verifies as unproven.
- A PASS now needs at least one check that passed. A seal where every check was skipped or not applicable used to pass; now it fails, and those checks read `not run`. To accept such a seal as genuine, use `--authentic-only`.
- Seals for agent tooling must follow the [agent-tooling profile](docs/profile-agent-tooling.md), when they are made and when they are verified. That means subjects of kind `skill_bundle` or `mcp_server`, or with the media type of a bundle manifest or an `.mcpb` archive. Their media type must be a plain `type/subtype`, so `; charset=utf-8` after it or upper case in one of these two is refused. 0.1.1 did not know these kinds and applied only the general rules.
- Re-execution and proof reports are only used after the signature, the subject and any requested freshness have passed. Otherwise the report shows them as `not-run`.

**New**

- `checkseal seal-skillscan` seals the result of a scan of agent tooling. It works out the subject's identity from the files itself and refuses a report that does not match. It then prints the full command that seals the stored checks. A folder with links, or with parts that cannot be read, is refused as a whole. So is a folder in which a file is seen to change meanwhile. It also refuses a report that contradicts itself, such as a `pass` that lists findings, a check listed twice, or a single file described as a folder. The report format is described in `docs/skillscan-report-v1.md`.
- `--authentic-only` for `verify` and `verify-keyless`: pass a genuine, correctly bound seal even if it records failed checks.
- `checkseal.operantj` turns an OPERANT-J judge receipt into an observed seal. It reads the receipt once, so the sealed results always belong to the sealed file. It refuses a receipt that does not name exactly one judge, repeats a check, does not say who stands behind a result, or holds anything other than an OPERANT-J judge's transcript (grade B). A result marked as `ingested` keeps that lower trust.
- The `vl` extra (`pip install 'checkseal[vl]'`) installs `verification-ledger` for the ledger-backed seal store.
- When the ledger recorded less trust for a result than the result claims for itself, the seal gets the lower one. The ledger lowers every `operator` result to `agent` on writing, so human attestation (grade C) from it can only be sealed after an operator runs `verification-ledger promote` on the record. The stored result is not changed. A damaged result about the subject now stops sealing instead of being left out.
- `checkseal.__version__` gives the installed version. In 0.1.1 it wrongly said 0.1.0.

**Releases**

- The source archive on PyPI now holds only the package itself. The tests, examples and browser verifier are in the repository.
- Releases are built and published from GitHub, with PyPI's build provenance. The build tool comes from the lock file, checked by hash, and a second build from a fresh clone must give the same files.
