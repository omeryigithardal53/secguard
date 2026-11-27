# Static Vulnerability Scanner Test Pack (safe, offline)

These are inert source-code samples for evaluating a local static scanner. They are not a runnable application and contain no real credentials or exploit payloads.

## Suggested test order
1. Scan the whole folder with patching disabled.
2. Compare your findings to `EXPECTED_FINDINGS.md`.
3. Run patching only on `patch_tests/` copies.
4. Re-scan patched copies; verify syntax/behavior and that patching is idempotent.
5. Preserve originals and review diffs before accepting any patch.

## Files
- `vulnerable/`: deliberately unsafe code patterns.
- `safe/`: similar patterns implemented more safely; should generally avoid findings.
- `edge_cases/`: parser robustness / false-positive cases.
- `patch_tests/`: disposable copies for patch experiments.
