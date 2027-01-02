# Changelog

## 1.6.0 — 2027-01-02

- Add explicit all-pin local artifact coverage gate with redacted deterministic findings and distinct pin counts; no artifact discovery or network access.

## 1.5.1 — 2027-01-01

- Strengthen manifest/pin input consistency checks across pre-open and post-read metadata (Windows uses identity/size before opening and handle timestamps during reading), and clear selected-extra count on incomplete analysis. Add synthetic regression coverage.

## 1.5.0 — 2026-12-31

- Add opt-in `--review-hash-reuse`: exact cross-pin declared SHA-256 reuse, sanitized per-pin review warnings and counts. Default behavior and schema unchanged; no digest or artifact provenance claims.

## 1.4.0 — 2026-12-30

- Add optional `--baseline-manifest PATH` declaration drift review: added, removed and changed normalized selected-declaration multisets, warning gate, optional aggregate counts and sanitized findings.
- Preserve default report shape and existing lock/artifact checks. Apply identical extra/group selectors to both validated manifests. Add synthetic CLI example, regression tests and Windows instructions; no package resolution or external lookup.

## 1.3.0 — 2026-12-29

- Add opt-in operator-mapped local artifact integrity checks against current-pin SHA-256 declarations, with bounded streaming, explicit limits, sanitized findings, and unchanged default report schema.
- Add synthetic offline CLI example, regression coverage, and PowerShell instructions. No installation, archive parsing, network access, or dependency resolution.

## 1.2.0 — 2026-12-28

- Opt-in `--group NAME` checks selected local PEP 735 development dependency groups against current pins alongside static project dependencies and selected extras.
- Nested literal group includes preserve repeated constraints, with bounded visits/depth, normalized names, cycle and unknown-group rejection, sanitized structural findings and unchanged default behavior.
- Added synthetic group fixture, tests and operator documentation; no resolver, marker evaluation, or external lookups.

## 1.1.0 — 2026-12-27

- Optional `--baseline-lock` compares an explicitly supplied previous pin file to the current pins, independent of manifest coverage. Review warnings distinguish additions, removals, upgrades, downgrades and hash-set changes at equivalent versions. Stable versions/hash sets are counted; hash order and normalized equivalent versions do not generate warnings.
- Same bounded parser and privacy rules apply to the baseline; invalid baseline input fails closed. Existing behavior and JSON keys remain unchanged without the option. Added synthetic regressions and a documented example.

## 1.0.0 — 2026-12-26

- Read-only comparison of static project dependency ranges against literal exact version pins.
- Optional group selection, normalized name matching, repeated-constraint evaluation and prerelease policy.
- Consistent SHA-256 declaration checks, duplicate and unsupported input rejection, bounded UTF-8 reads and deterministic text/JSON reports.
- Explicit direct-only policy and optional package-name disclosure; no package retrieval or artifact verification.
- Synthetic clean and review fixtures, regression tests, hash-pinned helper dependency, and Windows/Ubuntu CI.
- Full main README and operating guide.
