# Python Dependency Lock Audit

[![Version](https://img.shields.io/badge/version-1.6.0-334155?style=flat-square)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square)](https://www.python.org/)
[![Mode](https://img.shields.io/badge/Mode-offline%20read--only-178260?style=flat-square)](#scope)

**Compare declared Python dependency constraints with exact, local dependency pins before a maintainer approves an update.**

> Ayamil Defense · Defensive software engineering. This utility reviews explicitly supplied, authorized local manifest, pin, optional baseline and optional artifact files. It never downloads or installs packages, resolves dependency graphs, runs package code, queries a vulnerability database, or modifies the inputs.

[Quick start](#quick-start) · [Supported format](#supported-format) · [Policy rules](#policy-rules) · [Example results](#example-results) · [Exit codes](#exit-codes) · [Operating guide](docs/OPERATING_GUIDE.md) · [Changelog](CHANGELOG.md)


Input consistency: the audit verifies opened file identity/size and compares modification and change times across opening on POSIX, and during the read on both POSIX and Windows. This is a basic consistency check, not a filesystem snapshot or a guarantee against concurrent replacement.

## Purpose

When a maintainer changes a direct dependency range, a separately maintained set of fixed pins can fall behind. This deterministic policy review helps spot missing pins, out-of-range versions, duplicate normalized distribution names and missing hash declarations. It is intentionally not a package resolver or a complete software inventory.

| Review area | What is checked | What remains unverified |
|---|---|---|
| Declaration coverage | Every selected direct PEP 508 declaration has a lock entry | Complete transitive graph or activated dependency extras |
| Version consistency | Pinned PEP 440 versions satisfy selected literal ranges and prerelease policy | Availability, compatibility beyond version constraints, or freshness |
| Hash declarations | SHA-256 strings are syntactically valid and required consistently | Actual bytes unless separately supplied; hash provenance or authenticity |
| Artifact bytes | Optional explicit operator-mapped files compared with declared SHA-256 hashes | Artifact metadata, provenance, safety, or authenticity |
| Declaration drift | Optional prior manifest: selected direct declarations added, removed or changed | Intent, full dependency resolution or relative safety of changes |
| Baseline drift | Optional previous pin comparison: additions, removals, version changes and same-version hash-set changes | Intent, package safety, authenticity or upgrade suitability |
| Scope | Only explicit, bounded local files | Platform markers, dynamic metadata, tool-specific lock formats |

## Quick start

Requires Python 3.11+ and one pinned runtime dependency, `packaging==26.4`. Installing the helper dependency may contact an approved package index. The **audit command** itself works offline. The installation requirements list the corresponding PyPI distribution SHA-256 fingerprints; these are for the helper dependency, not the synthetic fixtures.

After obtaining an authorized local copy:

### Linux/macOS

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
python lock_audit.py --version
python lock_audit.py pyproject.toml requirements.txt --require-hashes --direct-only --fail-on warning
```

### Windows (PowerShell)

No activation or policy change required:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.\.venv\Scripts\python.exe lock_audit.py --version
.\.venv\Scripts\python.exe lock_audit.py pyproject.toml requirements.txt --require-hashes --direct-only --fail-on warning
```

### Review a local project

Give the exact paths to a static PEP 621 `pyproject.toml`-style file and a narrow pinned requirements-format file:

```sh
python lock_audit.py /path/to/pyproject.toml /path/to/pins.txt
python lock_audit.py /path/to/pyproject.toml /path/to/pins.txt --format json
python lock_audit.py /path/to/pyproject.toml /path/to/pins.txt --extra report --require-hashes --fail-on warning
```

Flags:

| Flag | Behavior |
|---|---|
| `--artifact NAME PATH` | Verify one explicit local opaque file against SHA-256 hashes declared for a named current pin; repeat as needed. |
| `--baseline-manifest PATH` | Compare selected declarations against one explicitly supplied earlier manifest. Reports warnings for added, removed or changed normalized declarations. |
| `--baseline-lock PATH` | Review changes against one explicit prior pin file, using the same bounded parser. All drift findings are warnings. |
| `--group NAME` | Include a selected local PEP 735 dependency group (repeatable), expanding literal includes in order. |
| `--extra NAME` | Include one declared optional group; repeat for multiple groups. Base dependencies always included. |
| `--require-hashes` | Require at least one valid SHA-256 declaration for every pin even if no record currently contains hashes. If any pin has a hash, all pins require hashes regardless of this flag. |
| `--direct-only` | Reject pins beyond the selected direct declarations. Use only for curated direct-only pin files, not a normal transitive lock. |
| `--fail-on warning` | Treat warnings as gate failures. Default fails only errors. |
| `--show-names` | Include normalized distribution names. Default reports structural positions instead, for privacy. |
| `--format json` | Emit versioned JSON to stdout; default human-readable text. |

## Verify reviewed artifact bytes (optional)

Supply each authorized local file with its intended current-pin distribution name; no filename inference, archive parsing, install, extraction, execution, network request or scanning occurs. Multiple mappings to one pin can be used for alternative artifacts. The audit compares actual SHA-256 bytes to any hash in that pin. A match only establishes equality against the declared digest, not package identity, safety or authenticity. Unknown names and unreadable, unstable or oversized files fail closed with exit 2; a missing hash or digest mismatch is an error with exit 1. No file path, digest, or byte content appears in reports. Names remain hidden unless explicitly requested.

Linux/macOS:

```sh
python lock_audit.py examples/artifact/pyproject.toml examples/artifact/pins.txt --artifact demo-library examples/artifact/sample.txt --format json
````

Windows (PowerShell):

```powershell
.\.venv\Scripts\python.exe lock_audit.py examples\artifact\pyproject.toml examples\artifact\pins.txt --artifact demo-library examples\artifact\sample.txt --format json
````

This fixture is opaque text, not an installable package. The optional summary `artifact_counts` reports supplied, matched, mismatched, and no-declared-hash totals; null on incomplete input. It is absent without the flag. Up to 32 artifacts, 64 MiB each, 256 MiB combined; ordinary files only, streamed with bounded memory. Non-verified pins remain outside this feature's scope.

## Compare selected declaration changes (optional)

A lock pin can remain unchanged while its allowed version range, requested extras, or direct dependency scope shifts. Use `--baseline-manifest PATH` to flag these policy changes before review. Both manifests are parsed with the same explicitly chosen `--extra` and `--group` flags; missing selected groups or unsupported prior input fail closed with exit 2.

Linux/macOS:

```sh
python lock_audit.py examples/manifest-drift/pyproject.toml examples/manifest-drift/pins.txt --baseline-manifest examples/manifest-drift/previous.toml --fail-on warning --format json
```

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe lock_audit.py examples\manifest-drift\pyproject.toml examples\manifest-drift\pins.txt --baseline-manifest examples\manifest-drift\previous.toml --fail-on warning --format json
```

The synthetic example exits 1 because one declaration changed, even though its current pin still satisfies the current manifest. All declared changes are warnings; the default error gate alone may exit 0. Each distinct normalized distribution is counted once in exactly one category: added, removed, changed, or unchanged. The comparison uses a multiset of parsed specifier sets and normalized requested extras, retaining repeated declarations. Order, whitespace, normalized name spelling and the packaging parser's specifier equality are ignored. It does not prove logical equivalence of arbitrary version ranges or classify them as stricter/looser. Moving an identical declaration between already selected sections does not count as a change by itself.

Only with this flag, JSON adds `manifest_drift_counts`, null on incomplete audit. Reports contain positional metadata and aggregate counts, not raw requirements or paths; names require `--show-names`. It can be combined with `--baseline-lock` and artifact review. Review changes in your authorized manifests separately; no resolution, install or network lookup occurs.

## Supported format

### Manifest

A static `[project]` table, with optional literal `dependencies` and named `[project.optional-dependencies]` groups. Selected declarations may contain compatible-release operators, ranges, exact versions and exclusions supported by the pinned packaging parser. Names are canonicalized according to Python packaging conventions. If the same distribution is declared more than once, every selected constraint must be satisfied.

```toml
# Synthetic example; do not install.
[project]
name = "synthetic-demo"
version = "0.0.0"
dependencies = ["demo-library>=1,<2"]

[project.optional-dependencies]
report = ["demo-renderer~=3.2"]
```

Dependency extras such as `demo-library[feature]` are accepted as a base distribution constraint with a warning; that feature's additional dependencies are **not** resolved.

Environment markers, direct URLs, arbitrary equality (`===`) and dynamic dependency declarations are rejected as unsupported input instead of silently ignored. Optional groups not selected are not audited.

### Development dependency groups

Use `--group NAME` to review local testing, linting or documentation requirements stored in the top-level `[dependency-groups]` table (PEP 735). The tool still requires a static `[project]` table. Base declarations and explicitly selected extras remain included. Groups can reference another group using a literal include, for example:

```toml
[dependency-groups]
lint = ["demo-linter>=2,<3"]
dev = [{include-group = "lint"}, "demo-tester>=4,<5"]
```

Names are normalized; repeated command-line selections are counted once, but repeated includes/declarations preserve every constraint. Selected group content is expanded in order, including nested references. Unknown selected/included names, normalized name collisions, invalid reached entries and cycles fail with exit 2. Unselected group content is not expanded or checked, apart from name validation when groups are selected. No groups are processed without the flag. The total declaration limit still applies; expansion is bounded to depth 32 and 50,000 group visits and entry steps combined. Marker and URL restrictions are unchanged.

```sh
python lock_audit.py examples/groups/pyproject.toml examples/groups/pins.txt --group dev --direct-only --require-hashes --fail-on warning
```

This synthetic example exits 0 with three distinct direct declarations (one base and two group dependencies). With `--group`, text reports the selected unique group count; JSON adds `selected_group_count` (null on incomplete audit), without changing existing keys.

### Pin text

One exact `name==version` record per canonical name. Blank lines, comments, standard LF/CRLF, whitespace between tokens, simple continuations and SHA-256 hash options are accepted.

```text
# Placeholder versions and hashes. Fixture only.
demo-library==1.4.0 --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
demo-renderer==3.2.1 --hash=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

A hash may be included on the same line or on a backslash-continued record. Unsupported global options, include files, constraints-file directives, editable installs, direct URLs, extras in lock entries, environment markers, arbitrary equality and wildcard pins are rejected. No path or remote reference inside an input is followed. The parser checks this **specific subset**, not every form accepted by pip.

Pre-release pins are only accepted when the selected requirement explicitly enables prereleases according to the packaging specifier, as a conservative review policy; this is not dependency-resolution behavior.

## Policy rules

| Code | Level | Meaning | Review |
|---|---|---|---|
| ARTIFACT001 | Error | Mapped pin has no declared SHA-256 hash | Obtain a reviewed digest. |
| ARTIFACT002 | Error | Supplied bytes match no hash for the mapped pin | Review the approved artifact and intended mapping. |
| DECL001 | Warning | New selected direct declaration | Confirm intended dependency scope. |
| DECL002 | Warning | Selected direct declaration removed | Confirm intentional removal. |
| DECL003 | Warning | Constraint, requested extra or declaration count changed | Review the old and new manifest. |
| LOCK001 | Error | Direct declaration lacks an exact pin | Update the reviewed pins to cover the declared dependency. |
| LOCK002 | Error | Pin falls outside the declaration or prerelease policy | Reconcile the version range with the reviewed exact version. |
| LOCK003 | Warning | Declaration includes dependency extras | Check the extra-specific transitive dependencies through a separate authorized process. |
| LOCK004 | Error | Required SHA-256 declaration is absent | Obtain and verify approved package artifacts and their hashes through your established process. |
| LOCK005 | Error | Unlisted pin under `--direct-only` | Confirm the curated scope or disable direct-only for a normal transitive lock. |
| DRIFT001 | Warning | New pin | Check whether the change was intended. |
| DRIFT002 | Warning | Removed pin | Check whether the change was intended. |
| DRIFT003 | Warning | Version increased | Review the proposed update. |
| DRIFT004 | Warning | Version decreased | Confirm the intended rollback. |
| DRIFT005 | Warning | Declared hash set changed for equivalent version | Review approved artifact fingerprints. |

Additional pins are counted as *unlisted*, not assumed unnecessary: they may be valid transitive packages. Duplicate normalized names, malformed pins and unsupported inputs stop the audit with input error (exit 2). They are not converted into a partial success.

## Example results

Fixtures below contain invented names, versions and digest-shaped strings purely for parser tests. **Do not install any fixture.**

### Clean review

```sh
python lock_audit.py examples/pass/pyproject.toml examples/pass/pins.txt --extra report --require-hashes --direct-only --fail-on warning
```

```text
Declarations: 2; distinct direct: 2; pinned: 2; unlisted: 0.
Pins with hashes: 2; errors: 0; warnings: 0.
```

### Review findings

```sh
python lock_audit.py examples/review/pyproject.toml examples/review/pins.txt --require-hashes
```

```text
ERROR LOCK002 project.dependencies[1]; lock line 2: Pinned version does not satisfy this declaration and prerelease policy.
ERROR LOCK001 project.dependencies[2]: No exact pin for this declaration.
ERROR LOCK004 lock; lock line 2: No declared SHA-256 hash; obtain reviewed artifact hashes.
Declarations: 2; distinct direct: 2; pinned: 1; unlisted: 0.
Pins with hashes: 0; errors: 3; warnings: 0.
```

The first command exits 0. The second deliberately exits 1. By default the report contains no raw requirements, URLs, version values, digest values, absolute paths or distribution names. `--show-names` is an explicit opt-in. Locations indicate 1-based dependency positions and starting physical lock line numbers.

### Baseline drift review

```sh
python lock_audit.py examples/pass/pyproject.toml examples/pass/pins.txt --extra report --baseline-lock examples/pass/baseline-pins.txt --fail-on warning
```

The synthetic fixture produces one `DRIFT003` warning (one version increase), one unchanged pin and exit 1 with the strict warning gate. Without `--fail-on warning`, drift warnings alone exit 0. Compare prior and current files for the same intended target and dependency scope; a scope change may explain additions or removals. The historical file is parsed, not judged against today's manifest. Changed versions take precedence over digest changes in the mutually exclusive summary; equal-version hash omissions, additions or replacements all trigger DRIFT005. Ordering, duplicate digest tokens, digest capitalization and PEP 440 equivalent version spellings do not trigger drift. Neither version direction nor digest drift establishes security or authenticity. Default names and actual values stay private; reports identify baseline/current lines.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Complete audit, no finding at the selected failure threshold |
| 1 | Complete audit, review findings at selected threshold |
| 2 | Input error, unsupported format, unreadable/oversized file, comparison failure or unavailable dependency; audit incomplete |

JSON reports have a `schema` number, `complete`, `counts`, `selected_extra_count`, `severity`, `findings`, `input_error` and `exit_code`. A failed input returns `complete: false` and null counts. Only with `--baseline-lock`, JSON also includes `baseline_counts` (six mutually exclusive counts, null on incomplete audit). The existing schema and keys remain unchanged without the option. Treat the process exit code as authoritative.

## Scope

- Intended only for stable, explicitly authorized local files.
- Read-only: no package retrieval, installation, execution, network requests or automatic repair.
- No recursive scanning, includes, credential lookup, environment inspection or interpolation.
- Ordinary files and directories only. Symbolic links and reparse points are rejected; Windows UNC/device paths are unsupported. Mapped or mounted network filesystems are outside intended use. Stable file metadata is checked without claiming snapshot isolation from concurrent directory swaps.
- At most 4 MiB per file, 10,000 selected declarations/pins/groups, 50,000 physical lock lines, 16,384-character logical lock records, 4,096-character declaration strings, 200-character names, 256-character versions and 128 hash tokens per record. Inputs must be UTF-8 (BOM allowed), with LF or CRLF line boundaries for lock text.
- Does not evaluate platform/Python version markers, package extras/transitive closure, unselected groups, dependency groups defined by other tools, build-system requirements, Poetry/uv/Pipenv/PEP 751 lock structures, package index identity, available artifacts, signatures, vulnerability status, licenses or actual hash integrity of files not explicitly supplied.
- A pass is a consistency result, not proof of a complete dependency graph or security.

## Testing

```sh
python -m unittest discover -s tests -v
python lock_audit.py pyproject.toml requirements.txt --require-hashes --direct-only --fail-on warning
python lock_audit.py examples/pass/pyproject.toml examples/pass/pins.txt --extra report --require-hashes --direct-only --fail-on warning
```

The included CI workflow uses Ubuntu and Windows on Python 3.11 and 3.13, read-only checkout permissions, explicit job timeouts, SHA-pinned action references and hash-pinned helper installation. Local tests are distinct from remote CI results.

## Project layout

```text
lock_audit.py                          bounded parser, comparisons, CLI
pyproject.toml                         static runtime declaration
requirements.txt                       pinned helper, with distribution digests
tests/test_lock_audit.py               synthetic regression suite
examples/pass/                        synthetic clean and previous-pin fixtures
examples/groups/                      synthetic nested development group fixture
examples/artifact/                    synthetic opaque byte verification fixture
examples/manifest-drift/              synthetic declaration-drift fixture
examples/review/                      synthetic review fixture
docs/OPERATING_GUIDE.md                detailed operator guidance
.github/workflows/tests.yml            multi-platform CI
CHANGELOG.md                           version history
```

## References

- [Python Packaging: pyproject.toml specification](https://packaging.python.org/en/latest/specifications/pyproject-toml/)
- [Python Packaging: dependency groups](https://packaging.python.org/en/latest/specifications/dependency-groups/)
- [Python Packaging: requirement specifiers](https://packaging.python.org/en/latest/specifications/dependency-specifiers/)
- [Packaging version specifiers](https://packaging.pypa.io/en/stable/specifiers.html)
- [pip requirements file format](https://pip.pypa.io/en/stable/reference/requirements-file-format/)
- [pip hash checking guidance](https://pip.pypa.io/en/stable/topics/secure-installs/)
- [Packaging 26.4 distribution fingerprints](https://pypi.org/project/packaging/26.4/)

Developed by [Ayamil](https://ayamilcoders.com/) [Defense](https://github.com/ayamil-defense).


## Cross-pin declared hash reuse

Use `--review-hash-reuse` with the normal explicit local manifest and lock paths. HASH001 flags each distinct pin using a SHA-256 value declared by at least one other pin, once per affected pin. The optional JSON object `hash_reuse_counts` reports distinct declared values, reused values and affected pins; no digest is emitted. Repeated identical tokens inside one pin are not cross-pin reuse. These warnings are review prompts, not proof of tampering or incorrect provenance. Add `--fail-on warning` to gate a release on review findings.


## Require complete artifact coverage (optional)

Use `--require-artifact-coverage` with explicit repeated `--artifact NAME PATH` mappings to require at least one matching supplied artifact for **every current pin**, including unlisted/transitive pins. No filename or artifact discovery occurs. For example:

    python lock_audit.py examples/artifact/pyproject.toml examples/artifact/pins.txt --artifact demo-library examples/artifact/sample.txt --require-artifact-coverage --format json

JSON adds `artifact_coverage` with total, mapped, matched and unverified pin counts (distinct normalized distributions; duplicate mappings do not inflate coverage). If any pin is unverified, the command returns 1 with ARTIFACT003; individual mismatches remain errors even where another mapping matched. Input failures return 2 and null coverage. An empty lock has zero uncovered pins. The existing 32-artifact limit still applies; this is a bounded gate for small reviewed locks, not verification of every platform variant or artifact provenance. Without the flag behavior is unchanged.
