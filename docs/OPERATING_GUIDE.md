# Operating guide

## 1 · Prepare a bounded review

Use explicit ordinary local UTF-8 manifest and pin files belonging to a project you own or have permission to review. The manifest must use static PEP 621 project fields; the pin text must use the narrow literal grammar described in the main README. Do not pass credentials, package repository configuration, unrelated system paths, network mounts or directory trees. The helper neither follows include lines nor resolves external references.

Install the single helper dependency using your approved package index or a pre-provisioned local Python 3.11+ environment. The included runtime requirements file carries two SHA-256 distribution fingerprints from the official Packaging 26.4 PyPI release. Package installation is separate from audit execution. Never install the synthetic example pin sets.

## Optional artifact integrity gate

Pass an explicitly authorized local artifact with `--artifact NAME PATH`. Repeat for each reviewed file. The operator supplies the association to a current pin; the tool does not read archive metadata or infer identity. File bytes are hashed as opaque data, compared with one of the mapped pin's SHA-256 declarations, and discarded. No extraction, package execution, installation, discovery, or network access occurs.

```powershell
.\.venv\Scripts\python.exe lock_audit.py examples\artifact\pyproject.toml examples\artifact\pins.txt --artifact demo-library examples\artifact\sample.txt --format json
```

The synthetic text fixture exits 0. A mismatch or missing pin hash exits 1; unknown pin, unreadable/unstable artifact, link or exceeded byte budget exits 2. Maximum 32 explicit artifacts, each 64 MiB, total 256 MiB. Reports show positional findings and aggregate counts, not paths, digest values, file bytes or package names unless names are requested. A match is not proof of package provenance, identity or safety.

## Compare selected declarations with a previous manifest

To check policy changes even when lock versions have not moved, provide `--baseline-manifest PATH`. Use exactly the same selected optional and development groups for both snapshots. Both snapshots are parsed and validated; an unsupported baseline or absent selected group gives an incomplete audit.

```powershell
.\.venv\Scripts\python.exe lock_audit.py examples\manifest-drift\pyproject.toml examples\manifest-drift\pins.txt --baseline-manifest examples\manifest-drift\previous.toml --fail-on warning --format json
```

The fixture reports one changed declaration; exit 1 with the warning gate. Counts are by normalized name, not individual declarations. Parsed specifier sets, requested extras and duplicate multiplicity are compared without inferring range equivalence or behavior. Reports omit raw values and paths. This complements the existing baseline lock comparison and does not infer upgrades, risk or resolution results from declaration changes.

## 2 · Select the review policy

Run a base check:

```sh
python lock_audit.py /path/to/project/pyproject.toml /path/to/project/pins.txt
```

Use `--extra NAME` for each optional dependency group intentionally included in your lock scope. Unselected groups are outside review. Multiple declarations for the same canonical name are handled independently, so the pin must satisfy all chosen constraints.

When any record contains a hash, all pins must have a valid SHA-256 declaration. Add `--require-hashes` to enforce this even when none currently contain hashes. The tool accepts SHA-256 syntax only; it does not verify a package artifact or assert that any declared digest is genuine.

Default policy permits pins beyond the selected direct dependencies. Do not treat these as unnecessary packages; they may be transitive. Set `--direct-only` only when the input is deliberately a direct-only pin list.

### Include development dependencies

Run `--group NAME` for each explicitly selected local PEP 735 group, in addition to base project requirements and any `--extra` groups. For example:

```sh
python lock_audit.py examples/groups/pyproject.toml examples/groups/pins.txt --group dev --direct-only --require-hashes --fail-on warning
```

The synthetic fixture combines a base requirement with a selected development group and a nested literal include. Normalized group names are unique, and repeated requirements remain independently checked. Missing references, invalid reachable items, cycles and depth/work limits cause incomplete exit 2. Unknown formats, environment markers and direct URLs remain outside this audit. The parser requires a static project table and never runs tasks or installs development packages.

### Review changes against a prior pin snapshot

```sh
python lock_audit.py examples/pass/pyproject.toml examples/pass/pins.txt --extra report --baseline-lock examples/pass/baseline-pins.txt --fail-on warning
```

The baseline must be an explicit ordinary file in exactly the same supported pin grammar. Compare files with a consistent target and intended scope. A baseline need not satisfy today's manifest; only the current file is checked for current manifest consistency. All added/removed/version-up/version-down/equivalent-version hash-set-change findings (DRIFT001–005) are warnings, so the sample returns 1 with the strict gate and 0 by default. Counts are mutually exclusive; changed versions take precedence over hash drift. A stable equivalent version and equal digest set is unchanged. Do not infer security, package provenance or appropriateness from a change, and do not automatically remove, install, or downgrade packages. Baseline parse errors return exit 2 without partial findings.

## 3 · Interpret findings

Locate the 1-based manifest declaration position and, when provided, the first physical line number of the lock record. An extra group position is its order in the optional-dependencies table, not its name. `--show-names` includes distribution names when desired; default output avoids exposing names.

- LOCK001: locate the missing pin. Review and regenerate your pins using your authorized dependency-management workflow.
- LOCK002: reconcile the selected requirement and the exact pin. This check uses packaging's PEP 440 semantics but does not select an alternative.
- LOCK003: inspect additional dependencies associated with the requested extras separately.
- LOCK004: review the source and integrity of each approved artifact before recording a hash. Do not invent or copy an unverified digest.
- LOCK005: verify the selected direct-only scope. Do not delete a potentially valid transitive pin on this result alone.

Unsupported input fails with exit 2 and no partial policy report. In particular, a marker or dynamic declaration is not treated as inactive. Use an independently reviewed local input conforming to this tool's subset, or a suitable separate authorized resolver workflow.

## 4 · Save and compare a privacy-aware report

```sh
python lock_audit.py /path/to/pyproject.toml /path/to/pins.txt --require-hashes --format json > audit-report.json
```

On PowerShell, call `.\.venv\Scripts\python.exe` directly; inspect `$LASTEXITCODE` after execution. On POSIX shells, inspect `$?`. Use the same local policy switches and same reviewed input selection on subsequent runs.

JSON schema 1:

- `complete` indicates whether all supplied inputs were successfully processed.
- `counts`: number of selected declaration records, distinct direct distributions, pinned records, unlisted pins and pins with declared hashes; null on input failure.
- `baseline_counts` (only if requested): added, removed, upgraded, downgraded, same_version_hash_changed, unchanged; null on incomplete audit.
- `selected_group_count` (only with `--group`): distinct explicitly selected group names, null on incomplete audit; included groups are not counted as explicit selections.
- `selected_extra_count`: number of distinct explicit extra groups.
- `severity`: error and warning counts.
- `findings`: fixed advice, code, level, structural location, optional lock line and optional normalized package name.
- `input_error`: sanitized source, location and explanation; null on success.
- `exit_code`: 0 pass, 1 policy threshold failed, 2 incomplete or invalid input.

Keep reports private unless sharing is authorized. Even structural locations or counts may reveal aspects of project configuration. No raw requirements, URLs, absolute input paths, pin versions or digest values are read into the report.

## 5 · Validate the helper before changes

```sh
python -m unittest discover -s tests -v
python lock_audit.py pyproject.toml requirements.txt --require-hashes --direct-only --fail-on warning
python lock_audit.py examples/pass/pyproject.toml examples/pass/pins.txt --extra report --require-hashes --direct-only --fail-on warning
python lock_audit.py examples/review/pyproject.toml examples/review/pins.txt --require-hashes
```

The last command intentionally returns 1. Retain synthetic regression cases for the supported parser subset. Do not widen the scope into package retrieval, credential parsing, external scanning, automated package modification or execution. Follow the official specifications linked in the main README.

### Cross-pin hash review

Add `--review-hash-reuse` to the usual command; treat HASH001 as a review prompt. No hashes or unrequested names are printed, and no artifact is read unless explicitly supplied using the existing artifact option.


## Require complete artifact coverage (optional)

Use `--require-artifact-coverage` with explicit repeated `--artifact NAME PATH` mappings to require at least one matching supplied artifact for **every current pin**, including unlisted/transitive pins. No filename or artifact discovery occurs. For example:

    python lock_audit.py examples/artifact/pyproject.toml examples/artifact/pins.txt --artifact demo-library examples/artifact/sample.txt --require-artifact-coverage --format json

JSON adds `artifact_coverage` with total, mapped, matched and unverified pin counts (distinct normalized distributions; duplicate mappings do not inflate coverage). If any pin is unverified, the command returns 1 with ARTIFACT003; individual mismatches remain errors even where another mapping matched. Input failures return 2 and null coverage. An empty lock has zero uncovered pins. The existing 32-artifact limit still applies; this is a bounded gate for small reviewed locks, not verification of every platform variant or artifact provenance. Without the flag behavior is unchanged.
