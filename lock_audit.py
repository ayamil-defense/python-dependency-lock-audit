"""Compare explicitly supplied local Python project declarations and pinned lock text."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import json
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import tomllib

try:
    from packaging.requirements import Requirement, InvalidRequirement
    from packaging.utils import canonicalize_name
    from packaging.version import Version, InvalidVersion
except ImportError:
    Requirement = None

VERSION = "1.6.0"
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_PHYSICAL_LINES = 50_000
MAX_RECORDS = 10_000
MAX_RECORD_LENGTH = 16_384
MAX_DECLARATION_LENGTH = 4_096
MAX_NAME_LENGTH = 200
MAX_HASHES_PER_RECORD = 128
MAX_GROUP_DEPTH = 32
MAX_GROUP_STEPS = 50_000
MAX_ARTIFACTS = 32
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 256 * 1024 * 1024
ARTIFACT_CHUNK_BYTES = 64 * 1024
NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
PIN = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*==\s*([^\s]+)(?:\s+(.*))?\Z")
HASH = re.compile(r"--hash=sha256:([0-9a-fA-F]{64})\Z")
COMMENT = re.compile(r"(^|\s)#.*$")
DYNAMIC_FIELDS = frozenset(("dependencies", "optional-dependencies"))


class InputError(ValueError):
    """An input failure that deliberately omits raw values and absolute paths."""

    def __init__(self, source, location, reason):
        super().__init__(reason)
        self.source = source
        self.location = location
        self.reason = reason


@dataclass(frozen=True)
class Declaration:
    name: str
    requirement: Requirement
    location: str


@dataclass(frozen=True)
class Locked:
    name: str
    version: Version
    hashes: frozenset[str]
    line: int


@dataclass(frozen=True)
class Finding:
    code: str
    level: str
    location: str
    lock_line: int | None
    advice: str
    package: str | None = None


def is_reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & 0x400)


def read_text(path: Path, role: str) -> str:
    """Read one explicit ordinary file with stable basic metadata and byte bounds."""
    path = Path(os.path.abspath(path))
    if os.name == "nt" and path.drive.startswith(chr(92) * 2):
        raise InputError(role, None, "UNC/device paths are not supported")
    try:
        for parent in reversed(path.parents):
            st = parent.lstat()
            if not stat.S_ISDIR(st.st_mode) or is_reparse(st):
                raise InputError(role, None, "ordinary parent directories required")
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or is_reparse(before) or before.st_size > MAX_FILE_BYTES:
            raise InputError(role, None, "ordinary file within byte limit required")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or is_reparse(opened)
                    or opened.st_size > MAX_FILE_BYTES
                    or (opened.st_dev, opened.st_ino, opened.st_size)
                    != (before.st_dev, before.st_ino, before.st_size)
                    or (os.name != "nt" and (opened.st_mtime_ns, opened.st_ctime_ns)
                        != (before.st_mtime_ns, before.st_ctime_ns))):
                raise InputError(role, None, "file changed or was too large")
            data = stream.read(MAX_FILE_BYTES + 1)
            after = os.fstat(stream.fileno())
            if (len(data) > MAX_FILE_BYTES or len(data) != opened.st_size
                    or (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    != (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)):
                raise InputError(role, None, "file changed or was too large")
        source = data.decode("utf-8-sig")
        if any(ord(c) < 32 and c not in "\t\n\r" for c in source):
            raise InputError(role, None, "unsupported control character")
        return source
    except (OSError, UnicodeError) as exc:
        raise InputError(role, None, "cannot read a bounded UTF-8 file") from exc


def normalized_name(value, role, loc):
    if not isinstance(value, str) or len(value) > MAX_NAME_LENGTH or not NAME.fullmatch(value):
        raise InputError(role, loc, "invalid distribution or extra name")
    return str(canonicalize_name(value))


def parse_declaration(raw, loc):
    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_DECLARATION_LENGTH:
        raise InputError("manifest", loc, "invalid or oversized requirement")
    if any(ord(c) < 32 for c in raw):
        raise InputError("manifest", loc, "unsupported control character in requirement")
    try:
        requirement = Requirement(raw)
    except (InvalidRequirement, ValueError, RecursionError, OverflowError) as exc:
        raise InputError("manifest", loc, "invalid requirement grammar") from exc
    name = normalized_name(requirement.name, "manifest", loc)
    if requirement.url is not None or requirement.marker is not None:
        raise InputError("manifest", loc, "direct URLs and environment markers are outside this audit")
    if any(spec.operator == "===" for spec in requirement.specifier):
        raise InputError("manifest", loc, "arbitrary equality requirement is outside this audit")
    return Declaration(name, requirement, loc)


def expand_dependency_groups(obj, requested, records):
    """Expand selected local PEP 735 groups with finite work and structural locations."""
    raw = obj.get("dependency-groups", {})
    if not isinstance(raw, dict):
        raise InputError("manifest", "dependency-groups", "expected a table")
    groups = {}
    for i, (name, values) in enumerate(raw.items(), 1):
        loc = f"dependency-groups.group[{i}]"
        if i > MAX_RECORDS:
            raise InputError("manifest", loc, "group limit exceeded")
        normalized = normalized_name(name, "manifest", loc)
        if normalized in groups:
            raise InputError("manifest", loc, "duplicate normalized dependency group name")
        groups[normalized] = (i, values)
    selected = {}
    for i, name in enumerate(requested, 1):
        loc = f"group[{i}]"
        if i > MAX_RECORDS:
            raise InputError("manifest", loc, "selected group limit exceeded")
        normalized = normalized_name(name, "manifest", loc)
        if normalized not in groups:
            raise InputError("manifest", loc, "selected dependency group is not declared")
        selected.setdefault(normalized, None)

    steps = 0
    active = set()
    def expand(name, depth, source):
        nonlocal steps
        steps += 1
        if steps > MAX_GROUP_STEPS or depth > MAX_GROUP_DEPTH:
            raise InputError("manifest", source, "dependency group expansion limit exceeded")
        if name in active:
            raise InputError("manifest", source, "dependency group include cycle")
        if name not in groups:
            raise InputError("manifest", source, "included dependency group is not declared")
        i, values = groups[name]
        prefix = f"dependency-groups.group[{i}]"
        if not isinstance(values, list):
            raise InputError("manifest", prefix, "expected a list of requirements or includes")
        active.add(name)
        try:
            for j, entry in enumerate(values, 1):
                loc = f"{prefix}[{j}]"
                steps += 1
                if steps > MAX_GROUP_STEPS:
                    raise InputError("manifest", loc, "dependency group expansion limit exceeded")
                if isinstance(entry, dict):
                    if set(entry) != {"include-group"}:
                        raise InputError("manifest", loc, "only literal include-group entries are supported")
                    target = normalized_name(entry["include-group"], "manifest", loc)
                    expand(target, depth + 1, loc)
                else:
                    if len(records) >= MAX_RECORDS:
                        raise InputError("manifest", loc, "declaration limit exceeded")
                    records.append(parse_declaration(entry, loc))
        finally:
            active.remove(name)

    for name in selected:
        expand(name, 1, "dependency-groups")


def parse_manifest(source, extras=(), dependency_groups=()):
    try:
        obj = tomllib.loads(source)
    except (ValueError, OverflowError, RecursionError) as exc:
        raise InputError("manifest", None, "invalid or unsupported TOML") from exc
    project = obj.get("project")
    if not isinstance(project, dict):
        raise InputError("manifest", None, "a static [project] table is required")
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list) or any(not isinstance(x, str) for x in dynamic):
        raise InputError("manifest", "project.dynamic", "expected a list of field names")
    if DYNAMIC_FIELDS.intersection(dynamic):
        raise InputError("manifest", "project.dynamic", "dynamic dependency fields are not evaluated")
    raw_groups = project.get("optional-dependencies", {})
    if not isinstance(raw_groups, dict):
        raise InputError("manifest", "project.optional-dependencies", "expected a table")
    groups = {}
    for i, (name, values) in enumerate(raw_groups.items(), 1):
        if i > MAX_RECORDS:
            raise InputError("manifest", "project.optional-dependencies", "group limit exceeded")
        loc = f"project.optional-dependencies.group[{i}]"
        normalized = normalized_name(name, "manifest", loc)
        if normalized in groups:
            raise InputError("manifest", loc, "duplicate normalized extra name")
        if not isinstance(values, list):
            raise InputError("manifest", loc, "expected a list of requirements")
        groups[normalized] = (i, values)

    selected = []
    for i, name in enumerate(extras, 1):
        if i > MAX_RECORDS:
            raise InputError("manifest", None, "selected extra limit exceeded")
        loc = f"extra[{i}]"
        normalized = normalized_name(name, "manifest", loc)
        if normalized not in groups:
            raise InputError("manifest", loc, "selected extra is not declared")
        if normalized not in selected:
            selected.append(normalized)

    records = []
    def add(values, prefix):
        if not isinstance(values, list):
            raise InputError("manifest", prefix, "expected a list of requirements")
        for i, raw in enumerate(values, 1):
            if len(records) >= MAX_RECORDS:
                raise InputError("manifest", prefix, "declaration limit exceeded")
            records.append(parse_declaration(raw, f"{prefix}[{i}]"))

    add(project.get("dependencies", []), "project.dependencies")
    for extra in selected:
        i, values = groups[extra]
        add(values, f"project.optional-dependencies.group[{i}]")
    if dependency_groups:
        expand_dependency_groups(obj, dependency_groups, records)
    return records, len(selected)


def logical_lines(source):
    """Support only plain records and explicit hash-line continuations."""
    pieces = []
    start = None
    total = 0
    lines = source.split("\n")
    if source.endswith("\n"):
        lines.pop()
    for line_no, physical in enumerate(lines, 1):
        if physical.endswith("\r") and (line_no < len(lines) or source.endswith("\n")):
            physical = physical[:-1]
        if any(c in physical for c in ("\r", "\x85", "\u2028", "\u2029")):
            raise InputError("lock", line_no, "only LF and CRLF line breaks are supported")
        if line_no > MAX_PHYSICAL_LINES:
            raise InputError("lock", line_no, "physical line limit exceeded")
        if len(physical) > MAX_RECORD_LENGTH:
            raise InputError("lock", line_no, "physical line too long")
        text = physical.strip()
        if not text or text.startswith("#"):
            if pieces:
                raise InputError("lock", line_no, "blank or comment inside continued record")
            continue
        loc = line_no if start is None else start
        continued = text.endswith("\\")
        if continued:
            if text.endswith("\\\\") or COMMENT.search(text):
                raise InputError("lock", loc, "unsupported continuation syntax")
            text = text[:-1].rstrip()
            if not text:
                raise InputError("lock", loc, "empty continuation")
        else:
            text = COMMENT.sub("", text).rstrip()
        total += len(text) + 1
        if total > MAX_RECORD_LENGTH:
            raise InputError("lock", loc, "logical record too long")
        pieces.append(text)
        if continued:
            start = loc
        else:
            yield loc, " ".join(pieces)
            pieces = []
            start = None
            total = 0
    if pieces:
        raise InputError("lock", start, "unfinished continuation")


def parse_lock(source):
    locked = {}
    for line, record in logical_lines(source):
        if len(locked) >= MAX_RECORDS:
            raise InputError("lock", line, "lock record limit exceeded")
        match = PIN.fullmatch(record)
        if not match:
            raise InputError("lock", line, "expected one literal name==version record")
        raw_name, raw_version, options = match.groups()
        name = normalized_name(raw_name, "lock", line)
        if len(raw_version) > 256 or raw_version[0] == "=":
            raise InputError("lock", line, "invalid or oversized exact version")
        try:
            version = Version(raw_version)
        except (InvalidVersion, ValueError, OverflowError) as exc:
            raise InputError("lock", line, "invalid PEP 440 version pin") from exc
        hashes = set()
        for index, option in enumerate((options or "").split(), 1):
            if index > MAX_HASHES_PER_RECORD:
                raise InputError("lock", line, "hash token limit exceeded")
            match = HASH.fullmatch(option)
            if not match:
                raise InputError("lock", line, "only SHA-256 hash options are supported")
            hashes.add(match.group(1).lower())
        if name in locked:
            raise InputError("lock", line, "duplicate normalized distribution")
        locked[name] = Locked(name, version, frozenset(hashes), line)
    return locked


def audit(declarations, locked, *, require_hashes=False, direct_only=False, show_names=False):
    findings = []
    names = set()
    def add(code, level, loc, line, advice, name):
        findings.append(Finding(code, level, loc, line, advice, name if show_names else None))
    for declaration in declarations:
        name = declaration.name
        names.add(name)
        pin = locked.get(name)
        if pin is None:
            add("LOCK001", "error", declaration.location, None, "No exact pin for this declaration.", name)
            continue
        try:
            # Deliberately enforce explicit prerelease acceptance for nonfinal pins.
            accepted = declaration.requirement.specifier.contains(
                pin.version, prereleases=bool(declaration.requirement.specifier.prereleases)
            )
        except (ValueError, TypeError, OverflowError) as exc:
            raise InputError("manifest", declaration.location, "cannot compare version constraint") from exc
        if not accepted:
            add("LOCK002", "error", declaration.location, pin.line,
                "Pinned version does not satisfy this declaration and prerelease policy.", name)
        if declaration.requirement.extras:
            add("LOCK003", "warning", declaration.location, pin.line,
                "Dependency extras are declared; their transitive closure is not evaluated.", name)
    unlisted = [pin for name, pin in locked.items() if name not in names]
    hash_policy = require_hashes or any(pin.hashes for pin in locked.values())
    for pin in sorted(locked.values(), key=lambda p: p.line):
        if hash_policy and not pin.hashes:
            add("LOCK004", "error", "lock", pin.line, "No declared SHA-256 hash; obtain reviewed artifact hashes.", pin.name)
        if direct_only and pin.name not in names:
            add("LOCK005", "error", "lock", pin.line, "Pin is outside selected direct declarations under direct-only policy.", pin.name)
    return findings, {"declarations": len(declarations), "distinct_direct": len(names),
                      "locked": len(locked), "unlisted_pins": len(unlisted),
                      "pins_with_hashes": sum(bool(pin.hashes) for pin in locked.values())}


def review_hash_reuse(locked, *, show_names=False):
    """Review exact declared digest reuse between distinct normalized pins."""
    ownership = Counter(digest for pin in locked.values() for digest in pin.hashes)
    reused = {digest for digest, count in ownership.items() if count > 1}
    findings = [
        Finding("HASH001", "warning", "lock", pin.line,
                "A declared SHA-256 value also occurs on another pin; review the artifact mapping.",
                pin.name if show_names else None)
        for pin in sorted(locked.values(), key=lambda x: x.line)
        if pin.hashes & reused
    ]
    return findings, {"distinct_declared_hashes": len(ownership),
                      "reused_hashes": len(reused),
                      "affected_pins": len(findings)}


def compare_baseline(previous, current, *, show_names=False):
    """Review two explicit parsed pin inventories; never resolve or verify artifacts."""
    counts = dict.fromkeys(("added", "removed", "upgraded", "downgraded",
                            "same_version_hash_changed", "unchanged"), 0)
    findings = []
    def add(code, category, before, after, advice):
        counts[category] += 1
        name = (after or before).name if show_names else None
        loc = f"baseline line {before.line}" if before else "baseline"
        findings.append(Finding(code, "warning", loc, after.line if after else None, advice, name))
    for name in sorted(previous.keys() | current.keys()):
        before, after = previous.get(name), current.get(name)
        if before is None:
            add("DRIFT001", "added", before, after, "New pin; confirm the dependency change.")
        elif after is None:
            add("DRIFT002", "removed", before, after, "Removed pin; confirm the dependency change.")
        elif after.version > before.version:
            add("DRIFT003", "upgraded", before, after, "Version increased; review the proposed update.")
        elif after.version < before.version:
            add("DRIFT004", "downgraded", before, after, "Version decreased; confirm the intended rollback.")
        elif after.hashes != before.hashes:
            add("DRIFT005", "same_version_hash_changed", before, after,
                "Hash declarations changed for an equivalent version; review approved artifact fingerprints.")
        else:
            counts["unchanged"] += 1
    return findings, counts


def hash_local_artifact(path, location, remaining):
    """Hash opaque bytes from one explicit file, without opening archive members."""
    role = "artifact"
    path = Path(os.path.abspath(path))
    if os.name == "nt" and path.drive.startswith(chr(92) * 2):
        raise InputError(role, location, "UNC/device paths are not supported")
    limit = min(MAX_ARTIFACT_BYTES, remaining)
    try:
        for parent in reversed(path.parents):
            st = parent.lstat()
            if not stat.S_ISDIR(st.st_mode) or is_reparse(st):
                raise InputError(role, location, "ordinary parent directories required")
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or is_reparse(before) or before.st_size > limit:
            raise InputError(role, location, "ordinary file within artifact byte budgets required")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_BINARY", 0)
        digest = hashlib.sha256()
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or is_reparse(opened)
                    or opened.st_size > limit
                    or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
                raise InputError(role, location, "artifact changed or exceeded a byte budget")
            size = 0
            while True:
                chunk = stream.read(min(ARTIFACT_CHUNK_BYTES, limit - size + 1))
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise InputError(role, location, "artifact exceeded a byte budget")
                digest.update(chunk)
            after = os.fstat(stream.fileno())
            if (size != opened.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    != (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)):
                raise InputError(role, location, "artifact changed during read")
        return digest.hexdigest(), size
    except (OSError, ValueError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError(role, location, "cannot hash a bounded local artifact") from exc


def verify_artifacts(requested, locked, *, show_names=False, coverage=None):
    """Compare operator-mapped artifact bytes to hashes from the selected pin."""
    counts = dict.fromkeys(("supplied", "matched", "mismatched", "no_declared_hash"), 0)
    if len(requested) > MAX_ARTIFACTS:
        raise InputError("artifact", None, "artifact count limit exceeded")
    validated = []
    for index, (raw_name, path) in enumerate(requested, 1):
        loc = f"artifact[{index}]"
        name = normalized_name(raw_name, "artifact", loc)
        if name not in locked:
            raise InputError("artifact", loc, "selected distribution is not pinned")
        validated.append((loc, name, path))
    findings = []
    remaining = MAX_TOTAL_ARTIFACT_BYTES
    matched_pins = set()
    for loc, name, path in validated:
        pin = locked[name]
        digest, size = hash_local_artifact(path, loc, remaining)
        remaining -= size
        counts["supplied"] += 1
        if not pin.hashes:
            counts["no_declared_hash"] += 1
            findings.append(Finding("ARTIFACT001", "error", loc, pin.line,
                                    "Mapped pin has no declared SHA-256 hash.", name if show_names else None))
        elif digest not in pin.hashes:
            counts["mismatched"] += 1
            findings.append(Finding("ARTIFACT002", "error", loc, pin.line,
                                    "Supplied artifact bytes do not match any hash declared for the mapped pin.",
                                    name if show_names else None))
        else:
            counts["matched"] += 1
            matched_pins.add(name)
    if coverage is not None:
        mapped = {name for _, name, _ in validated}
        coverage.update(total_pins=len(locked), mapped_pins=len(mapped),
                        matched_pins=len(matched_pins), unverified_pins=len(locked) - len(matched_pins))
        for name in sorted(locked.keys() - matched_pins):
            findings.append(Finding("ARTIFACT003", "error", "artifact coverage", locked[name].line,
                                    "No supplied artifact matched a declared digest for this pin.",
                                    name if show_names else None))
    return findings, counts


def compare_manifest_baseline(previous, current, *, show_names=False):
    """Compare selected declaration multisets without resolving or inferring ranges."""
    def index(records, role):
        groups = {}
        for declaration in records:
            req = declaration.requirement
            extras = frozenset(normalized_name(extra, role, declaration.location)
                               for extra in req.extras)
            # Packaging equality normalizes specifier order and supported version spellings.
            # Retain repeated declarations: do not conflate separate literal constraints.
            signature = (frozenset(req.specifier), extras)
            if declaration.name not in groups:
                groups[declaration.name] = (Counter(), declaration.location)
            groups[declaration.name][0][signature] += 1
        return groups

    before, after = index(previous, "baseline-manifest"), index(current, "manifest")
    counts = dict.fromkeys(("added", "removed", "changed", "unchanged"), 0)
    findings = []
    def add(code, category, name, location, advice):
        counts[category] += 1
        findings.append(Finding(code, "warning", location, None, advice,
                                name if show_names else None))
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name), after.get(name)
        if old is None:
            add("DECL001", "added", name, new[1], "New selected direct declaration; confirm the manifest change.")
        elif new is None:
            add("DECL002", "removed", name, "baseline manifest: " + old[1],
                "Selected direct declaration removed; confirm intended scope.")
        elif old[0] != new[0]:
            add("DECL003", "changed", name, new[1],
                "Selected constraint, requested extra or declaration count changed; review the old and new manifest.")
        else:
            counts["unchanged"] += 1
    return findings, counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="explicit authorized pyproject.toml path")
    parser.add_argument("lock", type=Path, help="explicit authorized narrow pinned requirements file")
    parser.add_argument("--artifact", nargs=2, action="append", default=[], metavar=("NAME", "PATH"),
                        help="check explicit local artifact bytes against a named current pin; repeat")
    parser.add_argument("--require-artifact-coverage", action="store_true",
                        help="require at least one explicitly supplied matching artifact for every current pin")
    parser.add_argument("--baseline-manifest", type=Path, help="compare selected declarations with one explicit earlier manifest")
    parser.add_argument("--baseline-lock", type=Path, help="compare one explicit older pin file; report review warnings for drift")
    parser.add_argument("--extra", action="append", default=[], help="include one named optional dependency group; repeat")
    parser.add_argument("--group", action="append", default=[], help="include a named local PEP 735 dependency group; repeat")
    parser.add_argument("--require-hashes", action="store_true", help="require at least one SHA-256 declaration per pin, even when none are hashed")
    parser.add_argument("--direct-only", action="store_true", help="reject pins beyond selected direct declarations")
    parser.add_argument("--review-hash-reuse", action="store_true", help="review declared SHA-256 reuse across distinct pins")
    parser.add_argument("--show-names", action="store_true", help="include normalized package names (may be private)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=("error", "warning"), default="error")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    findings = []
    counts = None
    selected = None
    failure = None
    baseline_counts = None
    artifact_counts = None
    artifact_coverage = {} if args.require_artifact_coverage else None
    manifest_drift_counts = None
    hash_reuse_counts = None
    try:
        if Requirement is None:
            raise InputError("tool", None, "install the pinned packaging dependency first")
        declarations, selected = parse_manifest(read_text(args.manifest, "manifest"), args.extra, args.group)
        locked = parse_lock(read_text(args.lock, "lock"))
        if args.baseline_lock is not None:
            try:
                previous = parse_lock(read_text(args.baseline_lock, "baseline"))
            except InputError as exc:
                raise InputError("baseline", exc.location, exc.reason) from exc
            drift, baseline_counts = compare_baseline(previous, locked, show_names=args.show_names)
        findings, counts = audit(declarations, locked, require_hashes=args.require_hashes,
                                direct_only=args.direct_only, show_names=args.show_names)
        if args.baseline_lock is not None:
            findings.extend(drift)
        if args.baseline_manifest is not None:
            try:
                prior_declarations, _ = parse_manifest(read_text(args.baseline_manifest, "baseline-manifest"),
                                                       args.extra, args.group)
            except InputError as exc:
                raise InputError("baseline-manifest", exc.location, exc.reason) from exc
            declaration_drift, manifest_drift_counts = compare_manifest_baseline(
                prior_declarations, declarations, show_names=args.show_names)
            findings.extend(declaration_drift)
        if args.review_hash_reuse:
            reuse_findings, hash_reuse_counts = review_hash_reuse(locked, show_names=args.show_names)
            findings.extend(reuse_findings)
        if args.artifact or args.require_artifact_coverage:
            artifact_findings, artifact_counts = verify_artifacts(args.artifact, locked, show_names=args.show_names, coverage=artifact_coverage)
            findings.extend(artifact_findings)
    except InputError as exc:
        failure = {"source": exc.source, "location": exc.location, "message": exc.reason}
        findings, counts, baseline_counts, artifact_counts, manifest_drift_counts = [], None, None, None, None
        hash_reuse_counts = None
        artifact_coverage = None
        selected = None
    severity = {level: sum(f.level == level for f in findings) for level in ("error", "warning")}
    exit_code = 2 if failure else int(bool(severity["error"] or (args.fail_on == "warning" and severity["warning"])))
    if args.format == "json":
        report = {"schema": 1, "complete": failure is None, "counts": counts,
                          "selected_extra_count": selected, "severity": severity,
                          "findings": [asdict(f) for f in findings], "input_error": failure,
                          "exit_code": exit_code}
        if args.review_hash_reuse:
            report["hash_reuse_counts"] = hash_reuse_counts
        if args.baseline_manifest is not None:
            report["manifest_drift_counts"] = manifest_drift_counts
        if args.artifact or args.require_artifact_coverage:
            report["artifact_counts"] = artifact_counts
        if args.require_artifact_coverage:
            report["artifact_coverage"] = artifact_coverage
        if args.baseline_lock is not None:
            report["baseline_counts"] = baseline_counts
        if args.group:
            report["selected_group_count"] = None if failure else len({canonicalize_name(name) for name in args.group})
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        if failure:
            print(f"INPUT {failure['source']} {failure['location']}: {failure['message']}")
        else:
            for f in findings:
                line = f"; lock line {f.lock_line}" if f.lock_line is not None else ""
                name = f"; package {f.package}" if f.package else ""
                print(f"{f.level.upper()} {f.code} {f.location}{line}{name}: {f.advice}")
            print(f"Declarations: {counts['declarations']}; distinct direct: {counts['distinct_direct']}; pinned: {counts['locked']}; unlisted: {counts['unlisted_pins']}.")
            print(f"Pins with hashes: {counts['pins_with_hashes']}; errors: {severity['error']}; warnings: {severity['warning']}.")
        if args.group and failure is None:
            print(f"Selected dependency groups: {len({canonicalize_name(name) for name in args.group})}.")
        if hash_reuse_counts is not None:
            print("Hash reuse: " + "; ".join(f"{key}={value}" for key, value in hash_reuse_counts.items()) + ".")
        if artifact_counts is not None:
            print("Artifacts: " + "; ".join(f"{key}={value}" for key, value in artifact_counts.items()) + ".")
        if artifact_coverage is not None:
            print("Artifact coverage: " + "; ".join(f"{key}={value}" for key, value in artifact_coverage.items()) + ".")
        if manifest_drift_counts is not None:
            print("Manifest drift: " + "; ".join(f"{key}={value}" for key, value in manifest_drift_counts.items()) + ".")
        if baseline_counts is not None:
            print("Baseline drift: " + "; ".join(f"{key}={value}" for key, value in baseline_counts.items()) + ".")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
