import contextlib
import io
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import lock_audit as a

HASH = "a" * 64
MANIFEST = '[project]\nname="synthetic"\ndependencies=["demo-lib>=1,<2"]\n'
PINS = "demo-lib==1.2\n"


class ManifestTests(unittest.TestCase):
    def test_basic(self):
        decl, count = a.parse_manifest(MANIFEST)
        self.assertEqual((decl[0].name, count), ("demo-lib", 0))

    def test_canonical_name(self):
        decl, _ = a.parse_manifest(MANIFEST.replace("demo-lib", "Demo_LIB"))
        self.assertEqual(decl[0].name, "demo-lib")

    def test_static_empty(self):
        self.assertEqual(a.parse_manifest('[project]\nname="synthetic"\n'), ([], 0))

    def test_optional_extra(self):
        data = MANIFEST + '[project.optional-dependencies]\n"Report_View" = ["demo-renderer>=2"]\n'
        self.assertEqual(len(a.parse_manifest(data)[0]), 1)
        decl, count = a.parse_manifest(data, ["report-view", "Report_View"])
        self.assertEqual((len(decl), count), (2, 1))
        self.assertIn("group[1]", decl[1].location)

    def test_missing_extra(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest(MANIFEST, ["not-declared"])

    def test_duplicate_extra_name(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest(MANIFEST + '[project.optional-dependencies]\nfoo_bar=[]\nfoo-bar=[]\n')

    def test_unknown_manifest_structure(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest("[tool.custom]\nitems=[]")

    def test_invalid_toml(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest("[project\n")

    def test_dynamic(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest('[project]\nname="synthetic"\ndynamic=["dependencies"]')

    def test_wrong_type(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest('[project]\ndependencies="demo-lib"')

    def test_nonstring_requirement(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest('[project]\ndependencies=[1]')

    def test_invalid_requirement(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest('[project]\ndependencies=["demo-lib ~~ 1"]')

    def test_url_rejected(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest('[project]\ndependencies=["demo-lib @ https://example.invalid/demo.whl"]')

    def test_marker_rejected(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest("[project]\ndependencies=['demo-lib; python_version > \"3.10\"']")

    def test_arbitrary_equality_rejected(self):
        with self.assertRaises(a.InputError):
            a.parse_manifest('[project]\ndependencies=["demo-lib===custom"]')

    def test_bound_declaration_count(self):
        with patch.object(a, "MAX_RECORDS", 1):
            with self.assertRaises(a.InputError):
                a.parse_manifest('[project]\ndependencies=["one","two"]')


class LockTests(unittest.TestCase):
    def test_basic(self):
        result = a.parse_lock(PINS)
        self.assertEqual(str(result["demo-lib"].version), "1.2")

    def test_spaces_and_comments(self):
        result = a.parse_lock("# comment\n\nDemo_LIB == 1.2 # note")
        self.assertEqual(result["demo-lib"].line, 3)

    def test_hash(self):
        result = a.parse_lock(f"demo-lib==1.2 --hash=sha256:{HASH}")
        self.assertEqual(result["demo-lib"].hashes, {HASH})

    def test_continuations(self):
        slash = chr(92)
        source = f"demo-lib==1.2 {slash}\n  --hash=sha256:{HASH} {slash}\n  --hash=sha256:{'B'*64}\n"
        result = a.parse_lock(source)
        self.assertEqual((result["demo-lib"].line, len(result["demo-lib"].hashes)), (1, 2))

    def test_repeated_hash_token(self):
        result = a.parse_lock(f"demo-lib==1.2 --hash=sha256:{HASH} --hash=sha256:{HASH}")
        self.assertEqual(len(result["demo-lib"].hashes), 1)

    def test_empty_lock(self):
        self.assertEqual(a.parse_lock("# none\n"), {})

    def test_marker_rejected(self):
        with self.assertRaises(a.InputError):
            a.parse_lock("demo-lib==1.2; python_version>'3.10'")

    def test_wildcard_rejected(self):
        with self.assertRaises(a.InputError):
            a.parse_lock("demo-lib==1.*")

    def test_duplicate_name(self):
        with self.assertRaises(a.InputError):
            a.parse_lock("demo-lib==1.2\nDemo_Lib==1.2")

    def test_unpinned(self):
        with self.assertRaises(a.InputError):
            a.parse_lock("demo-lib>=1.2")

    def test_direct_url_or_file_rejected(self):
        for source in ("demo-lib @ https://example.invalid/demo.whl", "./local.whl", "-e ./local"):
            with self.subTest(source=source), self.assertRaises(a.InputError):
                a.parse_lock(source)

    def test_global_options_and_includes_rejected(self):
        for source in ("-r another.txt", "-c another.txt", "--index-url https://example.invalid", "--require-hashes"):
            with self.subTest(source=source), self.assertRaises(a.InputError):
                a.parse_lock(source)

    def test_invalid_hash_algorithm_and_length(self):
        for h in ("md5:" + HASH, "sha256:abc", "sha256:" + "z" * 64):
            with self.subTest(h=h), self.assertRaises(a.InputError):
                a.parse_lock("demo-lib==1.2 --hash=" + h)

    def test_extras_in_lock_rejected(self):
        with self.assertRaises(a.InputError):
            a.parse_lock("demo-lib[extra]==1.2")

    def test_unfinished_continuation(self):
        with self.assertRaises(a.InputError):
            a.parse_lock("demo-lib==1.2 " + chr(92))

    def test_blank_in_continuation(self):
        with self.assertRaises(a.InputError):
            a.parse_lock("demo-lib==1.2 " + chr(92) + "\n\n")

    def test_hash_token_limit(self):
        with patch.object(a, "MAX_HASHES_PER_RECORD", 1):
            with self.assertRaises(a.InputError):
                a.parse_lock(f"demo-lib==1.2 --hash=sha256:{HASH} --hash=sha256:{HASH}")

    def test_lock_record_limit(self):
        with patch.object(a, "MAX_RECORDS", 1):
            with self.assertRaises(a.InputError):
                a.parse_lock("one==1\ntwo==2")

    def test_line_limit(self):
        with patch.object(a, "MAX_PHYSICAL_LINES", 1):
            with self.assertRaises(a.InputError):
                a.parse_lock("# comment\ndemo-lib==1.2")

    def test_record_length_limit(self):
        with patch.object(a, "MAX_RECORD_LENGTH", 15):
            with self.assertRaises(a.InputError):
                a.parse_lock("demo-library-long==1.2")

    def test_crlf_supported(self):
        result = a.parse_lock("# fixture\r\ndemo-lib==1.2\r\n")
        self.assertEqual(result["demo-lib"].line, 2)

    def test_unusual_line_separator_rejected(self):
        for mark in ("\r", "\x85", "\u2028", "\u2029"):
            with self.subTest(mark=mark), self.assertRaises(a.InputError):
                a.parse_lock("one==1" + mark + "two==2")

    def test_valid_pep440_epoch_and_local(self):
        self.assertEqual(str(a.parse_lock("demo-lib==1!2.0+local")["demo-lib"].version), "1!2.0+local")


class AuditTests(unittest.TestCase):
    def verify(self, manifest=MANIFEST, pins=PINS, **kwargs):
        declarations, _ = a.parse_manifest(manifest)
        return a.audit(declarations, a.parse_lock(pins), **kwargs)

    def test_match(self):
        findings, counts = self.verify()
        self.assertEqual((findings, counts["distinct_direct"]), ([], 1))

    def test_missing(self):
        self.assertEqual([f.code for f in self.verify(pins="")[0]], ["LOCK001"])

    def test_version_mismatch(self):
        findings, _ = self.verify(pins="demo-lib==2.1")
        self.assertEqual((findings[0].code, findings[0].lock_line), ("LOCK002", 1))

    def test_repeated_direct_constraints_all_checked(self):
        manifest = '[project]\ndependencies=["demo-lib>=1","Demo_Lib<1.5"]'
        findings, counts = self.verify(manifest, "demo-lib==1.8")
        self.assertEqual((counts["distinct_direct"], len(findings), findings[0].location),
                         (1, 1, "project.dependencies[2]"))

    def test_soft_transitive_counts(self):
        findings, counts = self.verify(pins=PINS + "transitive-demo==1")
        self.assertEqual((findings, counts["unlisted_pins"]), ([], 1))

    def test_direct_only(self):
        findings, _ = self.verify(pins=PINS + "transitive-demo==1", direct_only=True)
        self.assertEqual([f.code for f in findings], ["LOCK005"])

    def test_require_hash(self):
        self.assertEqual([f.code for f in self.verify(require_hashes=True)[0]], ["LOCK004"])

    def test_hash_policy_applies_unlisted(self):
        findings, _ = self.verify(pins=f"demo-lib==1.2 --hash=sha256:{HASH}\nunlisted==1", require_hashes=True)
        self.assertEqual((findings[0].code, findings[0].lock_line), ("LOCK004", 2))

    def test_partial_hashes_fail_without_flag(self):
        findings, _ = self.verify(pins=f"demo-lib==1.2 --hash=sha256:{HASH}\nunlisted==1")
        self.assertEqual([f.code for f in findings], ["LOCK004"])

    def test_extra_on_requirement_warning(self):
        findings, _ = self.verify(manifest=MANIFEST.replace("demo-lib>=1", "demo-lib[feature]>=1"))
        self.assertEqual([f.code for f in findings], ["LOCK003"])

    def test_prerelease_implicit_rejected(self):
        self.assertEqual([f.code for f in self.verify(pins="demo-lib==1.2rc1")[0]], ["LOCK002"])

    def test_prerelease_explicit_allowed(self):
        findings, _ = self.verify(manifest=MANIFEST.replace(">=1,<2", ">=1.2rc1,<2"), pins="demo-lib==1.2rc1")
        self.assertEqual(findings, [])

    def test_names_redacted(self):
        self.assertIsNone(self.verify(pins="")[0][0].package)
        self.assertEqual(self.verify(pins="", show_names=True)[0][0].package, "demo-lib")


class DependencyGroupTests(unittest.TestCase):
    def parse(self, groups, requested=("dev",), extras=()):
        return a.parse_manifest(MANIFEST + "\n[dependency-groups]\n" + groups, extras, requested)[0]

    def test_default_ignores_group_table(self):
        self.assertEqual(len(self.parse('dev = [12]', ())), 1)

    def test_nested_includes_preserve_order_and_repeated_constraints(self):
        declarations = self.parse('dev = ["second>=2", {include-group="base"}, "third"]\nbase = ["second<3"]')
        self.assertEqual([x.name for x in declarations], ["demo-lib", "second", "second", "third"])
        findings, _ = a.audit(declarations, a.parse_lock("demo-lib==1.2\nsecond==3\nthird==1"))
        self.assertEqual([x.code for x in findings], ["LOCK002"])
        self.assertEqual(findings[0].location, "dependency-groups.group[2][1]")

    def test_normalized_selection_deduplicated(self):
        self.assertEqual(len(self.parse('DEV_Test = ["second"]', ("dev-test", "DEV.test"))), 2)

    def test_duplicate_normalized_group_rejected(self):
        with self.assertRaises(a.InputError):
            self.parse('dev = []\nDEV = []')

    def test_includes_repeated_in_distinct_branches(self):
        result = self.parse('dev = [{include-group="base"}, {include-group="base"}]\nbase = ["second"]')
        self.assertEqual([x.name for x in result], ["demo-lib", "second", "second"])

    def test_missing_group(self):
        for source in ('other = []', 'dev = [{include-group="missing"}]'):
            with self.subTest(source=source), self.assertRaises(a.InputError):
                self.parse(source)

    def test_cycles(self):
        for source in ('dev = [{include-group="DEV"}]', 'dev = [{include-group="base"}]\nbase = [{include-group="dev"}]'):
            with self.subTest(source=source), self.assertRaises(a.InputError):
                self.parse(source)

    def test_unknown_or_malformed_items(self):
        for source in ('dev = "second"', 'dev = [42]', 'dev = [{other="base"}]',
                       'dev = [{include-group="base", other="x"}]', 'dev = [{include-group=3}]'):
            with self.subTest(source=source), self.assertRaises(a.InputError):
                self.parse(source)

    def test_markers_still_rejected(self):
        with self.assertRaises(a.InputError):
            self.parse("""dev = ['second; python_version>"3.10"']""")

    def test_unselected_items_not_expanded(self):
        self.assertEqual(len(self.parse('dev = ["second"]\nunused = [{include-group="missing"}]')), 2)

    def test_depth_limit(self):
        with patch.object(a, "MAX_GROUP_DEPTH", 1), self.assertRaises(a.InputError):
            self.parse('dev = [{include-group="base"}]\nbase = []')

    def test_work_limit_with_empty_includes(self):
        with patch.object(a, "MAX_GROUP_STEPS", 3), self.assertRaises(a.InputError):
            self.parse('dev = [{include-group="base"}, {include-group="base"}]\nbase = []')

    def test_declaration_limit_counts_base(self):
        with patch.object(a, "MAX_RECORDS", 2), self.assertRaises(a.InputError):
            self.parse('dev = ["second", "third"]')


class BaselineTests(unittest.TestCase):
    def compare(self, old, new, **kwargs):
        return a.compare_baseline(a.parse_lock(old), a.parse_lock(new), **kwargs)

    def test_all_drift_categories(self):
        old = f"removed==1\nup==1\ndown==2\nhash==1 --hash=sha256:{HASH}\nstable==1"
        new = "added==1\nup==2\ndown==1\nhash==1\nstable==1.0"
        findings, counts = self.compare(old, new)
        self.assertEqual(set(f.code for f in findings), {f"DRIFT00{i}" for i in range(1, 6)})
        self.assertEqual(set(counts.values()), {1})
        self.assertTrue(all(f.level == "warning" and f.package is None for f in findings))

    def test_semantically_equal_normalized_versions_and_names(self):
        self.assertEqual(self.compare("Demo_Lib==1.0", "demo-lib==1.0.0")[0], [])

    def test_hash_order_and_case_ignored(self):
        other = "b" * 64
        old = f"item==1 --hash=sha256:{HASH} --hash=sha256:{other}"
        new = f"item==1 --hash=sha256:{other.upper()} --hash=sha256:{HASH.upper()}"
        self.assertEqual(self.compare(old, new)[0], [])

    def test_version_change_not_double_counted_by_hash(self):
        findings, counts = self.compare(f"item==1 --hash=sha256:{HASH}", "item==2")
        self.assertEqual([f.code for f in findings], ["DRIFT003"])
        self.assertEqual(counts["same_version_hash_changed"], 0)

    def test_explicit_names_and_locations(self):
        findings, _ = self.compare("# old\nDemo_Lib==1", "# new\n# line\ndemo-lib==2", show_names=True)
        self.assertEqual((findings[0].package, findings[0].location, findings[0].lock_line),
                         ("demo-lib", "baseline line 2", 3))

    def test_empty_baselines(self):
        self.assertEqual(self.compare("", "")[1]["unchanged"], 0)
        self.assertEqual(self.compare("", "item==1")[1]["added"], 1)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.manifest = root / "sample.toml"
        self.lock = root / "pins.txt"
        self.manifest.write_text(MANIFEST, encoding="utf-8")
        self.lock.write_text(PINS, encoding="utf-8")

    def cli(self, *args):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = a.main([str(self.manifest), str(self.lock), "--format", "json", *args])
        return code, json.loads(stream.getvalue())

    def test_pass(self):
        code, report = self.cli()
        self.assertEqual((code, report["complete"], report["schema"]), (0, True, 1))

    def test_groups_only_opt_in(self):
        self.assertNotIn("selected_group_count", self.cli()[1])
        self.manifest.write_text(MANIFEST + '\n[dependency-groups]\ndev = ["second"]', encoding="utf-8")
        code, report = self.cli("--group", "dev")
        self.assertEqual((code, report["selected_group_count"], report["findings"][0]["code"]), (1, 1, "LOCK001"))
        self.assertNotIn("second", json.dumps(report))

    def test_invalid_group_fails_closed(self):
        code, report = self.cli("--group", "PRIVATE-MARKER")
        self.assertEqual((code, report["complete"], report["selected_group_count"]), (2, False, None))
        self.assertNotIn("PRIVATE-MARKER", json.dumps(report))

    def test_baseline_only_opt_in(self):
        self.assertNotIn("baseline_counts", self.cli()[1])

    def test_baseline_warning_threshold(self):
        old = self.lock.with_name("old.txt")
        old.write_text("demo-lib==1.1", encoding="utf-8")
        code, report = self.cli("--baseline-lock", str(old))
        self.assertEqual((code, report["baseline_counts"]["upgraded"], report["severity"]["warning"]), (0, 1, 1))
        self.assertEqual(self.cli("--baseline-lock", str(old), "--fail-on", "warning")[0], 1)

    def test_invalid_baseline_fails_closed(self):
        old = self.lock.with_name("old.txt")
        old.write_text("invalid PRIVATE-MARKER", encoding="utf-8")
        code, report = self.cli("--baseline-lock", str(old))
        self.assertEqual((code, report["complete"], report["counts"], report["baseline_counts"],
                          report["input_error"]["source"]), (2, False, None, None, "baseline"))
        self.assertNotIn("PRIVATE-MARKER", json.dumps(report))

    def test_missing_baseline_fails_closed(self):
        old = self.lock.with_name("absent.txt")
        self.assertEqual(self.cli("--baseline-lock", str(old))[0], 2)

    def test_baseline_no_hash_or_version_disclosure(self):
        old = self.lock.with_name("old.txt")
        old.write_text(f"demo-lib==1.11111 --hash=sha256:{HASH}", encoding="utf-8")
        _, report = self.cli("--baseline-lock", str(old))
        for raw in ("1.11111", HASH, str(old), "demo-lib"):
            self.assertNotIn(raw, json.dumps(report))

    def test_policy_fail(self):
        self.lock.write_text("", encoding="utf-8")
        code, report = self.cli()
        self.assertEqual((code, report["complete"], report["severity"]["error"]), (1, True, 1))

    def test_warning_threshold(self):
        self.manifest.write_text(MANIFEST.replace("demo-lib>=1", "demo-lib[feature]>=1"), encoding="utf-8")
        self.assertEqual(self.cli()[0], 0)
        self.assertEqual(self.cli("--fail-on", "warning")[0], 1)

    def test_input_fail_closed(self):
        self.lock.write_text("invalid", encoding="utf-8")
        code, report = self.cli()
        self.assertEqual((code, report["complete"], report["counts"]), (2, False, None))

    def test_missing_file(self):
        self.lock.unlink()
        self.assertEqual(self.cli()[0], 2)

    def test_no_raw_value_or_absolute_path(self):
        self.lock.write_text("not-a-pin PRIVATE-MARKER", encoding="utf-8")
        _, report = self.cli()
        self.assertNotIn("PRIVATE-MARKER", json.dumps(report))
        self.assertNotIn(str(self.manifest), json.dumps(report))

    def test_bad_utf8(self):
        self.lock.write_bytes(b"\xff\x00")
        self.assertEqual(self.cli()[0], 2)

    def test_oversized_file(self):
        with patch.object(a, "MAX_FILE_BYTES", 4):
            self.assertEqual(self.cli()[0], 2)

    def test_file_symlink_rejected(self):
        target = self.lock.with_name("target.txt")
        target.write_text(PINS, encoding="utf-8")
        self.lock.unlink()
        try:
            self.lock.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links unavailable")
        self.assertEqual(self.cli()[0], 2)

    def test_ordinary_folder_rejected_as_input(self):
        self.lock.unlink()
        self.lock.mkdir()
        self.assertEqual(self.cli()[0], 2)

    def test_control_char_rejected(self):
        self.lock.write_bytes(b"demo-lib==1\x00.2")
        self.assertEqual(self.cli()[0], 2)


    def test_artifact_matches_multiple_declared_hashes(self):
        artifact = self.lock.with_name("opaque-synthetic.bin")
        artifact.write_bytes(b"synthetic\x00\xff")
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        self.lock.write_text(f"demo-lib==1.2 --hash=sha256:{HASH} --hash=sha256:{digest}\n", encoding="utf-8")
        code, report = self.cli("--artifact", "Demo_Lib", str(artifact))
        self.assertEqual((code, report["artifact_counts"]), (0, {
            "supplied": 1, "matched": 1, "mismatched": 0, "no_declared_hash": 0}))
        for raw in (digest, HASH, str(artifact), "demo-lib"):
            self.assertNotIn(raw, json.dumps(report))
        self.assertNotIn("artifact_counts", self.cli()[1])

    def test_artifact_mismatch_and_names_opt_in(self):
        artifact = self.lock.with_name("opaque-synthetic.bin")
        artifact.write_bytes(b"changed")
        self.lock.write_text(f"demo-lib==1.2 --hash=sha256:{HASH}\n", encoding="utf-8")
        code, report = self.cli("--artifact", "demo-lib", str(artifact), "--show-names")
        self.assertEqual((code, report["artifact_counts"]["mismatched"]), (1, 1))
        self.assertEqual(report["findings"][0]["code"], "ARTIFACT002")
        self.assertEqual(report["findings"][0]["package"], "demo-lib")
        self.assertNotIn(str(artifact), json.dumps(report))

    def test_artifact_missing_hash_is_error_even_without_require_hashes(self):
        artifact = self.lock.with_name("opaque-synthetic.bin")
        artifact.write_bytes(b"empty hashes")
        code, report = self.cli("--artifact", "demo-lib", str(artifact))
        self.assertEqual((code, report["findings"][0]["code"], report["artifact_counts"]["no_declared_hash"]),
                         (1, "ARTIFACT001", 1))

    def test_artifact_repeat_mapping(self):
        first = self.lock.with_name("first.bin")
        second = self.lock.with_name("second.bin")
        first.write_bytes(b"first")
        second.write_bytes(b"second")
        hashes = " ".join("--hash=sha256:" + hashlib.sha256(q.read_bytes()).hexdigest() for q in (first, second))
        self.lock.write_text(f"demo-lib==1.2 {hashes}\n", encoding="utf-8")
        code, report = self.cli("--artifact", "demo-lib", str(first), "--artifact", "demo-lib", str(second))
        self.assertEqual((code, report["artifact_counts"]["matched"]), (0, 2))

    def test_artifact_unknown_mapping_rejects_before_reads(self):
        with patch.object(a, "hash_local_artifact") as hash_read:
            code, report = self.cli("--artifact", "demo-lib", "unused", "--artifact", "unknown", "unused")
        self.assertEqual((code, report["complete"], report["artifact_counts"]), (2, False, None))
        hash_read.assert_not_called()

    def test_artifact_missing_path_is_sanitized(self):
        path = self.lock.with_name("PRIVATE-FILENAME.bin")
        code, report = self.cli("--artifact", "demo-lib", str(path))
        self.assertEqual((code, report["input_error"]["source"], report["artifact_counts"]), (2, "artifact", None))
        self.assertNotIn("PRIVATE-FILENAME", json.dumps(report))

    def test_artifact_directory_rejected(self):
        self.assertEqual(self.cli("--artifact", "demo-lib", str(self.lock.parent))[0], 2)

    def test_artifact_symlink_rejected(self):
        artifact = self.lock.with_name("link.bin")
        try:
            artifact.symlink_to(self.lock)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links unavailable")
        self.assertEqual(self.cli("--artifact", "demo-lib", str(artifact))[0], 2)

    def test_artifact_count_limit(self):
        with patch.object(a, "MAX_ARTIFACTS", 1):
            code, report = self.cli("--artifact", "demo-lib", str(self.lock), "--artifact", "demo-lib", str(self.lock))
        self.assertEqual((code, report["artifact_counts"]), (2, None))

    def test_artifact_byte_budget(self):
        artifact = self.lock.with_name("opaque-synthetic.bin")
        artifact.write_bytes(b"12345")
        with patch.object(a, "MAX_ARTIFACT_BYTES", 4):
            self.assertEqual(self.cli("--artifact", "demo-lib", str(artifact))[0], 2)

    def test_artifact_aggregate_budget(self):
        artifact = self.lock.with_name("opaque-synthetic.bin")
        artifact.write_bytes(b"12345")
        with patch.object(a, "MAX_TOTAL_ARTIFACT_BYTES", 9):
            code, report = self.cli("--artifact", "demo-lib", str(artifact), "--artifact", "demo-lib", str(artifact))
        self.assertEqual((code, report["findings"], report["artifact_counts"]), (2, [], None))


    def test_manifest_drift_changed_but_same_pin(self):
        prior = self.lock.with_name("prior.toml")
        prior.write_text(MANIFEST.replace(">=1,<2", ">=1,<3"), encoding="utf-8")
        code, report = self.cli("--baseline-manifest", str(prior))
        self.assertEqual((code, report["manifest_drift_counts"]), (0, {
            "added": 0, "removed": 0, "changed": 1, "unchanged": 0}))
        self.assertEqual(report["findings"][0]["code"], "DECL003")
        self.assertEqual(self.cli("--baseline-manifest", str(prior), "--fail-on", "warning")[0], 1)
        self.assertNotIn("manifest_drift_counts", self.cli()[1])
        for raw in ("demo-lib", str(prior), ">=1,<3", ">=1,<2"):
            self.assertNotIn(raw, json.dumps(report))

    def test_manifest_drift_add_and_remove(self):
        prior = self.lock.with_name("prior.toml")
        prior.write_text(MANIFEST.replace("demo-lib", "previous-demo"), encoding="utf-8")
        code, report = self.cli("--baseline-manifest", str(prior), "--show-names")
        self.assertEqual((code, report["manifest_drift_counts"]), (0, {
            "added": 1, "removed": 1, "changed": 0, "unchanged": 0}))
        self.assertEqual([item["code"] for item in report["findings"]], ["DECL001", "DECL002"])
        self.assertEqual([item["package"] for item in report["findings"]], ["demo-lib", "previous-demo"])

    def test_manifest_drift_normalized_order_and_case(self):
        prior = self.lock.with_name("prior.toml")
        prior.write_text(MANIFEST.replace("demo-lib>=1,<2", "Demo_Lib<2.0,>=1.0"), encoding="utf-8")
        code, report = self.cli("--baseline-manifest", str(prior))
        self.assertEqual((code, report["manifest_drift_counts"]["unchanged"], report["findings"]), (0, 1, []))

    def test_manifest_drift_duplicate_multiplicity(self):
        prior = self.lock.with_name("prior.toml")
        prior.write_text(MANIFEST.replace('"demo-lib>=1,<2"', '"demo-lib>=1,<2", "demo-lib>=1,<2"'), encoding="utf-8")
        _, report = self.cli("--baseline-manifest", str(prior))
        self.assertEqual(report["manifest_drift_counts"]["changed"], 1)

    def test_manifest_drift_dependency_extra_changes(self):
        prior = self.lock.with_name("prior.toml")
        prior.write_text(MANIFEST.replace("demo-lib", "demo-lib[feature]"), encoding="utf-8")
        _, report = self.cli("--baseline-manifest", str(prior))
        self.assertEqual(report["manifest_drift_counts"]["changed"], 1)

    def test_manifest_drift_optional_and_group_selected_scope(self):
        prior = self.lock.with_name("prior.toml")
        extra = '[project.optional-dependencies]\nreport=["demo-lib<2"]\n[dependency-groups]\ndev=["demo-lib>=1"]\nunused=["unseen"]\n'
        self.manifest.write_text(MANIFEST + extra, encoding="utf-8")
        prior.write_text(MANIFEST + extra.replace("demo-lib<2", "demo-lib<3").replace("unseen", "other"), encoding="utf-8")
        _, report = self.cli("--baseline-manifest", str(prior), "--extra", "report", "--group", "dev")
        self.assertEqual(report["manifest_drift_counts"]["changed"], 1)
        _, report = self.cli("--baseline-manifest", str(prior), "--group", "dev")
        self.assertEqual(report["manifest_drift_counts"]["unchanged"], 1)

    def test_manifest_drift_missing_selected_group_fails_closed(self):
        prior = self.lock.with_name("prior.toml")
        self.manifest.write_text(MANIFEST + '[dependency-groups]\ndev=["demo-lib<2"]\n', encoding="utf-8")
        prior.write_text(MANIFEST, encoding="utf-8")
        code, report = self.cli("--baseline-manifest", str(prior), "--group", "dev")
        self.assertEqual((code, report["complete"], report["manifest_drift_counts"],
                          report["input_error"]["source"]), (2, False, None, "baseline-manifest"))

    def test_manifest_drift_unsupported_old_manifest_sanitized(self):
        prior = self.lock.with_name("PRIVATE-MANIFEST.toml")
        prior.write_text(MANIFEST.replace("demo-lib>=1,<2", "demo-lib @ https://private.invalid/secret"), encoding="utf-8")
        code, report = self.cli("--baseline-manifest", str(prior))
        self.assertEqual((code, report["findings"], report["counts"], report["manifest_drift_counts"]), (2, [], None, None))
        for raw in ("private.invalid", "PRIVATE-MANIFEST"):
            self.assertNotIn(raw, json.dumps(report))

    def test_manifest_drift_missing_baseline(self):
        prior = self.lock.with_name("absent.toml")
        code, report = self.cli("--baseline-manifest", str(prior))
        self.assertEqual((code, report["input_error"]["source"]), (2, "baseline-manifest"))

    def test_manifest_drift_and_lock_drift_independent(self):
        prior = self.lock.with_name("prior.toml")
        old = self.lock.with_name("old.txt")
        prior.write_text(MANIFEST.replace(">=1,<2", ">=1,<3"), encoding="utf-8")
        old.write_text("demo-lib==1.1\n", encoding="utf-8")
        code, report = self.cli("--baseline-manifest", str(prior), "--baseline-lock", str(old))
        self.assertEqual((code, report["manifest_drift_counts"]["changed"], report["baseline_counts"]["upgraded"]), (0, 1, 1))


if __name__ == "__main__":
    unittest.main()
