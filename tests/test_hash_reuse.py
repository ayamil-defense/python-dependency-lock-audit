import contextlib, io, json, tempfile, unittest
from pathlib import Path
import lock_audit as a

class HashReuse(unittest.TestCase):
    def test_cross_pin_only(self):
        x="a"*64; y="b"*64
        pins=a.parse_lock(f"one==1 --hash=sha256:{x} --hash=sha256:{x}\ntwo==2 --hash=sha256:{x.upper()} --hash=sha256:{y}\nthree==3 --hash=sha256:{y}\n")
        findings,counts=a.review_hash_reuse(pins)
        self.assertEqual({"distinct_declared_hashes":2,"reused_hashes":2,"affected_pins":3},counts)
        self.assertEqual([1,2,3],[f.lock_line for f in findings])
        self.assertTrue(all(f.package is None and f.code=="HASH001" for f in findings))
        self.assertEqual(["one","two","three"],[f.package for f in a.review_hash_reuse(pins,show_names=True)[0]])

    def test_same_pin_and_no_hash(self):
        x="a"*64
        findings,counts=a.review_hash_reuse(a.parse_lock(f"one==1 --hash=sha256:{x} --hash=sha256:{x}\ntwo==2\n"))
        self.assertEqual([],findings)
        self.assertEqual(0,counts["reused_hashes"])

    def test_cli_opt_in_warning_gate_redaction_and_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            m,l=Path(tmp)/"manifest.toml",Path(tmp)/"pins.txt"
            m.write_text('[project]\nname="demo"\ndependencies=["private-one","private-two"]\n')
            x="c"*64
            l.write_text(f"private-one==1 --hash=sha256:{x}\nprivate-two==2 --hash=sha256:{x}\n")
            def run(*opts):
                stream=io.StringIO()
                with contextlib.redirect_stdout(stream):
                    code=a.main([str(m),str(l),"--format","json",*opts])
                return code,json.loads(stream.getvalue()),stream.getvalue()
            code,report,_=run()
            self.assertEqual(0,code);self.assertNotIn("hash_reuse_counts",report)
            code,report,raw=run("--review-hash-reuse","--fail-on","warning")
            self.assertEqual(1,code);self.assertEqual(2,report["hash_reuse_counts"]["affected_pins"])
            self.assertNotIn(x,raw);self.assertNotIn("private-one",raw)
            l.write_text("invalid input")
            self.assertEqual((2,None),(run("--review-hash-reuse")[0],run("--review-hash-reuse")[1]["hash_reuse_counts"]))
