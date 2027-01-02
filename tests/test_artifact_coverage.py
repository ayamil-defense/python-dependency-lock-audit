"""Synthetic complete artifact mapping gate, no package files executed."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]

class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name)
        self.manifest=root/'manifest.toml'
        self.lock=root/'pins.txt'
        self.a=root/'a.txt'
        self.b=root/'b.txt'
        self.a.write_bytes(b'one')
        self.b.write_bytes(b'two')
        self.manifest.write_text('[project]\nname="demo"\ndependencies=["private-one", "private-two"]\n')
        self.lock.write_text('private-one==1 --hash=sha256:'+hashlib.sha256(b'one').hexdigest()+'\nprivate-two==2 --hash=sha256:'+hashlib.sha256(b'two').hexdigest()+'\n')

    def run_cli(self,*flags):
        r=subprocess.run([sys.executable,str(ROOT/'lock_audit.py'),str(self.manifest),str(self.lock),'--format','json',*map(str,flags)],capture_output=True,text=True)
        return r.returncode,json.loads(r.stdout),r.stdout

    def test_no_optin_unchanged(self):
        code,j,_=self.run_cli()
        self.assertEqual(code,0)
        self.assertNotIn('artifact_coverage',j)

    def test_partial_mapping_fails_and_redacts(self):
        code,j,raw=self.run_cli('--artifact','private-one',self.a,'--require-artifact-coverage')
        self.assertEqual(code,1)
        self.assertEqual(j['artifact_coverage'],dict(total_pins=2,mapped_pins=1,matched_pins=1,unverified_pins=1))
        self.assertNotIn('private-two',raw)
        self.assertIn('ARTIFACT003',raw)

    def test_complete_mapping_passes(self):
        code,j,_=self.run_cli('--artifact','private-one',self.a,'--artifact','private-two',self.b,'--require-artifact-coverage')
        self.assertEqual(code,0)
        self.assertEqual(j['artifact_coverage']['matched_pins'],2)

    def test_no_mapping_fails(self):
        code,j,_=self.run_cli('--require-artifact-coverage')
        self.assertEqual(code,1)
        self.assertEqual(j['artifact_coverage']['unverified_pins'],2)

    def test_duplicate_matches_do_not_inflate_coverage(self):
        code,j,_=self.run_cli('--artifact','PRIVATE_one',self.a,'--artifact','private-one',self.a,'--require-artifact-coverage')
        self.assertEqual(code,1)
        self.assertEqual(j['artifact_counts']['matched'],2)
        self.assertEqual(j['artifact_coverage']['matched_pins'],1)

    def test_incomplete_input(self):
        code,j,_=self.run_cli('--artifact','unknown',self.a,'--require-artifact-coverage')
        self.assertEqual(code,2)
        self.assertIsNone(j['artifact_coverage'])
