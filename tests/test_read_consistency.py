import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import lock_audit as a

def changed(info, key):
    keys = ('st_mode', 'st_file_attributes', 'st_size', 'st_dev', 'st_ino', 'st_mtime_ns', 'st_ctime_ns')
    data = {k: getattr(info, k, 0) for k in keys}
    data[key] += 1
    return SimpleNamespace(**data)

class ReadConsistency(unittest.TestCase):
    def test_ordinary_file(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'demo.txt'
            p.write_text('one==1', encoding='utf-8')
            self.assertEqual(a.read_text(p, 'lock'), 'one==1')

    def test_pre_open_metadata_drift(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'demo.txt'
            p.write_text('one==1', encoding='utf-8')
            for key in (('st_size',) if a.os.name == 'nt' else ('st_size', 'st_mtime_ns', 'st_ctime_ns')):
                with self.subTest(key=key), patch.object(a.os, 'fstat', return_value=changed(p.stat(), key)):
                    with self.assertRaises(a.InputError):
                        a.read_text(p, 'lock')

    def test_post_read_ctime_drift(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'demo.txt'
            p.write_text('one==1', encoding='utf-8')
            info = p.stat()
            with patch.object(a.os, 'fstat', side_effect=[info, changed(info, 'st_ctime_ns')]):
                with self.assertRaises(a.InputError):
                    a.read_text(p, 'lock')

    def test_incomplete_cli_clears_selected_count(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'manifest.toml'
            q = Path(td)/'pins.txt'
            p.write_text('[project]\nname="synthetic"\ndependencies=[]\n[project.optional-dependencies]\ntest=["demo"]\n', encoding='utf-8')
            q.write_text('invalid pin', encoding='utf-8')
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                code = a.main([str(p), str(q), '--extra', 'test', '--format', 'json'])
            report = json.loads(stream.getvalue())
            self.assertEqual(2, code)
            self.assertFalse(report['complete'])
            self.assertIsNone(report['selected_extra_count'])
            self.assertIsNone(report['counts'])
            self.assertEqual([], report['findings'])
            self.assertNotIn(td, stream.getvalue())
