import json
from pathlib import Path
import tempfile
import unittest
from release_preflight import validate

class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.r = Path(self.temp.name)
        (self.r/'src-tauri').mkdir()
        (self.r/'backend').mkdir()
        self.put('src-tauri/tauri.conf.json',json.dumps({'version':'1.0.2'}))
        self.put('src-tauri/Cargo.toml','[package]\nversion = "1.0.2"\n')
        self.put('backend/mix.exs','    version: "1.0.2",\n')
    def put(self,name,content):
        (self.r/name).write_text(content,encoding='utf-8')
    def test_valid(self):
        self.assertEqual(validate(self.r,'v1.0.2'),'1.0.2')
    def test_mismatched_tag(self):
        with self.assertRaisesRegex(ValueError,'tag'):
            validate(self.r,'v1.0.0')
    def test_cargo_mismatch(self):
        self.put('src-tauri/Cargo.toml','[package]\nversion = "1.0.0"\n')
        with self.assertRaisesRegex(ValueError,'Cargo'):
            validate(self.r)
    def test_mix_mismatch(self):
        self.put('backend/mix.exs','    version: "1.0.0",\n')
        with self.assertRaisesRegex(ValueError,'Mix'):
            validate(self.r)
    def test_invalid_version(self):
        self.put('src-tauri/tauri.conf.json',json.dumps({'version':'1.0'}))
        with self.assertRaisesRegex(ValueError,'Invalid release version'):
            validate(self.r)

if __name__ == '__main__':
    unittest.main()
