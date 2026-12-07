import hashlib
import json
from pathlib import Path
import unittest


class PackageTests(unittest.TestCase):
    def test_bundled_files_match_manifest(self):
        root=Path(__file__).resolve().parents[3]
        manifest=json.loads((root/'PACKAGE_FILES.json').read_text())
        self.assertTrue(manifest['files'])
        for name,expected in manifest['files'].items():
            path=root/name
            self.assertTrue(path.is_file(),name)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),expected,name)


if __name__=='__main__':
    unittest.main()
