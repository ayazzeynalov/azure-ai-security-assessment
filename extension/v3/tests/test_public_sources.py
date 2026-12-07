from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evidence import sha256
from public_sources import OMITTED, source_status
from stage4_checks import documents


class PublicSourceTests(unittest.TestCase):
    def test_only_declared_missing_archives_are_allowed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            name, digest = next(iter(OMITTED.items()))
            with patch('public_sources.HERE', root):
                self.assertEqual(source_status(root / name, digest), 'archive_not_bundled')
                with self.assertRaises(ValueError):
                    source_status(root / name, '0' * 64)
                with self.assertRaises(ValueError):
                    source_status(root / 'other.html', digest)

    def test_present_snapshot_is_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'source.html'
            source.write_text('original')
            digest = sha256(source)
            self.assertEqual(source_status(source, digest), 'snapshot_verified')
            source.write_text('changed')
            with self.assertRaises(ValueError):
                source_status(source, digest)

    def test_public_passages_keep_their_text_hash(self):
        for doc in documents({'family_id': 'nsg'}):
            self.assertIn(doc['source_status'], {'archive_not_bundled', 'snapshot_verified'})
