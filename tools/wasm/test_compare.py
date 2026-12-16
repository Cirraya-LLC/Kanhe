# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""The release comparison must reject a single build supplied twice."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from compare import compare


class CompareTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.left = Path(directory.name) / "first"
        self.right = self.left.with_name("second")
        self.data = bytes(range(256)) * 256 + b"end"
        self.left.write_bytes(self.data)

    def test_matching(self):
        self.right.write_bytes(self.data)
        self.assertEqual(compare(self.left, self.right),
                         {"bytes": len(self.data), "sha256": hashlib.sha256(self.data).hexdigest()})

    def test_mismatch_beyond_the_first_block(self):
        for content in (self.data[:-1], self.data + b"1", self.data[:-1] + b"1"):
            self.right.write_bytes(content)
            with self.assertRaisesRegex(ValueError, "offset 65536"):
                compare(self.left, self.right)

    def test_missing_or_empty(self):
        with self.assertRaisesRegex(ValueError, "regular files"):
            compare(self.left, self.right)
        self.left.write_bytes(b"")
        self.right.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "empty"):
            compare(self.left, self.right)

    def test_aliases(self):
        with self.assertRaisesRegex(ValueError, "same build"):
            compare(self.left, self.left)
        self.right.hardlink_to(self.left)
        with self.assertRaisesRegex(ValueError, "same build"):
            compare(self.left, self.right)
        self.right.unlink()
        self.right.symlink_to(self.left)
        with self.assertRaisesRegex(ValueError, "regular files"):
            compare(self.left, self.right)


if __name__ == "__main__":
    unittest.main()
