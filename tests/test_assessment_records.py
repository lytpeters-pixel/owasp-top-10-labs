from pathlib import Path
import re
import unittest

import test_controls


class RecordTests(unittest.TestCase):
    def test_each_category_maps_to_one_real_regression(self):
        document = Path("assessments/control-review.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| (A\d{2}) \|.+\x60(test_a\w+)\x60 \|$", document, re.MULTILINE)
        self.assertEqual([number for number, _ in rows], [f"A{number:02d}" for number in range(1, 11)])
        for category, test in rows:
            self.assertTrue(callable(getattr(test_controls.OwaspControlTests, test)))
            self.assertTrue(test.startswith(f"test_{category.lower()}"))
