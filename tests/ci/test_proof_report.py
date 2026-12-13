import unittest
from proof_report import aggregate, parse

SAMPLE = """SPARK Analysis results    Total   Flow    Provers   Justified   Unproved
Non-Aliasing               1      1        .           .          .
Run-time Checks            2      .        2 (Z3 50%, CVC5 50%) . .
Functional Contracts       3      .        3 (Trivial 100%)     . .
Total                      6      1 (17%)  5 (83%)     .          .
Analyzed 1 unit
"""


class ProofReportTests(unittest.TestCase):
    def test_statistics(self):
        rows, n = parse(SAMPLE)
        self.assertEqual(n, 1)
        self.assertEqual(rows["Functional Contracts"], [3, 0, 3, 0, 0])

    def test_inconsistent(self):
        with self.assertRaises(ValueError):
            parse(SAMPLE.replace("6      1", "7      2"))

    def test_missing_shards(self):
        with self.assertRaises(ValueError):
            aggregate([])


if __name__ == "__main__":
    unittest.main()
