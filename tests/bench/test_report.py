import unittest

from run_quiche_vs_spark_bench import build_markdown_report, compare, median_interval, schedule


class ReportTests(unittest.TestCase):
    def test_counterbalance(self):
        self.assertEqual([eng for w, t, pos, eng in schedule([1, 4], 2) if w == 4],
                         ["sparquic", "quiche", "quiche", "sparquic"])

    def test_sign_interval(self):
        self.assertIsNone(median_interval(range(5)))
        self.assertEqual(median_interval(range(6)), (0, 5))
        self.assertEqual(median_interval(range(10)), (1, 8))

    def test_no_tiebreak(self):
        def outcome(values, metric="ops_per_sec"):
            return compare([{"sparquic": {metric: x}, "quiche": {metric: 10}}
                            for x in values], metric)[-1]
        self.assertEqual(outcome([10] * 6), "Inconclusive")
        self.assertEqual(outcome([11] * 5 + [9]), "Inconclusive")
        self.assertEqual(outcome([11] * 6), "Sparquic")
        self.assertEqual(outcome([11] * 6, "cpu_us_per_op"), "quiche")
        self.assertEqual(outcome([9] * 6, "active_rss_mib"), "Sparquic")
        self.assertEqual(outcome([9]), "Descriptive only")
        self.assertEqual(outcome([0] * 6), "Unavailable")

    def test_missing_trial(self):
        with self.assertRaises(ValueError):
            build_markdown_report([dict(workers=1, workload="a", mode="echo", trial=1,
                                        engine="sparquic", errors=0, ops=10, quiche_version="test")])


if __name__ == "__main__":
    unittest.main()
