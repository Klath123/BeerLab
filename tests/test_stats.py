import unittest
from bear_pilot.stats import wilson, fisher_less, cmh
from bear_pilot.analyze import merge_advisories


class StatsTest(unittest.TestCase):
    def test_wilson_known_value(self):
        lo, hi = wilson(3, 83)
        self.assertAlmostEqual(lo, 1.24, places=1)
        self.assertAlmostEqual(hi, 10.1, places=1)

    def test_wilson_bounds(self):
        lo, hi = wilson(0, 10)
        self.assertEqual(round(lo, 6), 0.0)
        self.assertTrue(0 < hi < 40)

    def test_fisher_matches_textbook(self):
        # Lady tasting tea: 3 of 4 right; one-sided p for "at least 3" is 17/70.
        # fisher_less gives the lower tail, so test the mirror table.
        self.assertAlmostEqual(fisher_less(1, 3, 3, 1), 17 / 70, places=6)

    def test_fisher_sums_to_one(self):
        self.assertAlmostEqual(fisher_less(4, 0, 0, 4), 1.0, places=9)

    def test_cmh_single_stratum_odds_ratio(self):
        chi2, p, odds = cmh([(10, 20, 30, 40)])
        self.assertAlmostEqual(odds, (10 * 40) / (20 * 30), places=6)
        self.assertTrue(0 <= p <= 1)

    def test_cmh_no_effect(self):
        _, p, odds = cmh([(10, 10, 10, 10), (5, 5, 5, 5)])
        self.assertAlmostEqual(odds, 1.0)
        self.assertGreater(p, 0.5)


class AdvisoryTest(unittest.TestCase):
    def test_aliases_merge_and_withdrawn_dropped(self):
        advs = [
            {"id": "GHSA-1", "aliases": ["CVE-1"], "published": "2026-09-01T00:00:00Z"},
            {"id": "PYSEC-1", "aliases": ["CVE-1"], "published": "2026-08-01T00:00:00Z"},
            {"id": "GHSA-2", "aliases": [], "published": "2026-10-01T00:00:00Z", "withdrawn": "2026-10-02T00:00:00Z"},
            {"id": "GHSA-3", "aliases": [], "published": "2026-11-01T00:00:00Z"},
        ]
        dates = sorted(d.date().isoformat() for d in merge_advisories(advs))
        self.assertEqual(dates, ["2026-08-01", "2026-11-01"])


if __name__ == "__main__":
    unittest.main()
