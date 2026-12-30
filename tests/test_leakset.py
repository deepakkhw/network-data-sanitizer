"""The public test set, run with every other test. See tests/leakset/README.md."""

import unittest

from tests import score


class TestLeakSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows, cls.notes, cls.other = score.score()

    def test_only_the_listed_cases_leak(self) -> None:
        lines = (score.SET_DIR / "known_gaps.txt").read_text(encoding="utf-8").splitlines()
        listed = {x for x in lines if x and not x.startswith("##")}
        found = {f"{vendor} | {what} | {source}" for vendor, what, source in self.notes if what.endswith("leaked")}
        self.assertEqual(found - listed, set(), "new leaks")
        self.assertEqual(listed - found, set(), "fixed: take these out of known_gaps.txt")

    def test_normal_lines_are_left_alone(self) -> None:
        self.assertEqual([n for n in self.notes if n[1].startswith("normal")], [])

    def test_every_unsupported_sample_is_blocked(self) -> None:
        self.assertEqual([n for n in self.notes if n[1].startswith("unsupported")], [])

    def test_there_are_at_least_300_lines_per_vendor(self) -> None:
        for vendor in score.VENDORS:
            self.assertGreaterEqual(len(score.load(vendor)), 300, vendor)

    def test_readme_shows_the_real_score(self) -> None:
        readme = (score.SET_DIR.parent.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn(score.as_table(self.rows, self.other), readme)


if __name__ == "__main__":
    unittest.main()
