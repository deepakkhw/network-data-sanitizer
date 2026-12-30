"""Banner masking and the page's safety rules. All data is invented."""

import re
import unittest
from pathlib import Path

import sanitizer

ROOT = Path(__file__).resolve().parent.parent
AFTER = "interface Gi0/1\n no shutdown\n"


def _run(banner: str, **kwargs):
    return sanitizer.sanitize_text(f"hostname PLUM-R1\n{banner}\n{AFTER}", **kwargs)


class TestCiscoBanners(unittest.TestCase):
    def test_every_delimiter_style_is_masked_to_the_end(self) -> None:
        text = "Plum Leeds DC\nCall Bob Smith 555-0100\n"
        cases = {
            "caret then text": ("^" + text + "^", "^", "^"),
            "caret then text starting with C": ("^Call Bob\n" + text + "^", "^", "^"),
            "caret alone": ("^\n" + text + "^", "^", "^"),
            "caret then space": ("^ " + text + "^", "^", "^"),
            "one line": ("^Call Bob Smith^", "^", "^"),
            "ctrl-c": ("^C\n" + text + "^C", "^C", "^C"),
            "ctrl-c then text": ("^C" + text + "^C", "^C", "^C"),
            "ctrl-c with a caret in the text": ("^C\n ^_^ \n" + text + "^C", "^C", "^C"),
            "ctrl-c with the word banner": ("^C\nbanner page\n" + text + "^C", "^C", "^C"),
            "hash": ("#" + text + "#", "#", "#"),
        }
        for name, (banner, start, end) in cases.items():
            with self.subTest(name):
                r = _run("banner motd " + banner)
                self.assertEqual(r.files[0].content,
                                 f"hostname NODE_001\nbanner motd {start}<DESC_001>{end}\n{AFTER}")
                self.assertTrue(r.leak_check.passed)
                self.assertEqual([w for w in r.warnings if "delimiter" in w], [])

    def test_a_banner_never_swallows_the_next_one(self) -> None:
        r = _run("banner motd ^Call Bob\nLeeds\n^\nline vty 0 4\nbanner login ^C\nCall Ann\n^C")
        self.assertEqual(
            r.files[0].content,
            f"hostname NODE_001\nbanner motd ^<DESC_001>^\nline vty 0 4\nbanner login ^C<DESC_002>^C\n{AFTER}")

    def test_unclosed_banner_blocks_export_until_reviewed(self) -> None:
        r = _run("banner motd ^Plum Leeds\nCall Bob Smith")
        self.assertFalse(r.leak_check.passed)
        self.assertEqual([(f.line_number, f.finding_type) for f in r.leak_check.findings], [(2, "unclosed_banner")])
        self.assertNotIn("Bob", repr(r.leak_check.findings))

    def test_nothing_is_flagged_when_descriptions_are_kept_on_purpose(self) -> None:
        self.assertTrue(_run("banner motd ^Plum Leeds", mask_descriptions=False).leak_check.passed)


class TestPageSafetyRules(unittest.TestCase):
    """Cheap guards; the behaviour itself needs a browser."""

    def setUp(self) -> None:
        self.js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")

    def _block(self, start: str) -> str:
        i = self.js.index(start)
        return self.js[i : self.js.index("\n  }", i)]

    def test_hard_wipe_empties_every_text_field(self) -> None:
        html = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
        ids = re.findall(r'<(?:textarea|input)\s[^>]*?id="([^"]+)"(?![^>]*type="checkbox")', html)
        self.assertIn("sensitive-words", ids)
        wipe = self._block('wipeBtn.addEventListener("click"')
        for field in ids:
            name = re.search(rf'const (\w+) = el\("{field}"\)', self.js).group(1)
            with self.subTest(field):
                self.assertIn(f'{name}.value = ""', wipe)

    def test_every_input_change_marks_the_result_out_of_date(self) -> None:
        for needle in ('sensitiveWordsInput.addEventListener("input", inputChanged)',
                       'maskDescToggle.addEventListener("change", inputChanged)'):
            self.assertIn(needle, self.js)
        self.assertIn("inputChanged();", self._block('rawTextarea.addEventListener("input"'))
        self.assertIn("inputChanged();", self._block("function loadDroppedFiles("))

    def test_hide_originals_covers_the_restored_response(self) -> None:
        block = self._block("function applyHideOriginals(")
        for name in ("rawTextarea", "sensitiveWordsInput", "rehydratedOutput", "suggestionsBox", "changeSummarySection"):
            self.assertIn(f"{name}.classList", block)


if __name__ == "__main__":
    unittest.main()
