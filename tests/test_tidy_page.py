"""The page shows plain names; the receipt and the copied bundle keep the internal ones."""

import re
import unittest
from pathlib import Path

import sanitizer

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
ENGINE = (ROOT / "sanitizer.py").read_text(encoding="utf-8")


def js_names(const: str) -> set:
    start = JS.index(f"const {const} = {{")
    return set(re.findall(r"^    (\w+): \"", JS[start : JS.index("\n  };", start)], re.MULTILINE))


class TestPlainNames(unittest.TestCase):
    def test_every_engine_type_has_a_plain_name(self) -> None:
        found = set(re.findall(r'"(secret_\w+)"', ENGINE))
        found |= set(re.findall(r'run\.(?:change|keep)\(\w+, [^,]+, "(\w+)"', ENGINE))
        found |= set(re.findall(r'\bkind = "(\w+)"', ENGINE))
        found |= set(sanitizer._NAME_CATEGORIES)
        found |= {name for name, *_ in sanitizer._SUSPICIOUS_PATTERNS + sanitizer._SUSPICIOUS_ANY}
        found |= {"possible_name_remaining", "unclosed_banner", "random_value", "unsupported_vendor"}
        found = {t for t in found if not t.endswith("_line")}  # shown as "... (continued)"
        self.assertGreater(len(found), 50)  # the search above still finds them
        self.assertEqual(found - js_names("TYPE_NAMES"), set())

    def test_every_vendor_has_a_plain_name(self) -> None:
        self.assertEqual(js_names("VENDOR_NAMES"), {*sanitizer.SUPPORTED_VENDORS, *sanitizer.UNSUPPORTED_VENDORS})
        listed = re.search(r"const SUPPORTED_VENDORS = \[(.*?)\]", JS).group(1)
        self.assertEqual(tuple(re.findall(r"\w+", listed)), sanitizer.SUPPORTED_VENDORS)

    def test_copied_bundle_keeps_the_internal_vendor_name(self) -> None:
        start = JS.index("lastSanitizedText = data.files")
        self.assertIn("(${f.vendor})", JS[start : JS.index(";", start)])


class TestVersion(unittest.TestCase):
    def test_every_file_shows_the_engine_version(self) -> None:
        for name in ("templates/index.html", "README.md", "USER_GUIDE.md", ".github/ISSUE_TEMPLATE/bug_report.yml"):
            text = (ROOT / name).read_text(encoding="utf-8")
            found = set(re.findall(r"(?:\bv|[Vv]ersion )(\d+\.\d+\.\d+)", text))
            self.assertEqual(found, {sanitizer.TOOL_VERSION}, name)


class TestTidyPage(unittest.TestCase):
    def test_one_copy_button_and_no_cards(self) -> None:
        self.assertIn('id="copy-bundle-btn"', HTML)
        self.assertNotIn("viewer-copy-btn", HTML + JS)
        self.assertNotIn("kpi", (HTML + JS).lower())
        self.assertIn('id="result-summary"', HTML)

    def test_every_element_the_script_uses_exists(self) -> None:
        for name in re.findall(r'\bel\("([\w-]+)"\)', JS):
            self.assertIn(f'id="{name}"', HTML)

    def test_wipe_clears_the_totals(self) -> None:
        start = JS.index('wipeBtn.addEventListener("click"')
        self.assertIn('resultSummary.textContent = "";', JS[start : JS.index("\n  });", start)])


if __name__ == "__main__":
    unittest.main()
