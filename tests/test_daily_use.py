"""Guards for the viewer and file list. The behaviour itself needs a browser."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")
HTML = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")


class TestViewer(unittest.TestCase):
    def test_row_height_is_the_same_in_script_and_styles(self) -> None:
        # The viewer works out positions from this number; a mismatch shows the wrong lines
        script = re.search(r"const ROW_HEIGHT = (\d+);", JS).group(1)
        rule = re.search(r"\n\.code-line \{(.*?)\}", CSS, re.DOTALL).group(1)
        self.assertIn(f"height: {script}px;", rule)
        text_rule = re.search(r"\n\.line-text \{(.*?)\}", CSS, re.DOTALL).group(1)
        self.assertIn("white-space: pre;", text_rule)  # a wrapped line would be taller

    def test_search_buttons_exist(self) -> None:
        for button in ("viewer-prev-btn", "viewer-next-btn"):
            self.assertIn(f'id="{button}"', HTML)
            self.assertIn(f'el("{button}")', JS)


class TestFileNamesStayOnScreen(unittest.TestCase):
    def test_real_names_are_never_sent(self) -> None:
        start = JS.index("const filesPayload =")
        payload = JS[start : JS.index(";", start)]
        self.assertIn("rawFiles.map((f) => ({ content: f.content }))", payload)

    def test_real_names_are_hidden_with_the_originals(self) -> None:
        start = JS.index("function renderFilePills(")
        block = JS[start : JS.index("\n  }\n", start)]
        self.assertLess(block.index("if (!hideOriginals)"), block.index("f.name"))
        start = JS.index("function applyHideOriginals(")
        self.assertIn("renderFilePills();", JS[start : JS.index("\n  }\n", start)])


if __name__ == "__main__":
    unittest.main()
