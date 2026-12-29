"""The repository itself stays clean: no personal email, no absolute local paths, no external requests from the docs page, actions pinned by commit id."""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}")
ALLOWED_EMAIL = re.compile(r"@users\.noreply\.github\.com$|@example\.(?:org|com|test)$|^noreply@")


def tracked() -> list[Path]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts]
    return [ROOT / n for n in out.stdout.splitlines()]


class Hygiene(unittest.TestCase):
    def test_no_personal_email_or_local_paths(self):
        for p in tracked():
            if p.suffix in (".png", ".pdf") or p.name == "LICENSE":
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            for m in EMAIL.findall(text):
                self.assertTrue(ALLOWED_EMAIL.search(m), f"{p.name}: an email address ({m[:3]}...)")
            self.assertIsNone(re.search(r"[A-Za-z]:\\\\?(?:Users|Workspace)", text), f"{p.name}: a local path")

    def test_the_docs_page_makes_no_external_requests(self):
        page = (ROOT / "docs" / "isolation.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"""(?:src|href)=["']https?://""", page))
        self.assertIsNone(re.search(r"@import|url\(\s*['\"]?https?:", page))
        self.assertIn("Content-Security-Policy", page)

    def test_workflow_actions_are_pinned_to_a_commit(self):
        for wf in (ROOT / ".github" / "workflows").glob("*.yml"):
            text = wf.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"^\s*pull_request_target\s*:", text, re.M))
            for ref in re.findall(r"uses:\s*\S+@(\S+)", text):
                self.assertRegex(ref, r"^[0-9a-f]{40}$", f"{wf.name}: {ref} is not a full commit id")
            self.assertIn("permissions:", text)


if __name__ == "__main__":
    unittest.main()
