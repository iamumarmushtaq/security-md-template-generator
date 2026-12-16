import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import security_md_template_generator as smg

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "weak-SECURITY.md")


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = smg.main(argv)
    return code, out.getvalue(), err.getvalue()


class GenerateTests(unittest.TestCase):
    def test_email_validation(self):
        for good in ("security@example.org", "sec+reports@mail.example.co.uk"):
            self.assertTrue(smg.valid_email(good), good)
        for bad in ("bad@@example.org", "no-at-sign", "a@b", ".a@example.org", "a..b@example.org", "a@-x.org"):
            self.assertFalse(smg.valid_email(bad), bad)

    def test_generated_file_passes_its_own_check(self):
        text = smg.generate("demo", contact="security@example.org", supported=["2.x"], unsupported=["1.x"],
                            ack_days=2, fix_days=60, safe_harbor=True)
        self.assertIn("| 2.x     | :white_check_mark: |", text)
        self.assertIn("within **2 days**", text)
        self.assertIn("## Safe Harbor", text)
        rep = smg.lint(text)
        self.assertEqual((rep["missing"], rep["problems"], rep["hints"]), ([], [], []))

    def test_github_advisories_and_bounty(self):
        text = smg.generate("demo", repo="octo/demo", bounty="Rewards range from $50 to $500.")
        self.assertIn("https://github.com/octo/demo/security/advisories/new", text)
        self.assertIn("Rewards range from $50 to $500.", text)
        self.assertNotIn("Safe Harbor", text)
        self.assertIn("### Hall of Fame", smg.generate("demo", bounty="hall-of-fame"))

    def test_check_weak_example(self):
        with open(EX) as fh:
            rep = smg.lint(fh.read())
        self.assertEqual({m["section"] for m in rep["missing"]},
                         {"Reporting channel", "Response timeline", "Disclosure policy"})
        self.assertTrue(rep["problems"])

    def test_out_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "SECURITY.md")
            self.assertEqual(run(["--project", "x", "--out", path])[0], 0)
            code, _, err = run(["--project", "x", "--out", path])
            self.assertEqual(code, 2)
            self.assertIn("--force", err)
            self.assertEqual(run(["--project", "x", "--out", path, "--force"])[0], 0)

    def test_exit_codes(self):
        self.assertEqual(run(["--check", EX])[0], 1)
        self.assertEqual(run(["--contact", "bad@@example.org"])[0], 2)
        self.assertEqual(run(["--fix-days", "2", "--ack-days", "5"])[0], 2)
        self.assertEqual(run(["--check", EX + ".missing"])[0], 2)
        code, out, _ = run(["--project", "demo", "--supported", "1.x"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("# Security Policy"))


if __name__ == "__main__":
    unittest.main()
