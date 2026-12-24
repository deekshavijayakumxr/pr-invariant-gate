import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GATE = ROOT / "gate.py"
GOOD = ROOT / "fixtures" / "good_pr"
BAD = ROOT / "fixtures" / "bad_pr"


def run_gate(repo_dir, manifest, *extra):
    result = subprocess.run(
        [sys.executable, str(GATE), "--repo-dir", str(repo_dir),
         "--manifest", str(manifest), *extra],
        capture_output=True, text=True, check=False)
    return result.returncode, json.loads(result.stdout)


class GateTestCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = pathlib.Path(temp.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.manifest = self.tmp / "manifest.json"

    def write(self, rel, text):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def scan(self, source):
        """Gate one source file against a fresh manifest, so only AST rules fire."""
        self.write("app.py", source)
        run_gate(self.repo, self.manifest, "--write-manifest")
        return run_gate(self.repo, self.manifest)

    def flagged_lines(self, source):
        code, output = self.scan(source)
        lines = sorted({v["line"] for v in output["violations"]})
        self.assertEqual(code, 1 if lines else 0, output)
        return lines


class FixtureTests(GateTestCase):
    def test_good_pr_passes(self):
        code, output = run_gate(GOOD, GOOD / "manifest.json")
        self.assertEqual((code, output["status"]), (0, "PASS"), output)
        self.assertEqual(output["checked_files"], ["billing.py"])
        self.assertEqual(output["violations"], [])

    def test_bad_pr_blocks_with_both_codes(self):
        code, output = run_gate(BAD, BAD / "manifest.json")
        self.assertEqual((code, output["status"]), (1, "BLOCK"))
        self.assertEqual({v["code"] for v in output["violations"]},
                         {"AST_CURRENCY_TAINT", "ARTIFACT_DIGEST_MISMATCH"})

    def test_alternate_manifest_excludes_in_repo_manifest(self):
        expected = json.loads((GOOD / "manifest.json").read_text())["tree_sha256"]
        code, _ = run_gate(GOOD, self.manifest, "--write-manifest")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(self.manifest.read_text())["tree_sha256"], expected)
        code, output = run_gate(GOOD, self.manifest)
        self.assertEqual((code, output["tree_sha256"]), (0, expected))


class TaintTests(GateTestCase):
    def test_alias_propagates_to_money_target(self):
        source = "def run(amount):\n    rate = 0.029\n    fee = amount * rate\n"
        self.assertEqual(self.flagged_lines(source), [3])

    def test_tainted_return_from_money_function(self):
        source = "def compute_fee(amount):\n    raw = amount / 100\n    return raw\n"
        self.assertEqual(self.flagged_lines(source), [3])

    def test_scopes_do_not_leak(self):
        source = ("rate = 0.029\n"
                  "def a():\n    step = 0.5\n"
                  "def b(amount, rate, step):\n    fee = amount * rate * step\n")
        self.assertEqual(self.flagged_lines(source), [])

    def test_nested_function_does_not_reset_outer_scope(self):
        source = ("def run(amount):\n    rate = 0.029\n"
                  "    def noop():\n        return 1\n"
                  "    fee = amount * rate\n")
        self.assertEqual(self.flagged_lines(source), [5])

    def test_dict_attribute_augmented_and_float_call(self):
        source = ("def run(self, row, amount):\n"
                  "    body = {'fee': amount / 100}\n"
                  "    row['price'] = float(amount)\n"
                  "    self.balance = 1.5\n"
                  "    total = 0\n"
                  "    total /= 2\n")
        self.assertEqual(self.flagged_lines(source), [2, 3, 4, 6])

    def test_comments_docstrings_and_log_strings_are_ignored(self):
        source = ('def compute_fee(amount_cents):\n'
                  '    """Not amount * 0.029 / 100."""\n'
                  '    # fee = amount * 0.029\n'
                  '    print("fee = 0.029 * amount / 100")\n'
                  '    return amount_cents * 290 // 10000\n')
        self.assertEqual(self.flagged_lines(source), [])

    def test_money_names_match_whole_words_only(self):
        names = ("coffee", "feedback", "usdm_path", "Pinring")
        source = "".join(f"{name} = 0.5\n" for name in names)
        self.assertEqual(self.flagged_lines(source), [])

    def test_money_words_in_common_naming_styles(self):
        names = ("fees", "totalPrice", "AMOUNT_USD", "USDAmount",
                 "subtotal", "price2", "_balance")
        source = "".join(f"{name} = 0.5\n" for name in names)
        self.assertEqual(self.flagged_lines(source), list(range(1, len(names) + 1)))
    
    def test_unparseable_file_blocks(self):
        code, output = self.scan("def broken(:\n")
        self.assertEqual(code, 1)
        self.assertEqual(output["violations"][0]["code"], "SCAN_ERROR")


class GitDiffTests(GateTestCase):
    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t",
                        "-c", "user.email=t@example.com",
                        "-c", "commit.gpgsign=false", *args],
                       check=True, capture_output=True)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def test_scans_only_added_or_modified_files(self):
        self.git("init", "-q")
        self.write("legacy.py", "fee = 0.5\n")
        self.write("moved.py", "a = 1\nb = 2\nc = 3\nd = 4\ne = 5\n")
        self.commit("base")
        self.write("new.py", "price = 1.5\n")
        self.write("renamed.py", "a = 1\nb = 2\nc = 3\nd = 4\ne = 5\ntotal = 0.1\n")
        (self.repo / "moved.py").unlink()
        self.commit("head")
        run_gate(self.repo, self.manifest, "--write-manifest")
        code, output = run_gate(self.repo, self.manifest,
                                "--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(code, 1)
        self.assertEqual(output["checked_files"], ["new.py", "renamed.py"])
        self.assertEqual({v["file"] for v in output["violations"]},
                         {"new.py", "renamed.py"})

    def test_bad_ref_blocks(self):
        self.git("init", "-q")
        run_gate(self.repo, self.manifest, "--write-manifest")
        code, output = run_gate(self.repo, self.manifest,
                                "--base", "nope", "--head", "HEAD")
        self.assertEqual((code, output["status"]), (1, "BLOCK"))


if __name__ == "__main__":
    unittest.main()
