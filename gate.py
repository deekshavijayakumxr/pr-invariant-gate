#!/usr/bin/env python3
"""pr-invariant-gate: deterministic, zero-LLM merge-queue circuit breaker."""

import argparse
import ast
import hashlib
import json
import pathlib
import subprocess
import sys

MONEY_TOKENS = frozenset(
    ("amount", "price", "balance", "fee", "total", "subtotal", "cents", "usd", "inr"))
TREE_SKIP = {".git", "__pycache__"}
SCAN_SKIP = TREE_SKIP | {"tests"}


class GateError(Exception):
    """The gate could not complete a check, so it must block."""


def words(name):
    """Split snake_case, camelCase and ACRONYMCase names into lowercase words."""
    found, current = [], ""
    for index, char in enumerate(name):
        if not char.isalpha():
            found.append(current)
            current = ""
            continue
        following = name[index + 1:index + 2]
        if current and char.isupper() and (
                current[-1].islower() or following.islower()):
            found.append(current)
            current = ""
        current += char
    found.append(current)
    return [word.lower() for word in found if word]


def is_money(name):
    return any(word in MONEY_TOKENS or word.removesuffix("s") in MONEY_TOKENS
               for word in words(name))


def violation(code, file, line, detail):
    return {"code": code, "file": file, "line": line, "detail": detail}


class CurrencyTaintVisitor(ast.NodeVisitor):
    """Single forward pass, with a separate tainted set for every scope."""

    def __init__(self, file):
        self.file = file
        self.violations = []
        self.tainted_vars: set[str] = set()
        self.function_name = None

    def _flag(self, line, detail):
        self.violations.append(violation("AST_CURRENCY_TAINT", self.file, line, detail))

    def _is_tainted(self, expr):
        for node in ast.walk(expr):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                return True
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "float"):
                return True
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                return True
            if isinstance(node, ast.Name) and node.id in self.tainted_vars:
                return True
        return False

    def _taint_target(self, target, line):
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._taint_target(element, line)
        elif isinstance(target, ast.Starred):
            self._taint_target(target.value, line)
        elif isinstance(target, ast.Name):
            self.tainted_vars.add(target.id)
            if is_money(target.id):
                self._flag(line, f"tainted value assigned to variable '{target.id}'")
        elif isinstance(target, ast.Attribute):
            if is_money(target.attr):
                self._flag(line, f"tainted value assigned to attribute '{target.attr}'")
        elif isinstance(target, ast.Subscript):
            key, base = target.slice, target.value
            if (isinstance(key, ast.Constant) and isinstance(key.value, str)
                    and is_money(key.value)):
                self._flag(line, f"tainted value assigned to dict key '{key.value}'")
                return
            name = getattr(base, "id", getattr(base, "attr", ""))
            if is_money(name):
                self._flag(line, f"tainted value written into '{name}'")

    def _assign(self, targets, value, line, true_division=False):
        self.visit(value)  # check dict literals before the targets become tainted
        if true_division or self._is_tainted(value):
            for target in targets:
                self._taint_target(target, line)

    def visit_Assign(self, node):
        self._assign(node.targets, node.value, node.lineno)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._assign([node.target], node.value, node.lineno)

    def visit_AugAssign(self, node):
        self._assign([node.target], node.value, node.lineno,
                     isinstance(node.op, ast.Div))

    def visit_Return(self, node):
        if node.value is None:
            return
        self.visit(node.value)
        name = self.function_name
        if name and is_money(name) and self._is_tainted(node.value):
            self._flag(node.lineno, f"tainted value returned from '{name}'")

    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if (isinstance(key, ast.Constant) and isinstance(key.value, str)
                    and is_money(key.value) and self._is_tainted(value)):
                self._flag(value.lineno, f"dict key '{key.value}' maps to a tainted value")
        self.generic_visit(node)

    def _new_scope(self, function_name, body):
        saved = self.tainted_vars, self.function_name
        self.tainted_vars, self.function_name = set(), function_name
        for statement in body:
            self.visit(statement)
        self.tainted_vars, self.function_name = saved

    def visit_FunctionDef(self, node):
        args = node.args
        positional = args.posonlyargs + args.args
        defaulted = positional[len(positional) - len(args.defaults):]
        pairs = list(zip(defaulted, args.defaults))
        pairs += list(zip(args.kwonlyargs, args.kw_defaults))
        for decorator in node.decorator_list:
            self.visit(decorator)
        for arg, default in pairs:
            if default is None:
                continue
            self.visit(default)
            if is_money(arg.arg) and self._is_tainted(default):
                self._flag(default.lineno, f"parameter '{arg.arg}' has a tainted default")
        self._new_scope(node.name, node.body)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        for expr in node.decorator_list + node.bases + node.keywords:
            self.visit(expr)
        self._new_scope(None, node.body)


def git(repo_dir, *args):
    try:
        result = subprocess.run(["git", "-C", str(repo_dir), *args],
                                capture_output=True, check=False)
    except OSError as exc:
        raise GateError(f"cannot run git: {exc}") from exc
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise GateError(f"git {args[0]} failed: {message}")
    return result.stdout


def is_scannable(rel_path):
    path = pathlib.PurePosixPath(rel_path)
    return path.suffix == ".py" and not SCAN_SKIP.intersection(path.parts[:-1])


def python_sources(repo_dir, base=None, head=None):
    """Yield (relative path, source bytes) for every file that must be scanned."""
    if base and head:
        # --no-renames: a renamed and edited file must show up as "A", not "R".
        listing = git(repo_dir, "diff", "--name-only", "--diff-filter=AM",
                      "--no-renames", "--relative", "-z", "--end-of-options",
                      base, head, "--")
        for raw in sorted(filter(None, listing.split(b"\0"))):
            rel = raw.decode("utf-8", "surrogateescape")
            if is_scannable(rel):
                yield rel, git(repo_dir, "cat-file", "blob", f"{head}:./{rel}")
        return
    for path in sorted(repo_dir.rglob("*.py")):
        rel = path.relative_to(repo_dir).as_posix()
        if path.is_file() and is_scannable(rel):
            yield rel, path.read_bytes()


def scan_source(rel_path, source):
    visitor = CurrencyTaintVisitor(rel_path)
    try:
        visitor.visit(ast.parse(source, filename=rel_path))
    except (SyntaxError, ValueError, RecursionError) as exc:
        line = getattr(exc, "lineno", None) or 0
        return [violation("SCAN_ERROR", rel_path, line, f"cannot analyse file: {exc}")]
    return visitor.violations


def tree_digest(repo_dir, manifest_path):
    manifest_resolved = manifest_path.resolve()
    entries = []
    for path in repo_dir.rglob("*"):
        rel = path.relative_to(repo_dir)
        if TREE_SKIP.intersection(rel.parts) or not path.is_file():
            continue
        if rel.as_posix() == "manifest.json" or path.resolve() == manifest_resolved:
            continue
        data = path.read_bytes().replace(b"\r\n", b"\n")
        entries.append((rel.as_posix(), hashlib.sha256(data).hexdigest()))
    lines = "".join(f"{rel}:{digest}\n" for rel, digest in sorted(entries))
    return hashlib.sha256(lines.encode("utf-8", "surrogateescape")).hexdigest()


def load_manifest(manifest_path):
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GateError(f"cannot read manifest: {exc}") from exc
    if not isinstance(data, dict):
        raise GateError("manifest must be a JSON object")
    return data


def write_manifest(repo_dir, manifest_path):
    existing = load_manifest(manifest_path) if manifest_path.exists() else {}
    manifest = {
        "autobot_id": "local-autobot",
        "session_id": "local-session",
        "artifact_type": "source_tree",
        **existing,
        "tree_sha256": tree_digest(repo_dir, manifest_path),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n",
                             encoding="utf-8", newline="\n")
    return manifest


def check_digest(manifest_path, actual):
    try:
        expected = load_manifest(manifest_path).get("tree_sha256")
    except GateError as exc:
        detail = str(exc)
    else:
        if expected == actual:
            return []
        detail = (f"manifest tree_sha256 is {expected}, computed {actual}"
                  if expected else "manifest has no tree_sha256")
    return [violation("ARTIFACT_DIGEST_MISMATCH", str(manifest_path), 0, detail)]


def report(status, digest, checked, violations):
    print(json.dumps({"status": status, "tree_sha256": digest,
                      "checked_files": checked, "violations": violations}, indent=2))
    return 0 if status == "PASS" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-dir", required=True, type=pathlib.Path)
    parser.add_argument("--manifest", required=True, type=pathlib.Path)
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args(argv)
    if (args.base is None) != (args.head is None):
        parser.error("--base and --head must be passed together")
    if args.base == "" or args.head == "":
        parser.error("--base and --head must not be empty")

    digest, checked, violations = "", [], []
    try:
        if not args.repo_dir.is_dir():
            raise GateError("--repo-dir is not a directory")
        repo_dir = args.repo_dir.resolve()
        if args.write_manifest:
            print(json.dumps(write_manifest(repo_dir, args.manifest), indent=2))
            return 0
        digest = tree_digest(repo_dir, args.manifest)
        violations += check_digest(args.manifest, digest)
        for rel, source in python_sources(repo_dir, args.base, args.head):
            checked.append(rel)
            violations += scan_source(rel, source)
    except (GateError, OSError) as exc:
        violations.append(violation("SCAN_ERROR", str(args.repo_dir), 0, str(exc)))
    return report("BLOCK" if violations else "PASS", digest, checked, violations)


if __name__ == "__main__":
    sys.exit(main())
