# pr-invariant-gate

![ci](https://github.com/deekshavijayakumxr/pr-invariant-gate/actions/workflows/ci.yml/badge.svg)

A deterministic, zero-LLM merge-queue circuit breaker. Python 3.11+, standard library only
(`git` is needed for `--base`/`--head` and the tests). Meant to run as a separate required
check beside `your existing PR review check`.

- `AST_CURRENCY_TAINT`: float literals, `float()` or `/` reaching money-named code.
- `ARTIFACT_DIGEST_MISMATCH`: the tree differs from the manifest's `tree_sha256`.
- `SCAN_ERROR`: a check could not run (syntax error, bad git ref). It blocks.

## Run

```sh
python3 -m unittest discover -s tests -v
python3 gate.py --repo-dir fixtures/good_pr --manifest fixtures/good_pr/manifest.json
python3 gate.py --repo-dir fixtures/bad_pr --manifest fixtures/bad_pr/manifest.json
```

In a merge queue, record the digest when the agent session ends, then verify that commit:

```sh
python3 gate.py --repo-dir /path/to/repo --manifest /tmp/artifact.json --write-manifest
python3 gate.py --repo-dir /path/to/repo --manifest /tmp/artifact.json --base origin/main --head HEAD
```

## Sample output (`bad_pr`)

```json
{
  "status": "BLOCK",
  "tree_sha256": "a6462a4adcee53dc8318eed982858a064d51d21ee91c8279cb157f26471afde1",
  "checked_files": ["billing.py"],
  "violations": [
    {"code": "ARTIFACT_DIGEST_MISMATCH", "file": "fixtures/bad_pr/manifest.json", "line": 0,
     "detail": "manifest tree_sha256 is e991…226b, computed a646…fde1"},
    {"code": "AST_CURRENCY_TAINT", "file": "billing.py", "line": 8,
     "detail": "tainted value assigned to variable 'fee'"},
    {"code": "AST_CURRENCY_TAINT", "file": "billing.py", "line": 9,
     "detail": "tainted value returned from 'compute_checkout_fee'"}
  ]
}
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | `PASS`, or manifest written |
| 1 | `BLOCK` |
| 2 | Usage error (for example, `--base` without `--head`) |

## Behavior

- `tests`, `.git` and `__pycache__` are not scanned, in both full and diff mode.
- Diff mode reads source from `--head`; renames count as additions.
- Both checks assume `--head` is checked out and clean: AST reads `--head`, the digest reads disk.
- The manifest is a JSON object: `autobot_id`, `session_id`, `artifact_type`, `tree_sha256`.
  `--write-manifest` keeps existing values and fills placeholders for missing IDs.
  This is this tool's own schema.

## Limits

- **The digest is not a signature.** Anyone who can rewrite the manifest can make it match.
  Store it where the PR author cannot write. The ID fields are not verified.
- Taint is a single pass within one scope: it does not follow calls, imports, globals,
  attributes, or loop-carried values. A float passed straight into a call is not flagged.
- Money names match whole words (plus a trailing `s`), so `coffee` passes, but run-together
  names such as `totalprice` or `feerate` are missed. There is no suppression comment.

  On django-oscar (`4890ee2`, `src/`, 488 files): 3 hits, none a money bug on review. Two are
`Decimal` division and one is a non-money `total_weight`. `/` alone does not prove a float.
