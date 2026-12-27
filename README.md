# Secret Scanner

Finds leaked API keys and passwords in files and Git history, and blocks commits that contain them.

A key pushed to a public repo can be found and abused quickly, and deleting the line does not help: the key is still in the history. This tool checks the current files, every past commit, and each new commit before it is made.

```
$ python scanner.py --history
config.py:3 (commit 64ed88f1c2)  GitHub token  ghp_****  [github-token]
1 secrets found in 42 commits
```

The pre-commit hook stopping a commit that contains a (fake) password:

![Terminal: git commit is blocked and the scanner reports a hardcoded password in hook-test.txt, line 1](docs/blocked-commit.png)

## Setup

You need Python 3.10+ and Git 2.36+. There is nothing to install.

| Command | What it does |
| --- | --- |
| `python scanner.py PATH` | Scan a file, folder or repo (skips files Git ignores) |
| `python scanner.py --history PATH` | Scan every commit on every branch |
| `python scanner.py --install-hook PATH` | Block future commits in that repo that add a secret |
| `python scanner.py --json PATH` | Print findings as JSON |

Exit codes: `0` clean, `1` secrets found, `2` the scan could not run. Secrets are always shortened in the output.

The hook stores the path to `scanner.py`, so run `--install-hook` again if you move it.

## How it works

1. **Known formats.** Regex rules match tokens from AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic and others, plus private keys and JWTs.
2. **Telling names.** Values assigned to names such as `password` or `api_key` are checked for a digit and enough entropy (randomness).
3. **Random strings.** Long, high-entropy strings in quotes are reported even without a telling name.

Placeholders such as `your_api_key` and `${DB_PASSWORD}` are ignored. So are images embedded as base64 text. History is read as a stream of diffs, including edits made by hand in merge commits, and each secret is reported with the commit that added it.

To add a rule, add an entry to `rules.json`. If the regex has a group, group 1 is the secret.

**False alarm?** Put `secret-scanner:allow` in a comment on the line, or add a path pattern to `.secretsignore`.

## Results

Run `python benchmark.py` to reproduce the detection numbers.

| Planted fake secrets | Found in files | Found in history after deletion |
| --- | --- | --- |
| Provider tokens (16 types) | 400 / 400 | 400 / 400 |
| Random 8–16 character passwords | 143 / 175 (82%) | 143 / 175 (82%) |

The provider tokens are generated from the same formats the rules look for, so that row shows the rules work, not how the tool does on real leaks.

False alarms were counted with `python benchmark.py --clean DIR` on installed Python packages that were not used to tune the rules:

| Code | Lines | Findings |
| --- | --- | --- |
| aiohttp, pip, sphinx, pandas, matplotlib, networkx, sympy | 2.37 million | 1 |
| twisted | 0.38 million | 67, mostly test keys |
| botocore | 2.24 million | 243, mostly sample tokens and long names in API data files |

## Limits

- Passwords without a digit are missed. This is the price of few false alarms.
- Secrets split across lines, encoded, or inside binary files are missed.
- UTF-16 files are read in a file scan, but Git treats them as binary, so `--history` and the hook skip them.
- Files over 5 MB are skipped in a file scan, with a warning.
- `git commit --no-verify` skips the hook, so run the scanner in CI too.

## Tests

```
pip install pytest
python -m pytest
```

GitHub Actions runs the tests on Linux and Windows, then scans this repo's own history.

Scan only repos you own or have permission to test.
