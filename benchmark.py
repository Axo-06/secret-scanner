#!/usr/bin/env python3
"""Measure detection on planted fake secrets, and false positives on clean code.

    python benchmark.py                     plant secrets in a throwaway repo
    python benchmark.py --clean DIR [DIR]   count findings in code you trust
"""
import argparse
import collections
import random
import string
import subprocess
import sys
import tempfile
from pathlib import Path

import scanner

sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
from fakes import provider_secrets  # noqa: E402

ROUNDS = 25
PASSWORD_LINES = {
    "app.py": 'password = "{}"',
    "app.js": "const apiKey = '{}';",
    "config.json": '  "client_secret": "{}",',
    "config.php": "define('DB_PASSWORD', '{}');",
    ".env": "DB_PASSWORD={}",
    "config.yml": "  password: {}",
    "db.py": 'connect("postgres://app:{}@db.internal/app")',
}


def password(rng):
    """8 to 16 random characters, with no guarantee of a digit."""
    alphabet = string.ascii_letters + string.digits + "!%&*_-+"
    return "".join(rng.choices(alphabet, k=rng.randint(8, 16)))


def planted():
    """Return a list of (kind, file name, line, secret)."""
    rng = random.Random(2026)
    cases = []
    for i in range(ROUNDS):
        for rule, secret in provider_secrets(seed=i).items():
            cases.append(("provider token", f"r{i}/{rule}.txt", f"value: {secret}", secret))
        for name, line in PASSWORD_LINES.items():
            secret = password(rng)
            cases.append(("random password", f"r{i}/{name}", line.format(secret), secret))
    return cases


def measure_detection():
    cases, rules = planted(), scanner.load_rules()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)

        def git(*args):
            subprocess.run(
                ["git", "-c", "user.name=Bench", "-c", "user.email=bench@example.com",
                 "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
                cwd=root, check=True, capture_output=True,
            )

        git("init")
        for _, name, line, _ in cases:
            path = root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(f"# first line\n{line}\n", encoding="utf-8")
        in_files = scanner.scan_files(root, rules).findings
        git("add", "-A")
        git("commit", "-m", "leak")
        git("rm", "-r", "-q", ".")
        git("commit", "-m", "delete the secrets")
        in_history = scanner.scan_history(root, rules).findings

    for label, findings in (("files", in_files), ("history, after deletion", in_history)):
        found = {(f.path, f.secret) for f in findings}
        for kind in ("provider token", "random password"):
            group = [c for c in cases if c[0] == kind]
            hits = sum((name, secret) in found for _, name, _, secret in group)
            print(f"{kind:16} in {label:24} {hits}/{len(group)}  ({hits / len(group):.1%})")


def measure_false_positives(folders):
    rules = scanner.load_rules()
    files = lines = 0
    by_rule = collections.Counter()
    for folder in map(Path, folders):
        for path in scanner.list_files(folder):
            if path.stat().st_size <= scanner.MAX_FILE_BYTES:
                text = scanner.read_text(path)
                if text is not None:
                    files += 1
                    lines += text.count("\n")
        for f in scanner.scan_files(folder, rules).findings:
            by_rule[f.rule] += 1
            print(f"{folder.name}/{f.path}:{f.line}  {scanner.redact(f.secret)}  [{f.rule}]")
    print(f"{by_rule.total()} findings in {files} files, {lines} lines  {dict(by_rule)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--clean", nargs="+", metavar="DIR")
    args = parser.parse_args()
    measure_false_positives(args.clean) if args.clean else measure_detection()
