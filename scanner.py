#!/usr/bin/env python3
"""Find leaked API keys and passwords in files, Git history and staged changes."""
import argparse
import fnmatch
import json
import math
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_RULES = Path(__file__).resolve().with_name("rules.json")
IGNORE_FILE = ".secretsignore"
ALLOW_COMMENT = "secret-scanner:allow"
HOOK_MARKER = "# installed by secret-scanner"
MAX_FILE_BYTES = 5 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}

# Values that stand in for a secret instead of being one.
PLACEHOLDER = re.compile(
    r"example|change[_-]?me|placeholder|dummy|redacted|your[_-]|xxxx|abcdefghij|\*\*\*\*"
    r"|^<.*>$|^\{.*\}$|\$\{|\{\{|^\$[a-z_(]|^%\w"
    r"|^(?:pass|password|passwd|pwd|secret|token|user|root|admin|test|postgres|guest|tiger)$",
    re.IGNORECASE,
)


class ScanError(Exception):
    """The scan could not run, so nothing can be said about the target."""


@dataclass
class Rule:
    id: str
    description: str
    regex: re.Pattern
    keywords: tuple = ()
    min_entropy: float = 0
    needs_digit: bool = False
    paths: re.Pattern = None
    exclude_paths: re.Pattern = None

    def applies_to(self, path):
        if self.paths and not self.paths.search(path):
            return False
        return not (self.exclude_paths and self.exclude_paths.search(path))

    def accepts(self, secret):
        return (
            entropy(secret) >= self.min_entropy
            and (not self.needs_digit or re.search(r"\d", secret))
            and not PLACEHOLDER.search(secret)
        )


@dataclass
class Finding:
    rule: str
    description: str
    path: str
    line: int
    secret: str = field(repr=False)
    commit: str = None

    def as_dict(self):
        return {**vars(self), "secret": redact(self.secret)}


@dataclass
class Result:
    findings: list
    scanned: str
    skipped: list = field(default_factory=list)


def load_rules(path=DEFAULT_RULES):
    try:
        rules = []
        for raw in json.loads(Path(path).read_text(encoding="utf-8")):
            for key in ("regex", "paths", "exclude_paths"):
                if key in raw:
                    raw[key] = re.compile(raw[key])
            raw["keywords"] = tuple(k.lower() for k in raw.get("keywords", ()))
            rules.append(Rule(**raw))
        return rules
    except (OSError, ValueError, TypeError, re.error) as exc:
        raise ScanError(f"cannot load rules from {path}: {exc}") from exc


def entropy(text):
    """Shannon entropy in bits per character."""
    return sum(-n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def redact(secret):
    return secret[: min(4, len(secret) // 4)] + "****"


def scan_line(line, path, number, rules, commit=None):
    """Earlier rules win, so a value is reported once, by its most specific rule."""
    if ALLOW_COMMENT in line:
        return []
    lowered = line.lower()
    findings, taken = [], []
    for rule in rules:
        if rule.keywords and not any(k in lowered for k in rule.keywords):
            continue
        if not rule.applies_to(path):
            continue
        for match in rule.regex.finditer(line):
            group = 1 if rule.regex.groups else 0
            start, end = match.span(group)
            if any(start < e and s < end for s, e in taken):
                continue
            if rule.accepts(match[group]):
                taken.append((start, end))
                findings.append(
                    Finding(rule.id, rule.description, path, number, match[group], commit)
                )
    return findings


# --- Git -------------------------------------------------------------------

def git(cwd, *args):
    try:
        done = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True)
    except OSError as exc:
        raise ScanError(f"cannot run git: {exc}") from exc
    if done.returncode:
        raise ScanError(done.stderr.decode("utf-8", "replace").strip() or "git failed")
    return done.stdout.decode("utf-8", "replace")


def repo_root(path):
    return Path(git(path, "rev-parse", "--show-toplevel").strip())


# Fixed output format, whatever the user's Git config says.
DIFF_FLAGS = (
    "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
    "--no-relative", "--src-prefix=a/", "--dst-prefix=b/",
)


def unquote_path(raw):
    """Undo the C-style quoting Git uses for paths with special characters."""
    raw = raw.rstrip("\t\r")
    if raw.startswith('"'):
        raw = raw[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
    return raw.removeprefix("b/")


def added_lines(diff_lines):
    """Yield (commit, path, line number, text) for each added line of a diff.

    Hunk lengths are counted, so file content that looks like a diff header is
    not mistaken for one.
    """
    commit = path = None
    old_left = new_left = number = 0
    for line in diff_lines:
        if old_left or new_left:
            if line.startswith("+"):
                yield commit, path, number, line[1:]
                number += 1
                new_left -= 1
            elif line.startswith("-"):
                old_left -= 1
        elif line.startswith("commit:"):
            commit = line[7:].strip()
        elif line.startswith("+++ "):
            path = unquote_path(line[4:])
        elif hunk := re.match(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line):
            old_left, new_left = (int(hunk[i]) if hunk[i] else 1 for i in (1, 3))
            number = int(hunk[2])


def scan_diff(diff_lines, root, rules):
    ignored = load_ignore(root)
    findings, seen = [], set()
    for commit, path, number, text in added_lines(diff_lines):
        if ignored(path):
            continue
        for finding in scan_line(text, path, number, rules, commit):
            key = (finding.rule, path, finding.secret)
            if commit is None or key not in seen:
                seen.add(key)
                findings.append(finding)
    return findings


def scan_staged(path, rules):
    root = repo_root(path)
    diff = git(root, "-c", "core.quotePath=false", "diff", "--cached", *DIFF_FLAGS)
    return Result(scan_diff(diff.split("\n"), root, rules), "staged changes")


def scan_history(path, rules):
    """Scan every line ever added on any branch, tag or stash, oldest first."""
    root = repo_root(path)
    commits = int(git(root, "rev-list", "--all", "--count"))
    if git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        print("warning: shallow clone, older commits were not scanned", file=sys.stderr)
    # --remerge-diff shows only what a merge commit changed by hand.
    command = [
        "git", "-C", str(root), "-c", "core.quotePath=false", "log", "--all", "--reverse",
        "--format=commit:%H", "--patch", "--remerge-diff", *DIFF_FLAGS,
    ]
    # Streamed, because the full history of a repo can be larger than memory.
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
        lines = (raw.decode("utf-8", "replace").rstrip("\n") for raw in process.stdout)
        findings = scan_diff(lines, root, rules)
    if process.returncode:
        raise ScanError("git log failed")
    return Result(findings, f"{commits} commits")


# --- Files -----------------------------------------------------------------

def load_ignore(root):
    """Return a function telling whether a path matches a .secretsignore glob."""
    try:
        text = (Path(root) / IGNORE_FILE).read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return lambda path: False
    globs = [g for g in map(str.strip, text.splitlines()) if g and not g.startswith("#")]
    return lambda path: any(fnmatch.fnmatchcase(path, g) for g in globs)


def list_files(root):
    """Files Git would track, or every file when Git has nothing to say."""
    try:
        names = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    except ScanError:
        names = ""
    if names:
        for name in sorted(set(names.split("\0")) - {""}):
            path = root / name
            if path.is_symlink():
                continue
            if path.is_dir():  # a nested repo or submodule
                yield from list_files(path)
            elif path.is_file():
                yield path
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(folder) / name
            if path.is_file() and not path.is_symlink():
                yield path


def read_text(path):
    """Return the file's text, or None if it is binary."""
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


def scan_files(target, rules):
    target = Path(target)
    if target.is_file():
        root, paths = target.parent, [target]
    elif target.is_dir():
        root, paths = target, list_files(target)
    else:
        raise ScanError(f"no such file or folder: {target}")
    ignored = load_ignore(root)
    findings, skipped, count = [], [], 0
    for path in paths:
        name = path.relative_to(root).as_posix()
        if ignored(name):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                skipped.append(name)
                continue
            text = read_text(path)
        except OSError:
            skipped.append(name)
            continue
        if text is None:
            continue
        count += 1
        for number, line in enumerate(text.split("\n"), 1):
            findings += scan_line(line, name, number, rules)
    return Result(findings, f"{count} files", skipped)


# --- Hook ------------------------------------------------------------------

def install_hook(path):
    root = repo_root(path)
    hook = root / git(root, "rev-parse", "--git-path", "hooks/pre-commit").strip()
    if hook.exists() and HOOK_MARKER not in hook.read_text(encoding="utf-8", errors="replace"):
        raise ScanError(f"{hook} already exists; add the scanner to it by hand")
    command = shlex.join(
        [Path(sys.executable).as_posix(), Path(__file__).resolve().as_posix(), "--staged"]
    )
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(f"#!/bin/sh\n{HOOK_MARKER}\nexec {command}\n", encoding="utf-8", newline="\n")
    hook.chmod(0o755)
    return hook


# --- Command line ----------------------------------------------------------

def report(result):
    for f in result.findings:
        commit = f" (commit {f.commit[:10]})" if f.commit else ""
        print(f"{f.path}:{f.line}{commit}  {f.description}  {redact(f.secret)}  [{f.rule}]")
    if result.findings:
        print(
            "\nRevoke any real secret at its provider: deleting the line does not undo the leak."
            f"\nFalse alarm? Add '{ALLOW_COMMENT}' to the line, or its path to {IGNORE_FILE}."
        )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Exit codes: 0 clean, 1 secrets found, 2 scan failed."
    )
    parser.add_argument("path", nargs="?", default=".", help="file, folder or repo (default: .)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="scan every commit on every branch")
    mode.add_argument("--staged", action="store_true", help="scan only what is about to be committed")
    mode.add_argument("--install-hook", action="store_true", help="block commits that add secrets")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument("--rules", default=DEFAULT_RULES, help="use another rules file")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    try:
        if args.install_hook:
            print(f"Installed {install_hook(args.path)}")
            return 0
        scan = scan_history if args.history else scan_staged if args.staged else scan_files
        result = scan(args.path, load_rules(args.rules))
    except ScanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([f.as_dict() for f in result.findings], indent=2))
    else:
        report(result)
    for name in result.skipped:
        print(f"warning: not scanned (unreadable or over 5 MB): {name}", file=sys.stderr)
    print(f"{len(result.findings)} secrets found in {result.scanned}", file=sys.stderr)
    return 1 if result.findings else 0


if __name__ == "__main__":
    sys.exit(main())
