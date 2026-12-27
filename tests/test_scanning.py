"""Files, Git history, staged changes, the hook and the command line."""
import json
import subprocess
import sys

import pytest

import scanner
from fakes import PASSWORD, provider_secrets

TOKEN = provider_secrets()["github-token"]
RULES = scanner.load_rules()


def files(path):
    return scanner.scan_files(path, RULES).findings


def history(path):
    return scanner.scan_history(path, RULES).findings


def staged(path):
    return scanner.scan_staged(path, RULES).findings


def where(findings):
    return [(f.path, f.line) for f in findings]


# --- files ---------------------------------------------------------------

def test_reports_path_and_line(repo):
    repo.write("src/a.py", f"x = 1\nt = '{TOKEN}'\n")
    assert where(files(repo.path)) == [("src/a.py", 2)]


def test_gitignored_file_is_skipped(repo):
    repo.write(".gitignore", ".env\n")
    repo.write(".env", TOKEN)
    assert files(repo.path) == []


def test_folder_inside_an_ignored_folder_is_still_scanned(repo):
    repo.write(".gitignore", "scratch/\n")
    repo.write("scratch/a.py", TOKEN)
    assert where(files(repo.path / "scratch")) == [("a.py", 1)]


def test_nested_repo_is_scanned(repo):
    repo.write("inner/a.py", TOKEN)
    subprocess.run(["git", "init"], cwd=repo.path / "inner", check=True, capture_output=True)
    assert where(files(repo.path)) == [("inner/a.py", 1)]


def test_single_file(repo):
    repo.write("a.py", TOKEN)
    assert where(files(repo.path / "a.py")) == [("a.py", 1)]


def test_binary_file_is_skipped(repo):
    (repo.path / "a.bin").write_bytes(b"\0\1" + TOKEN.encode())
    assert files(repo.path) == []


def test_utf16_file_is_scanned(repo):
    # Windows PowerShell's ">" writes UTF-16.
    (repo.path / ".env").write_text(TOKEN, encoding="utf-16")
    assert where(files(repo.path)) == [(".env", 1)]


def test_oversized_file_is_listed_as_skipped(repo, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_FILE_BYTES", 10)
    repo.write("big.txt", TOKEN)
    result = scanner.scan_files(repo.path, RULES)
    assert (result.findings, result.skipped) == ([], ["big.txt"])


def test_ignore_file_excludes_matching_paths(repo):
    repo.write(".secretsignore", "# fixtures\nfixtures/*\n")
    repo.write("fixtures/deep/a.py", TOKEN)
    repo.write("b.py", TOKEN)
    assert where(files(repo.path)) == [("b.py", 1)]


# --- history -------------------------------------------------------------

def test_deleted_secret_is_found_with_the_commit_that_added_it(repo):
    repo.write("a.py", f"x = 1\nt = '{TOKEN}'\n")
    added = repo.commit()
    repo.write("a.py", "x = 1\n")
    repo.commit()
    assert files(repo.path) == []
    assert [(f.path, f.line, f.commit) for f in history(repo.path)] == [("a.py", 2, added)]


def test_secret_on_another_branch_is_found(repo):
    repo.write("a.py", "x = 1\n")
    repo.commit()
    repo.git("checkout", "-b", "feature")
    repo.write("b.py", TOKEN)
    repo.commit()
    repo.git("checkout", "main")
    assert where(history(repo.path)) == [("b.py", 1)]


def test_secret_added_while_merging_is_found(repo):
    repo.write("a.py", "x\n")
    repo.commit()
    repo.git("checkout", "-b", "feature")
    repo.write("b.py", "y\n")
    repo.commit()
    repo.git("checkout", "main")
    repo.write("c.py", "z\n")
    repo.commit()
    repo.git("merge", "--no-commit", "feature")
    repo.write("a.py", f"x\n{TOKEN}\n")
    repo.commit("merge")
    assert where(history(repo.path)) == [("a.py", 2)]


def test_same_secret_re_added_is_reported_once(repo):
    for text in (TOKEN, "gone", TOKEN):
        repo.write("a.py", text)
        repo.commit()
    assert len(history(repo.path)) == 1


def test_added_line_that_looks_like_a_diff_header(repo):
    repo.write("a.txt", f"++ b/fake.txt\n@@ -1 +1 @@\n{TOKEN}\n")
    repo.commit()
    assert where(history(repo.path)) == [("a.txt", 3)]


def test_unusual_file_names(repo):
    repo.write("my notes é.txt", TOKEN)
    repo.commit()
    assert where(history(repo.path)) == [("my notes é.txt", 1)]


def test_history_of_an_empty_repo_is_clean(repo):
    assert history(repo.path) == []


# --- staged and hook -----------------------------------------------------

def test_only_staged_changes_are_scanned(repo):
    repo.write("a.py", TOKEN)
    repo.git("add", "a.py")
    repo.write("b.py", TOKEN)
    assert where(staged(repo.path)) == [("a.py", 1)]


def test_secret_already_committed_does_not_block_other_edits(repo):
    repo.write("a.py", f"{TOKEN}\n")
    repo.commit()
    repo.write("a.py", f"{TOKEN}\nx = 1\n")
    repo.git("add", "a.py")
    assert staged(repo.path) == []


def test_hook_blocks_a_secret_and_allows_a_clean_commit(repo):
    scanner.install_hook(repo.path)
    repo.write("a.py", f'password = "{PASSWORD}"\n')
    repo.git("add", "-A")
    blocked = repo.git("commit", "-m", "leak", check=False)
    assert blocked.returncode != 0
    assert "a.py:1" in blocked.stdout + blocked.stderr
    assert repo.git("rev-parse", "HEAD", check=False).returncode != 0

    repo.write("a.py", "password = load()\n")
    repo.git("add", "-A")
    assert repo.git("commit", "-m", "clean", check=False).returncode == 0


def test_hook_never_replaces_someone_elses_hook(repo):
    hook = repo.path / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n")
    with pytest.raises(scanner.ScanError):
        scanner.install_hook(repo.path)
    assert "mine" in hook.read_text()


def test_hook_can_be_reinstalled(repo):
    scanner.install_hook(repo.path)
    scanner.install_hook(repo.path)


# --- command line --------------------------------------------------------

def run(*args):
    return subprocess.run(
        [sys.executable, scanner.__file__, *map(str, args)],
        capture_output=True, text=True, encoding="utf-8",
    )


def test_exit_code_0_when_clean(repo):
    repo.write("a.py", "x = 1\n")
    assert run(repo.path).returncode == 0


def test_exit_code_1_and_no_full_secret_in_output(repo):
    repo.write("a.py", TOKEN)
    result = run(repo.path)
    assert result.returncode == 1
    assert "a.py:1" in result.stdout
    assert TOKEN not in result.stdout + result.stderr


def test_exit_code_2_for_a_missing_path(repo):
    assert run(repo.path / "nope").returncode == 2


def test_exit_code_2_for_history_outside_git(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert run("--history", tmp_path).returncode == 2


def test_exit_code_2_for_broken_rules(repo):
    repo.write("rules.json", '[{"id": "x", "description": "x", "regex": "("}]')
    assert run("--rules", repo.path / "rules.json", repo.path).returncode == 2


def test_json_output(repo):
    repo.write("a.py", TOKEN)
    result = run("--json", repo.path)
    (finding,) = json.loads(result.stdout)
    assert (finding["rule"], finding["path"], finding["line"]) == ("github-token", "a.py", 1)
    assert TOKEN not in result.stdout
