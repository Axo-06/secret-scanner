import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class Repo:
    def __init__(self, path):
        self.path = path

    def git(self, *args, check=True):
        return subprocess.run(
            ["git", *args], cwd=self.path, check=check, capture_output=True,
            text=True, encoding="utf-8",
        )

    def write(self, name, text):
        target = self.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def commit(self, message="commit"):
        self.git("add", "-A")
        self.git("commit", "-m", message)
        return self.git("rev-parse", "HEAD").stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    # Ignore the developer's own Git config, and never touch an enclosing repo.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "Test")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "test@example.com")
    path = tmp_path / "repo"
    path.mkdir()
    r = Repo(path)
    r.git("init", "-b", "main")
    return r
