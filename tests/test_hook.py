import json
import os
import stat
import subprocess
from pathlib import Path

import yaml
from typer.testing import CliRunner

from catena.cli import app
from catena.githook import detect_changes, MARKER
from tests.test_graph import SPEC

runner = CliRunner()


def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    return tmp_path


def install(tmp_path, *args):
    return runner.invoke(app, ["hook", "install", "--repo", str(tmp_path), *args])


def test_install_creates_executable_hook(tmp_path):
    r = install(repo(tmp_path))
    assert r.exit_code == 0, r.output
    h = tmp_path / ".git" / "hooks" / "pre-push"
    assert h.is_file() and os.access(h, os.X_OK)
    assert h.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) == 0o111
    text = h.read_text()
    assert text.startswith("#!/bin/sh") and MARKER in text and "catena hook run" in text
    assert subprocess.run(["sh", "-n", str(h)]).returncode == 0
    assert install(tmp_path).exit_code == 0  # idempotent


def test_pre_commit_type_uses_staged(tmp_path):
    assert install(repo(tmp_path), "--type", "pre-commit").exit_code == 0
    h = tmp_path / ".git" / "hooks" / "pre-commit"
    assert "catena hook run --staged" in h.read_text() and os.access(h, os.X_OK)
    assert install(tmp_path, "--type", "bogus").exit_code == 1


def test_foreign_hook_not_clobbered(tmp_path):
    repo(tmp_path)
    h = tmp_path / ".git" / "hooks" / "pre-push"
    h.parent.mkdir(exist_ok=True)
    h.write_text("#!/bin/sh\necho mine\n")
    r = install(tmp_path)
    assert r.exit_code == 1 and h.read_text() == "#!/bin/sh\necho mine\n"
    assert install(tmp_path, "--force").exit_code == 0
    assert (h.with_name("pre-push.bak")).read_text() == "#!/bin/sh\necho mine\n"
    assert MARKER in h.read_text()


def test_hook_script_skip_and_run(tmp_path):
    install(repo(tmp_path))
    h = tmp_path / ".git" / "hooks" / "pre-push"
    assert subprocess.run([str(h)], env={**os.environ, "CATENA_SKIP": "1"}, cwd=tmp_path).returncode == 0


def test_detect_changes(tmp_path):
    (tmp_path / "api.yaml").write_text(yaml.safe_dump({"openapi": "3.0.0", "paths": {}}))
    (tmp_path / "other.yaml").write_text("a: 1\n")
    (tmp_path / "svc.py").write_text("@app.get('/x')\ndef x(): ...\n")
    (tmp_path / "util.py").write_text("x = 1\n")
    ch = detect_changes(tmp_path, ["api.yaml", "other.yaml", "svc.py", "util.py"])
    assert ch == {"specs": ["api.yaml"], "routes": ["svc.py"]}


def test_hook_run_pass_and_fail(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(SPEC))
    r = runner.invoke(app, ["hook", "run", "--spec", "good.json", "--repo", str(tmp_path)])
    assert r.exit_code == 0 and "CATENA: PASS" in r.output and "4 ops" in r.output
    (tmp_path / "bad.json").write_text("{not json")
    r = runner.invoke(app, ["hook", "run", "--spec", "bad.json", "--repo", str(tmp_path)])
    assert r.exit_code == 1 and "CATENA: FAIL" in r.output


def test_hook_run_detects_changed_spec_via_git(tmp_path):
    repo(tmp_path)
    git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=tmp_path, check=True)
    (tmp_path / "README").write_text("x")
    git("add", "-A"); git("commit", "-qm", "a")
    (tmp_path / "api.json").write_text(json.dumps(SPEC))
    git("add", "-A"); git("commit", "-qm", "b")
    r = runner.invoke(app, ["hook", "run", "--repo", str(tmp_path)])
    assert r.exit_code == 0 and "spec api.json: 4 ops" in r.output
    git("commit", "-q", "--allow-empty", "-m", "c")
    r = runner.invoke(app, ["hook", "run", "--repo", str(tmp_path)])
    assert "no API spec or route changes" in r.output


def test_workflow_valid():
    wf = yaml.safe_load((Path(__file__).resolve().parents[1] / ".github/workflows/catena-check.yml").read_text())
    assert {"pull_request", "push"} <= set(wf[True])  # YAML parses `on` as True
    steps = wf["jobs"]["catena"]["steps"]
    assert any("catena hook run" in s.get("run", "") for s in steps)
    assert any(s.get("uses", "").startswith("actions/upload-artifact") for s in steps)
