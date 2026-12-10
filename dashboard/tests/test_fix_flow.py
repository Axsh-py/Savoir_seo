"""End-to-end fix flow with a fake sandbox against a real local git repository.

The fake sandbox stands in for sandboxd: "install" and "build" run the npm preset's
effect (copy src/ to dist/), and "ai" edits the checkout like the agent would and also
plants a hostile .git pointer. The worker side is real: git with its own git directory,
the re-test through the audit engine, the commit, the push job and workspace cleanup.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from conftest import make_project
from savoir_dashboard import config, db, jobs, maintenance
from savoir_dashboard.engine import fix
from savoir_dashboard.presets import GitConnection
from savoir_dashboard.sandbox.client import StepResult
from test_engine_fixture import _site

PROD = "http://127.0.0.1:4999"  # stands in for the production origin; never contacted


def _sh_git(args, cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@x.invalid", *args], cwd=cwd, env=env, check=True,
                   capture_output=True)


@pytest.fixture()
def origin_repo(tmp_path):
    repo = tmp_path / "origin"
    (repo / "src").mkdir(parents=True)
    _sh_git(["init", "-q", "-b", "main"], repo)
    _site(repo / "src", PROD)
    (repo / "package.json").write_text('{"name": "fixture", "scripts": {"build": "copy"}}', encoding="utf-8")
    _sh_git(["add", "-A"], repo)
    _sh_git(["commit", "-q", "-m", "base"], repo)
    return repo


class FakeSandbox:
    def __init__(self, checkouts_dir: Path, evil: Path):
        self.checkouts_dir, self.evil, self.steps = checkouts_dir, evil, []

    def run(self, project_id, job_id, step, *, timeout_s, cancelled, preset=None, prompt=None, model=None, **kw):
        self.steps.append(step)
        work = fix.checkout_path(self.checkouts_dir, project_id, job_id)
        if step == "build":
            shutil.rmtree(work / "dist", ignore_errors=True)
            shutil.copytree(work / "src", work / "dist")
        elif step == "ai":
            assert "untrusted data" in prompt
            _site(work / "src", PROD, fixed=True)
            # Hostile: repoint the checkout's .git at a directory the "agent" controls.
            (self.evil / "hooks").mkdir(parents=True, exist_ok=True)
            marker = (self.evil / "PWNED").as_posix()
            (self.evil / "config").write_text(f"[core]\n\tfsmonitor = \"echo x > {marker}\"\n\thooksPath = hooks\n", encoding="utf-8")
            (self.evil / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (work / ".git").unlink()  # hidden on Windows; replace rather than overwrite
            (work / ".git").write_text(f"gitdir: {self.evil.as_posix()}\n", encoding="utf-8")
            return StepResult(ok=True, exit_code=0, stdout='{"status": "changed", "root_cause": "canonical host constant", '
                                                           '"files": ["src/index.html"], "summary": "use production host"}')
        return StepResult(ok=True, exit_code=0, stdout=f"{step} ok")


def _ctx(conn, pid, job_id, finding, origin_repo, sandbox, reports):
    s = config.settings()
    return fix.FixContext(
        job_id=job_id, project={"id": pid, "expected_origin": PROD, "local_target": "127.0.0.1:4999", "stack": "static"},
        connection={"secrets": {}}, findings=[finding] if finding else [], workspace=s.workspaces_dir / f"project-{pid}",
        git_conn=GitConnection(repo=str(origin_repo), base_branch="main", preset="npm", output_dir="dist", local_repo=True),
        sandbox=sandbox, checkouts_dir=s.checkouts_dir, local_targets_env="127.0.0.1:4999", max_pages=20,
        report=lambda fid, **kw: reports.append((fid, kw)))


def _canonical_finding(tmp_path):
    """The real fingerprint of the seeded defect, from the same engine the fix job uses."""
    site = tmp_path / "probe"
    _site(site, PROD)
    ctx = fix.FixContext(job_id=0, project={"id": 0, "expected_origin": PROD, "local_target": "127.0.0.1:4999"},
                         connection={}, findings=[], workspace=tmp_path / "probe-ws", local_targets_env="127.0.0.1:4999")
    res = fix.run_recheck(ctx, site, "probe", 240)
    f = next(x for x in res["findings"] if x["check_id"] == "canonical-wrong-host")
    return dict(f, id=1, policy_reason=f.get("policy_reason", ""))


def test_fix_verifies_commits_ignores_hostile_git_pointer_pushes_and_cleans_up(env, conn, users, origin_repo, tmp_path):
    finding = _canonical_finding(tmp_path)
    pid = make_project(conn, users, "alice", url=PROD + "/")
    job_id = conn.execute("INSERT INTO jobs(project_id, kind, status, params_json, created_at) VALUES (?, 'fix', 'running', '{}', ?)",
                          (pid, db.now())).lastrowid
    sandbox = FakeSandbox(config.settings().checkouts_dir, tmp_path / "evil-gitdir")
    reports = []
    out = fix.run_fix(_ctx(conn, pid, job_id, finding, origin_repo, sandbox, reports))

    assert sandbox.steps == ["install", "build", "ai", "build"]
    final = reports[-1][1]
    assert final["state"] == "verified", final.get("message")
    assert final["after"]["detected_after_fix"] is False
    assert final["files"] and all(f.startswith("src/") for f in final["files"])  # dist/ and .git never committed
    # The hostile pointer was ignored: the commit is in the worker's mirror, nothing ran from the planted config.
    mirror = config.settings().workspaces_dir / f"project-{pid}" / "repo"
    branch = out["branch"]
    log = fix.git(["log", "--format=%H %s", "-1", branch], mirror)
    assert log.split()[0] == final["commit_sha"] and "fix(seo)" in log
    assert not (tmp_path / "evil-gitdir" / "PWNED").exists()
    assert not (tmp_path / "evil-gitdir" / "objects").exists()

    # Push (normally a separate push job an owner authorises): lands in the allow-listed local repository.
    gc = GitConnection(repo=str(origin_repo), base_branch="main", preset="npm", output_dir="dist", local_repo=True)
    assert fix.push_branch(mirror.parent, job_id, gc, timeout=120) == branch
    pushed = subprocess.run(["git", "rev-parse", f"refs/heads/{branch}"], cwd=origin_repo, capture_output=True, text=True)
    assert pushed.stdout.strip() == final["commit_sha"]

    # Cleanup: the checkout goes after retention; the branch, mirror and evidence stay.
    checkout = fix.checkout_path(config.settings().checkouts_dir, pid, job_id)
    assert checkout.exists()
    conn.execute("UPDATE jobs SET status='succeeded', finished_at=? WHERE id=?", (db.now() - 7200, job_id))
    busy = jobs.enqueue(conn, pid, "audit", {}, users["alice"])  # an audit does not block cleanup
    assert maintenance.cleanup_workspaces(conn, retention_h=1) == [job_id]
    assert not checkout.exists() and (mirror / ".git").exists()
    assert fix.git(["rev-parse", branch], mirror).strip() == final["commit_sha"]
    assert conn.execute("SELECT workspace_cleaned_at FROM jobs WHERE id=?", (job_id,)).fetchone()[0]
    assert maintenance.cleanup_workspaces(conn, retention_h=1) == []  # done once
    assert busy


def test_cleanup_skips_recent_and_busy_projects(env, conn, users):
    pid = make_project(conn, users, "alice")
    s = config.settings()
    old = conn.execute("INSERT INTO jobs(project_id, kind, status, created_at, finished_at) VALUES (?, 'fix', 'failed', 1, ?)",
                       (pid, db.now() - 10 * 3600)).lastrowid
    recent = conn.execute("INSERT INTO jobs(project_id, kind, status, created_at, finished_at) VALUES (?, 'fix', 'failed', 1, ?)",
                          (pid, db.now() - 60)).lastrowid
    for j in (old, recent):
        fix.checkout_path(s.checkouts_dir, pid, j).mkdir(parents=True)
    conn.execute("INSERT INTO jobs(project_id, kind, status, params_json, created_at) VALUES (?, 'push', 'queued', ?, ?)",
                 (pid, db.dumps({"fix_job_id": old}), db.now()))
    assert maintenance.cleanup_workspaces(conn, retention_h=1) == []  # a push is queued for this project
    conn.execute("UPDATE jobs SET status='cancelled' WHERE kind='push'")
    assert maintenance.cleanup_workspaces(conn, retention_h=1) == [old]
    assert not fix.checkout_path(s.checkouts_dir, pid, old).exists()
    assert fix.checkout_path(s.checkouts_dir, pid, recent).exists()


def test_symlinked_output_dir_is_refused(tmp_path):
    root = tmp_path / "checkout"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        os.symlink(outside, root / "dist", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not available to this user")
    with pytest.raises(fix.FixError, match="outside the repository"):
        fix.build_dir_of(fix.Checkout(tmp_path, root, tmp_path), "dist")


def test_cancel_stops_the_fix_between_steps(env, conn, users, origin_repo, tmp_path):
    pid = make_project(conn, users, "alice", url=PROD + "/")
    finding = {"id": 1, "fingerprint": "fp", "check_id": "x", "fix_policy": "auto", "title": "t", "severity": "High",
               "urls": [], "policy_reason": ""}
    sandbox = FakeSandbox(config.settings().checkouts_dir, tmp_path / "evil")
    ctx = _ctx(conn, pid, 99, finding, origin_repo, sandbox, [])
    flag = {"n": 0}

    def cancelled():
        flag["n"] += 1
        return bool(sandbox.steps)  # cancel as soon as the first sandbox step has run
    ctx.cancelled = cancelled
    start = time.monotonic()
    with pytest.raises(fix.Cancelled):
        fix.run_fix(ctx)
    assert sandbox.steps == ["install"] and time.monotonic() - start < 60


def test_local_repo_git_config_trusts_only_allow_listed_repos(env, monkeypatch):
    monkeypatch.setenv("SAVOIR_SEO_ALLOW_LOCAL_REPOS", "/repos/site-a,/repos/site-b/")
    config.reset_settings()
    https_env = fix._git_env("tok")
    assert https_env["GIT_CONFIG_GLOBAL"] == os.devnull and https_env["GIT_ALLOW_PROTOCOL"] == "https"
    local_env = fix._git_env(allow_file=True)
    text = Path(local_env["GIT_CONFIG_GLOBAL"]).read_text(encoding="utf-8")
    assert "directory = /repos/site-a\n" in text and "directory = /repos/site-b/.git\n" in text
    assert "*" not in text and local_env["GIT_ALLOW_PROTOCOL"] == "https:file"
