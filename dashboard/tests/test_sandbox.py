"""Sandbox: hardened container spec, strict request validation, credential handling, and the
sandboxd HTTP API (token auth, cancellation, redaction) against a fake Docker."""
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest
from savoir_dashboard.sandbox import server, spec

SECRET_ENV = ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")


def _req(**kw):
    base = {"project_id": 3, "job_id": 41, "step": "build", "preset": "npm", "timeout_s": 600}
    base.update(kw)
    return spec.parse_request(base)


def _spec(req, **kw):
    return spec.container_spec(req, image="savoir-seo:test", volume="sbx-vol", network="sbx-net", limits=spec.Limits(), **kw)


def test_build_container_is_locked_down_and_offline():
    s = _spec(_req())
    hc = s["HostConfig"]
    assert s["User"] == "10001:10001" and hc["Privileged"] is False
    assert hc["CapDrop"] == ["ALL"] and "no-new-privileges:true" in hc["SecurityOpt"]
    assert hc["ReadonlyRootfs"] is True and set(hc["Tmpfs"]) == {"/tmp"}
    assert hc["NetworkMode"] == "none" and s["NetworkDisabled"] is False  # loopback only
    assert hc["Mounts"] == [{"Type": "volume", "Source": "sbx-vol", "Target": "/work", "ReadOnly": False,
                             "VolumeOptions": {"Subpath": "p3/j41", "NoCopy": True}}]
    assert "Binds" not in hc and hc["Memory"] > 0 and hc["PidsLimit"] > 0
    assert s["Cmd"][-3:] == ["npm", "run", "build"] and s["WorkingDir"] == "/work"
    names = {e.split("=", 1)[0] for e in s["Env"]}
    assert not names & set(SECRET_ENV) and not any("SAVOIR" in n or "TOKEN" in n or "SECRET" in n for n in names)


def test_install_has_network_but_no_credentials():
    s = _spec(_req(step="install"))
    assert s["HostConfig"]["NetworkMode"] == "sbx-net" and s["Cmd"][-4:] == ["npm", "ci", "--no-audit", "--no-fund"]
    with pytest.raises(spec.StepRejected):
        _spec(_req(step="install"), ai_env={"ANTHROPIC_API_KEY": "k"})


def test_ai_container_gets_exactly_one_credential_and_scoped_tools():
    req = _req(step="ai", preset="", prompt="fix it", model="claude-opus-5-5")
    s = _spec(req, ai_env={"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-" + "x" * 20}, auth_kind="oauth_token")
    env = dict(e.split("=", 1) for e in s["Env"])
    assert [k for k in env if k in SECRET_ENV] == ["CLAUDE_CODE_OAUTH_TOKEN"]
    cmd = s["Cmd"][4:]
    assert cmd[:3] == ["claude", "-p", "fix it"]
    assert cmd[cmd.index("--tools") + 1] == "Read,Edit,Write,Glob,Grep"
    assert cmd[cmd.index("--permission-mode") + 1] == "dontAsk"
    allowed = cmd[cmd.index("--allowedTools") + 1].split(",")
    denied = cmd[cmd.index("--disallowedTools") + 1].split(",")
    assert "Read(./**)" in allowed and "Bash" in denied and "Read(~/**)" in denied and "Read(//proc/**)" in denied
    assert not any(d.startswith(("Edit(", "Write(")) for d in denied)  # deny rules must never cover /work
    assert "--strict-mcp-config" in cmd and "--no-session-persistence" in cmd and "--bare" not in cmd
    assert "--bare" in spec.agent_command("p", auth_kind="api_key")


@pytest.mark.parametrize("body,match", [
    ({"step": "shell"}, "Unknown step"),
    ({"preset": "custom"}, "no build step"),
    ({"preset": "static"}, "no build step"),
    ({"command": ["sh", "-c", "id"]}, "Unexpected fields"),
    ({"image": "alpine"}, "Unexpected fields"),
    ({"mounts": ["/:/host"]}, "Unexpected fields"),
    ({"timeout_s": 99999}, "out of range"),
    ({"job_id": 0}, "Invalid project or job id"),
    ({"step": "ai", "preset": "", "prompt": ""}, "needs a prompt"),
    ({"step": "ai", "preset": "", "prompt": "x", "model": "m; rm -rf /"}, "Invalid model"),
    ({"step": "build", "prompt": "x"}, "only for the ai step"),
])
def test_requests_cannot_choose_commands_images_or_mounts(body, match):
    base = {"project_id": 3, "job_id": 41, "step": "build", "preset": "npm", "timeout_s": 600}
    base.update(body)
    with pytest.raises(spec.StepRejected, match=match):
        spec.parse_request(base)


def test_ai_auth_passes_only_the_access_token(tmp_path, monkeypatch):
    for k in SECRET_ENV:
        monkeypatch.delenv(k, raising=False)
    creds = tmp_path / "creds.json"
    assert server.ai_auth(creds)[0] is None
    creds.write_text(json.dumps({"claudeAiOauth": {"accessToken": "sk-ant-oat01-ACCESS", "refreshToken": "sk-ant-ort01-REFRESH",
                                                   "expiresAt": (time.time() + 3600) * 1000}}), encoding="utf-8")
    kind, env, _ = server.ai_auth(creds)
    assert kind == "oauth_token" and env == {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-ACCESS"}
    assert "REFRESH" not in json.dumps(env)
    creds.write_text(json.dumps({"claudeAiOauth": {"accessToken": "a", "expiresAt": (time.time() - 10) * 1000}}), encoding="utf-8")
    assert "expired" in server.ai_auth(creds)[2]
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-KEY")
    assert server.ai_auth(creds)[:2] == ("api_key", {"ANTHROPIC_API_KEY": "sk-ant-api03-KEY"})


class FakeDocker:
    def __init__(self, stdout="ok", exit_code=0, hang=False):
        self.created, self.removed, self.killed = [], [], []
        self.stdout, self.exit_code, self.hang = stdout, exit_code, hang
        self.release = threading.Event()

    def version(self):
        return {"Version": "fake"}

    def list(self, labels):
        return [{"Id": "stale1"}]

    def ensure_network(self, name, labels):
        self.network = name

    def image_exists(self, image):
        return True

    def image_id(self, image):
        return "sha256:fake"

    def volume_exists(self, name):
        return True

    def create(self, name, body):
        self.created.append((name, body))
        return f"c{len(self.created)}"

    def start(self, cid):
        pass

    def wait(self, cid, timeout):
        if self.hang:
            if not self.release.wait(timeout):
                raise TimeoutError
            return 137
        return self.exit_code

    def kill(self, cid):
        self.killed.append(cid)
        self.release.set()

    def logs(self, cid, stdout=True, stderr=True, limit=0):
        return self.stdout if stdout else ""

    def remove(self, cid):
        self.removed.append(cid)


def _daemon(tmp_path, docker, monkeypatch):
    monkeypatch.setenv("SAVOIR_SEO_SANDBOX_IMAGE", "savoir-seo:test")
    monkeypatch.setenv("SAVOIR_SEO_SANDBOX_VOLUME", "sbx-vol")
    monkeypatch.setenv("SAVOIR_SEO_SANDBOX_TOKEN_FILE", str(tmp_path / "control" / "token"))
    monkeypatch.setenv("SAVOIR_SEO_CLAUDE_CREDENTIALS_FILE", str(tmp_path / "none.json"))
    for k in SECRET_ENV:
        monkeypatch.delenv(k, raising=False)
    d = server.Sandboxd(server.Config.from_env(), docker=docker)
    d.prepare()
    return d


def test_daemon_runs_removes_and_redacts(tmp_path, monkeypatch):
    docker = FakeDocker(stdout='{"result": "done"}')
    d = _daemon(tmp_path, docker, monkeypatch)
    assert docker.removed == ["stale1"]  # leftovers from a crash are cleaned on start
    token = (tmp_path / "control" / "token").read_text()
    assert len(token) >= 32
    out = d.run(_req())
    assert out["ok"] and out["exit_code"] == 0 and docker.removed[-1] == "c1"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-" + "S" * 30)
    docker.stdout = "leaked sk-ant-api03-" + "S" * 30
    out = d.run(_req(step="ai", preset="", prompt="p"))
    assert "S" * 30 not in out["stdout"] and "[REDACTED]" in out["stdout"]


def test_daemon_ai_without_credential_is_unavailable(tmp_path, monkeypatch):
    docker = FakeDocker()
    d = _daemon(tmp_path, docker, monkeypatch)
    out = d.run(_req(step="ai", preset="", prompt="p"))
    assert out["unavailable"] and docker.created == []


def test_daemon_cancel_kills_the_running_container(tmp_path, monkeypatch):
    docker = FakeDocker(hang=True)
    d = _daemon(tmp_path, docker, monkeypatch)
    res = {}
    t = threading.Thread(target=lambda: res.update(d.run(_req(timeout_s=30))))
    t.start()
    time.sleep(0.3)
    assert d.cancel(41) == 1
    t.join(5)
    assert res["cancelled"] and not res["ok"] and docker.killed and docker.removed[-1] == "c1"
    assert d.run(_req())["cancelled"]  # later steps of a cancelled job are refused
    d.forget(41)
    docker.hang = False
    assert d.run(_req())["ok"]


def test_http_api_requires_the_token(tmp_path, monkeypatch):
    d = _daemon(tmp_path, FakeDocker(), monkeypatch)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(d))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        def call(path, body=None, token=None):
            req = urllib.request.Request(url + path, data=json.dumps(body).encode() if body is not None else None,
                                         method="POST" if body is not None else "GET",
                                         headers={"Authorization": f"Bearer {token}"} if token else {})
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read())

        body = {"project_id": 1, "job_id": 2, "step": "build", "preset": "npm", "timeout_s": 60}
        assert call("/run", body)[0] == 401
        assert call("/run", body, token="wrong")[0] == 401
        assert call("/status", token="wrong")[0] == 401
        assert call("/healthz")[0] == 200
        token = (tmp_path / "control" / "token").read_text()
        assert call("/run", dict(body, command=["id"]), token=token)[0] == 400
        status, out = call("/run", body, token=token)
        assert status == 200 and out["ok"]
        status, st = call("/status", token=token)
        assert st["ok"] and st["ai"]["available"] is False
    finally:
        srv.shutdown()


def test_client_reports_unreachable_sandbox(env, monkeypatch):
    from savoir_dashboard import config
    from savoir_dashboard.sandbox.client import SandboxClient, SandboxUnavailable

    monkeypatch.setenv("SAVOIR_SEO_SANDBOX_URL", "http://127.0.0.1:9")
    config.reset_settings()
    token = config.settings().sandbox_token_file
    import pathlib

    pathlib.Path(token).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(token).write_text("t" * 40)
    with pytest.raises(SandboxUnavailable):
        SandboxClient().status()


def test_profile_tracks_image_content_and_container_spec():
    from savoir_dashboard.sandbox import spec

    lim = spec.Limits(memory_bytes=1024**3, nano_cpus=10**9, pids=256)
    a = spec.profile("sha256:aaa", volume="v", network="n", limits=lim)
    assert a == spec.profile("sha256:aaa", volume="v", network="n", limits=lim)
    assert a != spec.profile("sha256:bbb", volume="v", network="n", limits=lim)
    assert a != spec.profile("sha256:aaa", volume="v", network="other", limits=lim)
