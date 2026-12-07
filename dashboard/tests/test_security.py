"""Passwords, encryption at rest and secret redaction."""
from savoir_dashboard import security


def test_password_hash_roundtrip(env):
    h = security.hash_password("a-long-enough-password")
    assert h != "a-long-enough-password"
    assert security.verify_password("a-long-enough-password", h)
    assert not security.verify_password("wrong-password-123", h)


def test_secrets_encrypted_at_rest(env):
    token = security.encrypt_json({"git_token": "ghp_" + "A" * 36})
    assert "ghp_" not in token
    assert security.decrypt_json(token)["git_token"].startswith("ghp_")


def test_redact_known_secret_shapes(env):
    text = (
        "key sk-ant-api03-" + "x" * 40 + " google AIza" + "B" * 35 + " gh ghp_" + "C" * 36
        + " Authorization: Bearer abc.def.ghi https://user:pass@example.com/repo.git api_key=supersecret1"
    )
    out = security.redact(text, extra_secrets=["my-extra-secret"])
    for leaked in ["sk-ant-api03", "AIza" + "B" * 10, "ghp_" + "C" * 10, "abc.def.ghi", "user:pass@", "supersecret1"]:
        assert leaked not in out, leaked
    assert "my-extra-secret" not in security.redact("value my-extra-secret here", ["my-extra-secret"])
