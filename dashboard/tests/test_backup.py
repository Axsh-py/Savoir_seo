"""Backups outside the data directory, verified restores, and encryption-key handling."""
import io
import json
import tarfile
from pathlib import Path

import pytest
from conftest import make_project
from savoir_dashboard import backup, config, db, models


@pytest.fixture()
def populated(env, conn, users):
    pid = make_project(conn, users, "alice")
    models.save_connection(conn, models.user_by_id(conn, users["admin"]), pid, "git",
                           {"repo": "https://github.com/x/y.git", "base_branch": "main", "preset": "npm", "output_dir": "dist"},
                           {"git_token": "ghp_" + "B" * 36})
    s = config.settings()
    run_dir = s.runs_dir / f"project-{pid}" / "run-1"
    run_dir.mkdir(parents=True)
    (run_dir / "result.json").write_text('{"findings": []}', encoding="utf-8")
    (run_dir / "report.pdf").write_bytes(b"%PDF-1.7 test")
    conn.execute("INSERT INTO runs(id, project_id, mode, url, status, started_at, result_path) VALUES (1, ?, 'site', 'u', 'succeeded', 1, ?)",
                 (pid, str(run_dir / "result.json")))
    conn.execute("INSERT INTO reports(run_id, project_id, format, path, created_at) VALUES (1, ?, 'pdf', ?, 1)",
                 (pid, str(run_dir / "report.pdf")))
    return pid


def _switch_data_dir(monkeypatch, path, key=None):
    monkeypatch.setenv("SAVOIR_SEO_DATA_DIR", str(path))
    if key:
        monkeypatch.setenv("SAVOIR_SEO_SECRET_KEY", key)
    config.reset_settings()


def test_backup_and_restore_on_a_fresh_data_dir(populated, tmp_path, monkeypatch):
    out = backup.create_backup(tmp_path / "offsite", keep=3)
    archive = Path(out["file"])
    assert archive.is_file() and (archive.parent / (archive.name + ".sha256")).is_file()
    assert out["counts"]["projects"] == 1 and out["files"] == 3
    manifest = backup.read_manifest(archive)
    key = config.settings().secret_key
    assert len(manifest["key_fingerprint"]) == 24 and key not in json.dumps(manifest)
    with tarfile.open(archive, "r:gz") as tar:  # the key is nowhere in the archive
        assert all(key.encode() not in tar.extractfile(m).read() for m in tar.getmembers())

    _switch_data_dir(monkeypatch, tmp_path / "fresh-volume")
    restored = backup.restore_backup(archive)
    assert restored["integrity"] == "ok" and restored["credentials"] == {"decryptable": 1, "not_decryptable": 0}
    assert restored["counts"]["projects"] == restored["expected_counts"]["projects"] == 1
    conn = db.connect()
    try:
        run = conn.execute("SELECT result_path FROM runs WHERE id=1").fetchone()[0]
        rep = conn.execute("SELECT path FROM reports").fetchone()[0]
    finally:
        conn.close()
    new_root = str(config.settings().data_dir)
    assert run.startswith(new_root) and rep.startswith(new_root)
    assert json.loads(Path(run).read_text(encoding="utf-8")) == {"findings": []}
    assert models.connection(db.connect(), populated, with_secrets=True)["secrets"]["git_token"] == "ghp_" + "B" * 36


def test_restore_refuses_existing_database_without_force(populated, conn, tmp_path):
    out = backup.create_backup(tmp_path / "offsite")
    with pytest.raises(backup.BackupError, match="already exists"):
        backup.restore_backup(Path(out["file"]))
    conn.close()  # the documented procedure stops the app first (Windows also refuses to replace an open file)
    res = backup.restore_backup(Path(out["file"]), force=True)
    assert res["replaced_database"] and res["integrity"] == "ok"


def test_restore_refuses_wrong_key(populated, tmp_path, monkeypatch):
    out = backup.create_backup(tmp_path / "offsite")
    archive = Path(out["file"])
    _switch_data_dir(monkeypatch, tmp_path / "other", key="a-different-key-" + "y" * 40)
    with pytest.raises(backup.BackupError, match="does not match"):
        backup.restore_backup(archive)
    res = backup.restore_backup(archive, allow_key_mismatch=True)
    assert res["credentials"] == {"decryptable": 0, "not_decryptable": 1}


def _rewrite(archive, dest, mutate):
    with tarfile.open(archive, "r:gz") as src, tarfile.open(dest, "w:gz") as out:
        for m in src.getmembers():
            data = src.extractfile(m).read()
            m, data = mutate(m, data)
            if m is not None:
                m.size = len(data)
                out.addfile(m, io.BytesIO(data))


def test_tampered_or_unsafe_archives_are_refused(populated, tmp_path, monkeypatch):
    out = backup.create_backup(tmp_path / "offsite")
    archive = Path(out["file"])
    tampered = tmp_path / "tampered.tar.gz"
    _rewrite(archive, tampered, lambda m, d: (m, d + b"x" if m.name.endswith("result.json") else d))
    evil = tmp_path / "evil.tar.gz"

    def traversal(m, d):
        if m.name.endswith("report.pdf"):
            m.name = "runs/../../outside.txt"
        return m, d

    _rewrite(archive, evil, traversal)
    _switch_data_dir(monkeypatch, tmp_path / "fresh")
    with pytest.raises(backup.BackupError, match="Checksum mismatch"):
        backup.restore_backup(tampered)
    with pytest.raises(backup.BackupError, match="Unsafe path"):
        backup.restore_backup(evil)
    assert not (tmp_path / "outside.txt").exists()
    assert not config.settings().db_path.exists()


def test_prune_keeps_newest(populated, tmp_path):
    import time

    for _ in range(3):
        backup.create_backup(tmp_path / "offsite", keep=2)
        time.sleep(1.1)
    assert len(list((tmp_path / "offsite").glob("savoir-seo-backup-*.tar.gz"))) == 2
