"""Exercise the offline learner only on tiny, generated archives."""
import hashlib
import io
import json
import sys
import tarfile

import pytest

from scripts import train_loghub as trainer


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(trainer, "ARCHIVE", tmp_path / "tiny.tar.gz")
    monkeypatch.setattr(trainer, "OUTPUT", tmp_path / "results")
    monkeypatch.setattr(trainer, "urlopen", lambda *a, **kw: pytest.fail("Unexpected download"))


def archive(monkeypatch, raw, name="Linux.log", kind=tarfile.REGTYPE):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        item = tarfile.TarInfo(name)
        item.type = kind
        item.size = len(raw)
        tar.addfile(item, io.BytesIO(raw))
    data = buf.getvalue()
    monkeypatch.setattr(trainer, "DIGEST", hashlib.sha256(data).hexdigest())
    trainer.ARCHIVE.write_bytes(data)
    return data


def test_pin_checked_for_cache_and_network(monkeypatch):
    data = archive(monkeypatch, b"first\r\nsecond")
    assert list(trainer.read_log()) == [b"first", b"second"]
    trainer.ARCHIVE.write_bytes(data + b"corrupt")
    with pytest.raises(ValueError, match="SHA-256"):
        list(trainer.read_log())
    trainer.ARCHIVE.unlink()
    monkeypatch.setattr(trainer, "urlopen", lambda *a, **kw: io.BytesIO(data + b"corrupt"))
    with pytest.raises(ValueError, match="SHA-256"):
        list(trainer.read_log())
    assert not trainer.ARCHIVE.exists()
    monkeypatch.setattr(trainer, "MAX_ARCHIVE_BYTES", len(data) - 1)
    with pytest.raises(ValueError, match="download limit"):
        list(trainer.read_log())
    assert not trainer.ARCHIVE.exists()


def test_tar_member_type_and_missing_name(monkeypatch):
    archive(monkeypatch, b"", kind=tarfile.SYMTYPE)
    with pytest.raises(ValueError, match="regular"):
        list(trainer.read_log())
    archive(monkeypatch, b"data", name="another.log")
    with pytest.raises(ValueError, match="missing"):
        list(trainer.read_log())


@pytest.mark.parametrize("limit", ["MAX_LOG_BYTES", "MAX_LINE_BYTES", "MAX_RECORDS"])
def test_bound_log_input(monkeypatch, limit):
    archive(monkeypatch, b"one\ntwo\n")
    monkeypatch.setattr(trainer, limit, 1)
    with pytest.raises(ValueError, match="limit"):
        list(trainer.read_log())


def test_chronology_and_routine_labels(monkeypatch):
    archive(monkeypatch, b"Dec 31 23:59:00 combo su(pam_unix)[100]: session closed for user news\n"
                         b"Jan  1 00:00:00 combo ordinary message\n")
    routine = set()
    a, b = trainer.normalized_rows(routine)
    assert a["occurred_at"].startswith("2005-12-31")
    assert b["occurred_at"].startswith("2006-01-01")
    assert routine == {1}


@pytest.mark.parametrize("value", ["0", "11"])
def test_repeat_limit_before_read(monkeypatch, value):
    monkeypatch.setattr(sys, "argv", ["train_loghub", "--repeat", value])
    with pytest.raises(SystemExit) as exc:
        trainer.main()
    assert exc.value.code == 2


def test_repeatable_fixture_training_and_readback(monkeypatch):
    records = []
    for i in range(50):
        h, m = divmod(i * 5, 60)
        row = f"Jun 5 {h:02}:{m:02}:00 combo su(pam_unix)[100]: session closed for user news\n"
        records.extend([row] * (1 + i % 3))
    archive(monkeypatch, "".join(records).encode())
    monkeypatch.setattr(sys, "argv", ["train_loghub", "--repeat", "2"])
    trainer.main()
    report = json.loads((trainer.OUTPUT / "training-report.json").read_text())
    assert report["results_match"] and report["verified_after_reload"]
    assert report["records"] == len(records)
    assert report["training_windows"] == 35 and report["evaluation_windows"] == 15
    assert report["last_training_window"] < report["first_evaluation_window"]
    assert report["runs"][0] == report["runs"][1]
    assert report["model_sha256"] == hashlib.sha256((trainer.OUTPUT / "model.joblib").read_bytes()).hexdigest()

    monkeypatch.setattr(trainer, "atomic_write", lambda path, data: path.write_bytes(b"changed"))
    monkeypatch.setattr(trainer.joblib, "load", lambda *a: pytest.fail("Loaded modified model"))
    with pytest.raises(ValueError, match="differs"):
        trainer.train_once()
