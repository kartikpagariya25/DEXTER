from pathlib import Path

from dexter import authorization


def test_not_authorized_by_default(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path))
    assert authorization.is_authorized("https://example.com") is False
    assert authorization.list_authorized() == []


def test_authorize_then_is_authorized(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path))
    authorization.authorize("https://example.com")
    assert authorization.is_authorized("https://example.com") is True
    assert "https://example.com" in authorization.list_authorized()


def test_trailing_slash_is_ignored(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path))
    authorization.authorize("https://example.com/")
    assert authorization.is_authorized("https://example.com") is True
    assert authorization.is_authorized("https://example.com/") is True


def test_authorize_is_idempotent(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path))
    authorization.authorize("https://example.com")
    authorization.authorize("https://example.com")
    assert authorization.list_authorized() == ["https://example.com"]


def test_revoke_removes_only_that_target(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path))
    authorization.authorize("https://a.example.com")
    authorization.authorize("https://b.example.com")
    authorization.revoke("https://a.example.com")
    assert authorization.is_authorized("https://a.example.com") is False
    assert authorization.is_authorized("https://b.example.com") is True


def test_comment_lines_are_ignored(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path))
    path = authorization._authorized_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# comment\nhttps://example.com\n\n", encoding="utf-8")
    assert authorization.list_authorized() == ["https://example.com"]
