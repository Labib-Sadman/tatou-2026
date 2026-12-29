"""Tests for POST /api/identify-document/<id>.

Uses an in-memory SQLite database, so no MariaDB container is needed.
Secret columns are NOCASE to imitate MariaDB's case-insensitive collation.
"""
import io
import os
import tempfile

os.environ.setdefault("SECRET_KEY", "unit-test-secret-key-0123456789abcdef")
os.environ.setdefault("STORAGE_DIR", tempfile.mkdtemp(prefix="tatou-test-"))

import pytest
from itsdangerous import URLSafeTimedSerializer
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool

import watermarking_utils as WMUtils
from server import app

PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
METHOD, KEY = "toy-eof", "correct-key"
ALICE, BOB = 1, 2
DOC, OTHER_DOC, BOB_DOC = 10, 11, 20


@pytest.fixture
def db():
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    with engine.begin() as c:
        c.execute(text("CREATE TABLE Documents (id INTEGER PRIMARY KEY, ownerid INTEGER)"))
        c.execute(text("""CREATE TABLE Versions (id INTEGER PRIMARY KEY, documentid INTEGER,
                          link TEXT, intended_for TEXT, secret TEXT COLLATE NOCASE,
                          method TEXT, path TEXT)"""))
        # Same login, different accounts: only the email is unique in db/tatou.sql
        c.execute(text("CREATE TABLE Users (id INTEGER PRIMARY KEY, login TEXT)"))
        c.execute(text("INSERT INTO Users VALUES (1, 'same'), (2, 'same')"))
        c.execute(text("INSERT INTO Documents VALUES (10, 1), (11, 1), (20, 2)"))
    old = app.config.get("_ENGINE")
    app.config["_ENGINE"] = engine
    yield engine
    app.config["_ENGINE"] = old


@pytest.fixture
def client(db):
    return app.test_client()


def auth(uid=ALICE):
    s = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="tatou-auth")
    token = s.dumps({"uid": uid, "login": "same", "email": f"u{uid}@example.org"})
    return {"Authorization": f"Bearer {token}"}


def add_version(db, vid, secret, who, doc=DOC, method=METHOD):
    with db.begin() as c:
        c.execute(text("INSERT INTO Versions VALUES (:i, :d, :l, :w, :s, :m, :p)"),
                  {"i": vid, "d": doc, "l": f"link-{vid}", "w": who, "s": secret,
                   "m": method, "p": f"/app/storage/v{vid}.pdf"})


def marked(secret, key=KEY):
    return WMUtils.apply_watermark(METHOD, PDF, secret=secret, key=key)


def identify(client, pdf, doc=DOC, headers=None, **form):
    data = {"method": METHOD, "key": KEY, **form}
    data = {k: v for k, v in data.items() if v is not None}
    if pdf is not None:
        data["file"] = (io.BytesIO(pdf), "leak.pdf")
    return client.post(f"/api/identify-document/{doc}", data=data,
                       headers=auth() if headers is None else headers,
                       content_type="multipart/form-data")


def assert_error(resp, status):
    assert resp.status_code == status
    assert resp.is_json
    assert set(resp.get_json()) == {"error"}
    assert isinstance(resp.get_json()["error"], str)


# ---------- the route works ----------

def test_identifies_the_right_recipient(client, db):
    add_version(db, 1, "s-carol", "carol@example.org")
    add_version(db, 2, "s-dave", "dave@example.org")
    resp = identify(client, marked("s-dave"), position="ignored")
    assert resp.status_code == 200
    assert resp.get_json() == {
        "documentid": DOC, "method": METHOD, "secret": "s-dave",
        "matches": [{"versionid": 2, "intended_for": "dave@example.org"}],
    }


def test_no_match_returns_empty_list(client, db):
    add_version(db, 1, "s-carol", "carol@example.org")
    resp = identify(client, marked("unknown"))
    assert resp.status_code == 200
    assert resp.get_json()["matches"] == []


@pytest.mark.parametrize("method", sorted(WMUtils.METHODS))
def test_works_with_every_registered_method(client, db, tmp_path, method):
    fitz = pytest.importorskip("fitz")
    doc = fitz.open()
    for _ in range(3):
        page = doc.new_page()
        for line in range(40):
            page.insert_text((50, 60 + 18 * line), "The quick brown fox jumps over the lazy dog. " * 2)
    source = tmp_path / "source.pdf"
    doc.save(source)
    if not WMUtils.is_watermarking_applicable(method, source):
        pytest.skip(f"{method} not applicable to the sample PDF")
    leaked = WMUtils.apply_watermark(method, source, secret="s1", key=KEY)
    add_version(db, 1, "s1", "carol@example.org", method=method)
    resp = identify(client, leaked, method=method)
    assert resp.status_code == 200, resp.get_json()
    assert [m["versionid"] for m in resp.get_json()["matches"]] == [1]


# ---------- security requirements ----------

@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer forged"}])
def test_requires_valid_token(client, headers):
    assert_error(identify(client, marked("x"), headers=headers), 401)


def test_foreign_and_missing_document_look_the_same(client):
    foreign = identify(client, marked("x"), doc=BOB_DOC)
    missing = identify(client, marked("x"), doc=9999)
    assert_error(foreign, 404)
    assert_error(missing, 404)
    assert foreign.get_json() == missing.get_json()


def test_ownership_checked_before_file_is_read(client, monkeypatch):
    calls = []
    monkeypatch.setattr(WMUtils, "read_watermark", lambda **k: calls.append(k))
    # Invalid file AND unknown method: a 404 proves ownership was decided first
    assert_error(identify(client, b"not a pdf", doc=BOB_DOC, method="nope"), 404)
    assert calls == []


@pytest.mark.parametrize("change", [{"pdf": None}, {"method": None}, {"key": None},
                                    {"method": ""}, {"key": ""}, {"pdf": b""}])
def test_missing_parameters(client, change):
    args = {"pdf": marked("x"), **change}
    assert_error(identify(client, args.pop("pdf"), **args), 400)


@pytest.mark.parametrize("name", ["nope", "../../etc/passwd", "__class__", "toy-eof; id"])
def test_unknown_method_is_405(client, name):
    assert_error(identify(client, marked("x"), method=name), 405)


def test_non_pdf_rejected(client):
    assert_error(identify(client, b"MZ" + marked("x")), 400)


def test_oversized_upload_is_413(client, monkeypatch):
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 1000)
    assert_error(identify(client, marked("x") + b"A" * 2000), 413)


def test_unreadable_watermark_is_400(client):
    assert_error(identify(client, PDF), 400)                          # no watermark
    assert_error(identify(client, marked("x"), key="wrong"), 400)     # wrong key
    for method in WMUtils.METHODS:                                    # broken PDF
        assert_error(identify(client, b"%PDF-\x00\xff garbage", method=method), 400)


def test_secret_from_file_is_not_sql(client, db):
    add_version(db, 1, "s-carol", "carol@example.org")
    resp = identify(client, marked("' OR '1'='1"))
    assert resp.status_code == 200
    assert resp.get_json()["matches"] == []


def test_secret_comparison_is_exact(client, db):
    add_version(db, 1, "Secret", "carol@example.org")
    add_version(db, 2, "secret", "dave@example.org")
    ids = [m["versionid"] for m in identify(client, marked("secret")).get_json()["matches"]]
    assert ids == [2]


def test_matches_limited_to_document_and_method(client, db):
    add_version(db, 1, "same", "right@example.org")
    add_version(db, 2, "same", "other-doc@example.org", doc=OTHER_DOC)
    add_version(db, 3, "same", "other-user@example.org", doc=BOB_DOC)
    add_version(db, 4, "same", "other-method@example.org", method="another")
    ids = [m["versionid"] for m in identify(client, marked("same")).get_json()["matches"]]
    assert ids == [1]


def test_match_exposes_no_link_or_path(client, db):
    add_version(db, 1, "s", "carol@example.org")
    resp = identify(client, marked("s"))
    assert set(resp.get_json()["matches"][0]) == {"versionid", "intended_for"}
    assert b"link-1" not in resp.data and b"/app/storage" not in resp.data


def test_errors_do_not_leak_internals(client, monkeypatch):
    def boom(**_):
        raise RuntimeError("/app/storage/x SELECT * key=correct-key")
    monkeypatch.setattr(WMUtils, "read_watermark", boom)
    resp = identify(client, marked("x"))
    assert_error(resp, 400)
    for leaked in (b"/app", b"SELECT", b"RuntimeError", b"correct-key"):
        assert leaked not in resp.data


@pytest.mark.parametrize("fails", [False, True])
def test_uploaded_file_is_deleted(client, monkeypatch, fails):
    seen = []

    def spy(*, method, pdf, key):
        assert pdf.exists()
        seen.append(pdf)
        if fails:
            raise ValueError("broken")
        return "s"
    monkeypatch.setattr(WMUtils, "read_watermark", spy)
    identify(client, marked("s"))
    assert len(seen) == 1
    assert not seen[0].exists() and not seen[0].parent.exists()


def test_key_and_secret_are_not_logged(client, caplog):
    with caplog.at_level("DEBUG"):
        identify(client, marked("s-private"))
        identify(client, marked("s-private"), key="wrong-key")
    for private in (KEY, "wrong-key", "s-private"):
        assert private not in caplog.text


def test_call_is_recorded_in_security_log(client, monkeypatch):
    lines = []
    monkeypatch.setattr(app.config["_SEC_LOGGER"], "info", lambda msg, *a: lines.append(msg % a))
    identify(client, marked("x"))
    assert len(lines) == 1
    assert "user=same" in lines[0]
    assert f"POST /api/identify-document/{DOC} -> 200" in lines[0]


# ---------- related problem fixed in this pull request ----------

@pytest.mark.parametrize("path", [f"/api/list-versions/{DOC}", "/api/list-all-versions"])
def test_same_login_does_not_give_access_to_versions(client, db, path):
    add_version(db, 1, "s", "carol@example.org")
    owner = client.get(path, headers=auth(ALICE)).get_json()["versions"]
    other = client.get(path, headers=auth(BOB)).get_json()["versions"]
    assert [v["id"] for v in owner] == [1]
    assert other == []
