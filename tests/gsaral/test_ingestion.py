"""Ingestion: validation, parsing, dedupe, drop-folder sync with sidecars, scoped deletion."""

import io
import json
import time
import zipfile

import pytest
from src.ingestion.parsers import IngestionValidationError, parse, sanitize_filename, validate

from tests.gsaral.conftest import login, upload

ALLOWED = [".pdf", ".txt", ".md", ".csv", ".json", ".html", ".docx"]


def test_filename_sanitised():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\win.ini") == "win.ini"
    assert "/" not in sanitize_filename("a/b/<script>.txt")


@pytest.mark.parametrize(
    "content,name",
    [
        (b"MZ\x90\x00binary", "evil.exe"),
        (b"not a pdf", "fake.pdf"),
        (b"PK\x03\x04garbage", "fake.docx"),
        (b"text\x00with nul", "a.txt"),
        (b"\xff\xfe\xfa", "latin.txt"),
        (b"", "empty.txt"),
    ],
)
def test_validation_rejects(content, name):
    with pytest.raises(IngestionValidationError):
        validate(content, name, ALLOWED, 5)


def test_validation_size_limit():
    with pytest.raises(IngestionValidationError):
        validate(b"a" * (1024 * 1024 + 1), "big.txt", ALLOWED, 1)


def test_docx_zip_bomb_guard():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", "0" * (210 * 1024 * 1024))
    with pytest.raises(IngestionValidationError):
        validate(buf.getvalue(), "bomb.docx", ALLOWED, 25)


def test_parsers_csv_json_html():
    csv_doc = parse(b"account,product,rate\nA1,FD,7.1\nA2,RD,6.5\n", "rates.csv")
    assert "Record 1" in csv_doc.text and "product: FD" in csv_doc.text
    js = parse(json.dumps({"policy": {"name": "KYC", "limits": [1, 2]}}).encode(), "p.json")
    assert "policy.name: KYC" in js.text
    html = parse(b"<html><title>T</title><script>alert(1)</script><p>Hello</p></html>", "a.html")
    assert "Hello" in html.text and "alert" not in html.text and html.title == "T"


def test_pdf_and_docx_parsing():
    from pypdf import PdfWriter

    w = PdfWriter()
    w.add_blank_page(200, 200)
    buf = io.BytesIO()
    w.write(buf)
    validate(buf.getvalue(), "blank.pdf", ALLOWED, 5)
    assert parse(buf.getvalue(), "blank.pdf").pages == 1

    import docx

    d = docx.Document()
    d.add_paragraph("Loan policy paragraph")
    b = io.BytesIO()
    d.save(b)
    validate(b.getvalue(), "p.docx", ALLOWED, 5)
    assert "Loan policy paragraph" in parse(b.getvalue(), "p.docx").text


def wait_status(client, h, n):
    for _ in range(60):
        jobs = client.get("/api/v1/ingest/jobs", headers=h).json()
        if len([j for j in jobs if j["status"] in ("indexed", "failed")]) >= n:
            return jobs
        time.sleep(0.05)
    raise AssertionError(jobs)


def test_dedupe_same_file_same_tier(client):
    h = login(client, "M001")
    r1 = upload(client, h, "GOLD", "a.txt", "identical content about premium loans").json()["results"][0]
    r2 = upload(client, h, "GOLD", "a.txt", "identical content about premium loans").json()["results"][0]
    assert r2["duplicate"] is True and r1["doc_id"] == r2["doc_id"]
    # same bytes in another tier is a different document
    r3 = upload(client, h, "SILVER", "a.txt", "identical content about premium loans").json()["results"][0]
    assert r3["duplicate"] is False and r3["doc_id"] != r1["doc_id"]


def test_invalid_acl_rejected(client):
    r = upload(client, login(client, "M001"), "GOLD", "a.txt", "data", acl="group:DoesNotExist")
    assert r.status_code == 422
    r = upload(client, login(client, "M001"), "GOLD", "a.txt", "data", acl="role:admin")
    assert r.json()["results"][0]["status"] == "rejected"


def test_drop_folder_sync_with_sidecar(client, settings, tmp_path):
    gold = tmp_path / "GOLD"
    gold.mkdir()
    (gold / "products.csv").write_text("product,rate\nGold FD,7.5\n")
    (gold / "products.csv.meta.json").write_text(json.dumps({"classification": "confidential", "acl": ["group:GoldenUser"], "department": "Wealth"}))
    (gold / "ignore.exe").write_bytes(b"MZ")
    (tmp_path / "SILVER").mkdir()
    (tmp_path / "SILVER" / "s.txt").write_text("silver file")
    svc = client.app.state.ingestion_service
    object.__setattr__(svc.settings.ingestion, "drop_root", str(tmp_path))

    h = login(client, "G001")
    r = client.post("/api/v1/ingest/sync", headers=h, json={"subscription": "GOLD"})
    assert r.status_code == 202, r.text
    assert r.json()["queued"] == ["products.csv"]
    jobs = wait_status(client, h, 1)
    job = jobs[0]
    assert job["status"] == "indexed" and job["classification"] == "confidential" and job["acl"] == ["group:GoldenUser"]
    # GoldenAdmin cannot pull the SILVER drop folder
    assert client.post("/api/v1/ingest/sync", headers=h, json={"subscription": "SILVER"}).status_code == 403
    # second sync = duplicate
    assert client.post("/api/v1/ingest/sync", headers=h, json={"subscription": "GOLD"}).json()["skipped_duplicates"] == ["products.csv"]


def test_delete_is_scoped_to_subscription(client):
    h = login(client, "M001")
    doc_id = upload(client, h, "GOLD", "g.txt", "gold only text").json()["results"][0]["doc_id"]
    wait_status(client, h, 1)
    store = client.app.state.opensearch_client.client.docs
    assert any(d["doc_id"] == doc_id for d in store.values())
    # wrong tier → 404, nothing deleted
    assert client.delete(f"/api/v1/ingest/documents/{doc_id}?subscription=SILVER", headers=h).status_code == 404
    # SilverAdmin cannot delete GOLD documents
    assert client.delete(f"/api/v1/ingest/documents/{doc_id}?subscription=GOLD", headers=login(client, "S001")).status_code == 403
    r = client.delete(f"/api/v1/ingest/documents/{doc_id}?subscription=GOLD", headers=login(client, "G001"))
    assert r.status_code == 200 and r.json()["chunks_deleted"] >= 1
    assert not any(d["doc_id"] == doc_id for d in store.values())


def test_short_document_does_not_crash_chunker():
    from src.services.indexing.text_chunker import TextChunker

    chunks = TextChunker(chunk_size=600, overlap_size=100, min_chunk_size=100).chunk_text("only a few words", "d", "p")
    assert len(chunks) == 1 and chunks[0].text == "only a few words"
