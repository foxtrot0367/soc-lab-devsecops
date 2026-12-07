"""Adjuntos: validación, permisos, descarga segura y limpieza de restos en disco."""
import os
from pathlib import Path

import pytest
import pytest_asyncio
from sqlmodel import select

from backend import attachments
from backend.database import AsyncSessionLocal
from backend.models import TicketAttachment, UserRole

PASSWORD = "correct-horse-battery"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
PDF = b"%PDF-1.7\n" + b"x" * 64


def _files():
    return sorted(p.name for p in attachments.storage_dir().iterdir())


@pytest.fixture(autouse=True)
def _empty_storage():
    for p in attachments.storage_dir().iterdir():
        p.unlink()
    yield


async def _upload(client, headers, ticket_id, name, data, ctype="application/octet-stream"):
    return await client.post(f"/tickets/{ticket_id}/attachments", headers=headers,
                             files={"file": (name, data, ctype)})


@pytest_asyncio.fixture
async def setup(client, make_user, make_ticket, login):
    ana = await make_user("ana", UserRole.REQUESTER)
    await make_user("bob", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)
    ticket = await make_ticket(ana)
    return dict(ana=await login(client, "ana"), bob=await login(client, "bob"), ag=await login(client, "ag"),
                tid=ticket.ticket_id, ticket=ticket)


async def test_upload_list_and_download_roundtrip(client, setup):
    up = await _upload(client, setup["ana"], setup["tid"], "captura.png", PNG, "text/html")  # el cliente miente

    assert up.status_code == 201
    body = up.json()
    assert body["filename"] == "captura.png" and body["size"] == len(PNG) and body["content_type"] == "image/png"
    assert "stored_name" not in body
    listing = await client.get(f"/tickets/{setup['tid']}/attachments", headers=setup["ag"])
    assert [a["filename"] for a in listing.json()] == ["captura.png"]

    got = await client.get(f"/tickets/{setup['tid']}/attachments/{body['id']}", headers=setup["ag"])
    assert got.status_code == 200 and got.content == PNG


async def test_download_is_always_an_attachment_and_never_sniffed(client, setup):
    up = await _upload(client, setup["ana"], setup["tid"], "informe.pdf", PDF)

    got = await client.get(f"/tickets/{setup['tid']}/attachments/{up.json()['id']}", headers=setup["ana"])

    assert got.headers["content-disposition"].startswith("attachment;")
    assert got.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in got.headers["content-security-policy"] and "no-store" in got.headers["cache-control"]


@pytest.mark.parametrize("name", ["virus.exe", "script.html", "pagina.svg", "shell.php", "sin_extension",
                                  "doble.png.exe", ".png"])
async def test_disallowed_or_missing_extensions_are_rejected(client, setup, name):
    resp = await _upload(client, setup["ana"], setup["tid"], name, PNG)

    assert resp.status_code == 422 and _files() == []


async def test_content_must_match_the_extension(client, setup):
    fake_png = await _upload(client, setup["ana"], setup["tid"], "foto.png", b"<script>alert(1)</script>")
    fake_pdf = await _upload(client, setup["ana"], setup["tid"], "doc.pdf", PNG)
    binary_txt = await _upload(client, setup["ana"], setup["tid"], "nota.txt", b"hola\x00mundo")
    ok_txt = await _upload(client, setup["ana"], setup["tid"], "nota.txt", "línea con acentos ñ\n".encode())

    assert (fake_png.status_code, fake_pdf.status_code, binary_txt.status_code) == (422, 422, 422)
    assert ok_txt.status_code == 201 and len(_files()) == 1  # lo rechazado no deja restos


async def test_empty_and_oversized_files_are_rejected_and_leave_nothing(client, setup):
    empty = await _upload(client, setup["ana"], setup["tid"], "vacio.txt", b"")
    big = await _upload(client, setup["ana"], setup["tid"], "grande.txt", b"a" * (1024 * 1024 + 1))
    exact = await _upload(client, setup["ana"], setup["tid"], "justo.txt", b"a" * (1024 * 1024))

    assert empty.status_code == 422
    assert big.status_code == 413
    assert exact.status_code == 201  # el límite es inclusivo
    assert len(_files()) == 1


async def test_path_traversal_in_the_filename_never_leaves_the_storage_dir(client, setup):
    up = await _upload(client, setup["ana"], setup["tid"], "../../../etc/passwd.txt", b"hola")

    assert up.status_code == 201 and up.json()["filename"] == "passwd.txt"
    assert all("/" not in f and ".." not in f for f in _files())
    assert not Path("/etc/passwd.txt").exists()


@pytest.mark.parametrize("raw, expected", [
    ("a/b\\c.txt", "c.txt"), ("  .oculto.txt  ", "oculto.txt"), ("tab\there\n.txt", "tabhere.txt"),
    ('na<m>e"?.txt', "na_m_e__.txt"), ("", ""), ("x" * 300 + ".txt", None),
])
def test_sanitize_filename(raw, expected):
    out = attachments.sanitize_filename(raw)

    if expected is None:
        assert len(out) <= 200 and out.endswith(".txt")
    else:
        assert out == expected


async def test_stored_names_are_random_and_unrelated_to_the_original(client, setup):
    await _upload(client, setup["ana"], setup["tid"], "secreto.txt", b"a")
    await _upload(client, setup["ana"], setup["tid"], "secreto.txt", b"b")

    names = _files()

    assert len(names) == 2 and all(len(n) == 32 and "secreto" not in n for n in names)


async def test_per_ticket_limit(client, setup):
    codes = [(await _upload(client, setup["ana"], setup["tid"], f"{i}.txt", b"x")).status_code for i in range(5)]

    assert codes == [201, 201, 201, 422, 422] and len(_files()) == 3


async def test_other_requesters_cannot_see_upload_or_download(client, setup):
    up = await _upload(client, setup["ana"], setup["tid"], "privado.txt", b"secreto")
    aid = up.json()["id"]

    assert (await _upload(client, setup["bob"], setup["tid"], "x.txt", b"x")).status_code == 404
    assert (await client.get(f"/tickets/{setup['tid']}/attachments", headers=setup["bob"])).status_code == 404
    assert (await client.get(f"/tickets/{setup['tid']}/attachments/{aid}", headers=setup["bob"])).status_code == 404
    assert (await client.get(f"/tickets/{setup['tid']}/attachments/{aid}")).status_code == 401
    assert (await client.get(f"/tickets/{setup['tid']}/attachments/{aid}", headers=setup["ag"])).status_code == 200


async def test_an_attachment_cannot_be_read_through_another_ticket(client, setup, make_ticket, make_user, login):
    up = await _upload(client, setup["ana"], setup["tid"], "privado.txt", b"secreto")
    carl = await make_user("carl", UserRole.REQUESTER)
    carls = await make_ticket(carl)
    carl_h = await login(client, "carl")

    resp = await client.get(f"/tickets/{carls.ticket_id}/attachments/{up.json()['id']}", headers=carl_h)

    assert resp.status_code == 404  # el id existe, pero no pertenece a ese ticket


async def test_unknown_attachment_and_missing_file_are_404(client, setup):
    up = await _upload(client, setup["ana"], setup["tid"], "a.txt", b"x")
    for f in attachments.storage_dir().iterdir():
        f.unlink()  # el archivo desaparece del disco

    gone = await client.get(f"/tickets/{setup['tid']}/attachments/{up.json()['id']}", headers=setup["ana"])
    unknown = await client.get(f"/tickets/{setup['tid']}/attachments/99999", headers=setup["ana"])

    assert gone.status_code == 404 and unknown.status_code == 404


async def test_tampered_stored_name_in_the_database_cannot_escape_the_dir(client, setup):
    up = await _upload(client, setup["ana"], setup["tid"], "a.txt", b"x")
    async with AsyncSessionLocal() as session:
        row = (await session.exec(select(TicketAttachment))).one()
        row.stored_name = "../../etc/passwd"
        await session.commit()

    resp = await client.get(f"/tickets/{setup['tid']}/attachments/{up.json()['id']}", headers=setup["ana"])

    assert resp.status_code >= 400 and b"root:" not in resp.content


async def test_upload_requires_a_file_field(client, setup):
    resp = await client.post(f"/tickets/{setup['tid']}/attachments", headers=setup["ana"], data={"x": "y"})

    assert resp.status_code == 422


# ─── Web ──────────────────────────────────────────────────────────────────────────────────

async def _web_login(web, username):
    await web.post("/login", data={"username": username, "password": PASSWORD})


async def test_web_upload_download_and_listing(web, setup):
    await _web_login(web, "ana")

    up = await web.post(f"/tickets/{setup['tid']}/attachments", files={"file": ("nota.txt", b"hola", "text/plain")})
    page = (await web.get(f"/tickets/{setup['tid']}")).text
    link = next(part.split('"')[0] for part in page.split('href="') if "/attachments/" in part.split('"')[0])
    got = await web.get(link)

    assert up.status_code == 303 and "err=" not in up.headers["location"]
    assert "nota.txt" in page and "Subir adjunto" in page
    assert got.status_code == 200 and got.content == b"hola"
    assert got.headers["content-disposition"].startswith("attachment")


async def test_web_rejection_shows_the_reason(web, setup):
    await _web_login(web, "ana")

    resp = await web.post(f"/tickets/{setup['tid']}/attachments", files={"file": ("malo.exe", b"MZ", "x/y")})
    page = (await web.get(resp.headers["location"])).text

    assert "err=" in resp.headers["location"] and "no permitido" in page and _files() == []


async def test_web_filenames_are_escaped_in_the_page(web, setup):
    await _web_login(web, "ana")
    await web.post(f"/tickets/{setup['tid']}/attachments",
                   files={"file": ("<img src=x onerror=alert(1)>.txt", b"x", "text/plain")})

    page = (await web.get(f"/tickets/{setup['tid']}")).text

    assert "<img src=x" not in page


async def test_web_other_users_cannot_download_it(web, setup):
    await _web_login(web, "ana")
    await web.post(f"/tickets/{setup['tid']}/attachments", files={"file": ("a.txt", b"x", "text/plain")})
    await web.post("/logout")
    await _web_login(web, "bob")

    resp = await web.get(f"/tickets/{setup['tid']}/attachments/1")

    assert resp.status_code == 404


async def test_web_requires_login_for_attachments(web):
    assert (await web.get("/tickets/SOC-X/attachments/1")).status_code == 303
    assert (await web.post("/tickets/SOC-X/attachments", files={"file": ("a.txt", b"x")})).status_code == 303


async def test_storage_dir_is_the_temporary_one_and_not_inside_the_code():
    assert "soc-attachments-" in str(attachments.storage_dir())
    assert not str(attachments.storage_dir()).startswith(os.getcwd())
