import io
from pathlib import Path

import pytest
from PIL import Image

from steganotool import image_stego, web


def make_png(path, w=200, h=200):
    Image.new("RGB", (w, h), color=(120, 180, 200)).save(path)
    return str(path)


@pytest.fixture()
def client():
    app = web.create_app()
    app.config["TESTING"] = True
    return app.test_client()


def upload(client, url, field="carrier", data=b"", filename="cover.png", **extra):
    extra[field] = (io.BytesIO(data), filename)
    return client.post(url, data=extra, content_type="multipart/form-data")


def test_image_roundtrip(client, tmp_path):
    cover = make_png(tmp_path / "cover.png")
    with open(cover, "rb") as f:
        up = upload(client, "/image/encode", data=f.read(),
                    secret="hello-web", password="pw")
    assert up.status_code == 200
    assert up.headers["Content-Disposition"].startswith("attachment")
    down = upload(client, "/image/decode", data=up.data, filename="stego.png",
                  password="pw")
    assert b"hello-web" in down.data
    # interop: web output decodes with the library directly
    stego_path = tmp_path / "stego.png"
    stego_path.write_bytes(up.data)
    assert image_stego.decode(str(stego_path), password="pw") == b"hello-web"


def test_capacity_page(client, tmp_path):
    cover = make_png(tmp_path / "cover.png")
    with open(cover, "rb") as f:
        r = upload(client, "/image/capacity", data=f.read())
    assert r.status_code == 200 and b"capacity" in r.data.lower()


def test_oversized_upload_rejected(tmp_path):
    app = web.create_app(max_upload_mb=0.001)
    app.config["TESTING"] = True
    c = app.test_client()
    r = upload(c, "/image/capacity", data=b"x" * 4096, filename="big.png")
    assert r.status_code == 413 or b"upload limit" in r.data.lower()


def test_error_strips_temp_paths(client, tmp_path):
    cover = make_png(tmp_path / "plain.png")
    with open(cover, "rb") as f:
        r = upload(client, "/image/decode", data=f.read(), filename="plain.png")
    assert r.status_code == 200
    assert str(tmp_path).encode() not in r.data
    assert b"Traceback" not in r.data


def test_home_has_privacy_warning(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"processed on this server" in r.data


def make_wav(path, seconds=1.0, sr=44100):
    import numpy as np
    import soundfile as sf
    t = np.linspace(0, seconds, int(sr * seconds), endpoint=False)
    tone = (0.3 * np.sin(2 * np.pi * 440 * t) * 32767).astype("int16")
    sf.write(path, np.column_stack([tone, tone]), sr, subtype="PCM_16")
    return str(path)


def test_audio_roundtrip(client, tmp_path):
    cover = Path(make_wav(tmp_path / "c.wav")).read_bytes()
    up = upload(client, "/audio/encode", data=cover, filename="c.wav",
                secret="audio-secret", password="pw")
    assert up.status_code == 200, up.data[:200]
    down = upload(client, "/audio/decode", data=up.data, filename="stego.wav",
                  password="pw")
    assert b"audio-secret" in down.data


def test_pdf_roundtrip_and_blank_carrier(client, tmp_path):
    from steganotool import pdf_stego
    src = tmp_path / "doc.pdf"
    pdf_stego.create_blank_pdf(str(src), "carrier")
    up = upload(client, "/pdf/encode", data=src.read_bytes(), filename="doc.pdf",
                secret="pdf-secret", password="pw", method="metadata")
    assert up.status_code == 200, up.data[:200]
    down = upload(client, "/pdf/decode", data=up.data, filename="stego.pdf",
                  password="pw", method="auto")
    assert b"pdf-secret" in down.data
    blank = client.post("/pdf/encode", data={"secret": "blank-pdf", "method": "metadata"},
                        content_type="multipart/form-data")
    assert blank.status_code == 200
    down2 = upload(client, "/pdf/decode", data=blank.data, filename="b.pdf",
                   method="auto")
    assert b"blank-pdf" in down2.data


def test_qr_generate_then_decode_secret(client):
    gen = client.post("/qr/generate", data={
        "cover_text": "https://example.com", "secret": "qr-secret",
        "password": "pw"}, content_type="multipart/form-data")
    assert gen.status_code == 200, gen.data[:200]
    down = upload(client, "/qr/decode", data=gen.data, filename="stego.png",
                  password="pw")
    assert b"qr-secret" in down.data


def test_qr_read_never_500(client):
    r = upload(client, "/qr/read", data=b"not a png at all", filename="x.png")
    assert r.status_code == 200
    assert b"Traceback" not in r.data


def test_text_roundtrip(client):
    enc = client.post("/text/encode", data={
        "cover": "meet at dawn", "secret": "midnight", "password": "pw"},
        content_type="multipart/form-data")
    assert enc.status_code == 200, enc.data[:200]
    stego_text = enc.data.decode()
    down = client.post("/text/decode", data={
        "stego_text": stego_text, "password": "pw"},
        content_type="multipart/form-data")
    assert b"midnight" in down.data


def test_wrong_password_is_form_error_not_500(client, tmp_path):
    cover = make_png(tmp_path / "c.png")
    with open(cover, "rb") as f:
        up = upload(client, "/image/encode", data=f.read(),
                    secret="s3cr3t", password="right")
    down = upload(client, "/image/decode", data=up.data, filename="stego.png",
                  password="wrong")
    assert down.status_code == 200 and b"Traceback" not in down.data


def test_binary_secret_download_only(client, tmp_path):
    cover = make_png(tmp_path / "c.png")
    with open(cover, "rb") as f:
        cover_bytes = f.read()
    up = client.post("/image/encode", data={
        "carrier": (io.BytesIO(cover_bytes), "c.png"),
        "secret_file": (io.BytesIO(b"\x00\xffbinary"), "s.bin")},
        content_type="multipart/form-data")
    assert up.status_code == 200, up.data[:200]
    down = upload(client, "/image/decode", data=up.data, filename="stego.png")
    assert down.data == b"\x00\xffbinary"


def test_empty_secret_file_falls_through_to_typed_secret(client, tmp_path):
    cover = make_png(tmp_path / "c.png")
    with open(cover, "rb") as f:
        cover_bytes = f.read()
    # empty secret_file + typed secret: typed secret must win, not b""
    up = client.post("/image/encode", data={
        "carrier": (io.BytesIO(cover_bytes), "c.png"),
        "secret_file": (io.BytesIO(b""), "empty.bin"),
        "secret": "typed-wins"}, content_type="multipart/form-data")
    assert up.status_code == 200, up.data[:200]
    assert up.headers["Content-Disposition"].startswith("attachment")
    down = upload(client, "/image/decode", data=up.data, filename="stego.png")
    assert b"typed-wins" in down.data
    # empty secret_file alone: validation error, not a silent empty payload
    bad = client.post("/image/encode", data={
        "carrier": (io.BytesIO(cover_bytes), "c.png"),
        "secret_file": (io.BytesIO(b""), "empty.bin")},
        content_type="multipart/form-data")
    assert bad.status_code == 200 and b"secret is required" in bad.data


def test_web_command_parser_defaults():
    from steganotool.cli import build_parser
    args = build_parser().parse_args(["web"])
    assert args.command == "web" and args.host == "127.0.0.1" and args.port == 5000
    args = build_parser().parse_args(["web", "--port", "5050"])
    assert args.port == 5050


def test_security_headers_present(client):
    r = client.get("/")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")
    assert r.headers.get("Referrer-Policy") == "no-referrer"
    assert "no-store" in r.headers.get("Cache-Control", "")


def test_encode_download_no_store(client, tmp_path):
    cover = make_png(tmp_path / "c.png")
    with open(cover, "rb") as f:
        up = upload(client, "/image/encode", data=f.read(), secret="hi")
    assert "no-store" in up.headers.get("Cache-Control", "")


def test_qr_cover_text_length_capped(client):
    gen = client.post("/qr/generate", data={
        "cover_text": "x" * 5000, "secret": "s"},
        headers={"X-Stego-Api": "1"}, content_type="multipart/form-data")
    assert gen.status_code == 400 and "too long" in gen.get_json()["error"]


def test_carrier_input_has_accept(client):
    r = client.get("/?fmt=image&mode=encode&partial=1")
    assert b"accept=" in r.data and b".png" in r.data


def test_partial_workspace(client):
    r = client.get("/?fmt=image&mode=decode&partial=1")
    assert r.status_code == 200
    assert b'action="/image/decode"' in r.data and b"stego-form" in r.data
    assert b"<html" not in r.data.lower()


def test_legacy_get_redirects_to_spa_workspace(client):
    r = client.get("/image/encode")
    assert r.status_code == 302 and "fmt=image" in r.headers["Location"]


def test_static_assets_served(client):
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200


def test_api_decode_returns_json_and_no_store(client, tmp_path):
    cover = make_png(tmp_path / "c.png")
    with open(cover, "rb") as f:
        up = upload(client, "/image/encode", data=f.read(), secret="api-hi")
    down = client.post("/image/decode", data={
        "carrier": (io.BytesIO(up.data), "stego.png")},
        headers={"X-Stego-Api": "1"}, content_type="multipart/form-data")
    assert down.status_code == 200
    assert down.get_json() == {"text": "api-hi"}
    assert "no-store" in down.headers.get("Cache-Control", "")


def test_api_error_returns_json_400(client, tmp_path):
    cover = make_png(tmp_path / "p.png")
    with open(cover, "rb") as f:
        r = client.post("/image/decode", data={
            "carrier": (io.BytesIO(f.read()), "p.png")},
            headers={"X-Stego-Api": "1"}, content_type="multipart/form-data")
    assert r.status_code == 400 and r.get_json()["error"]
    assert str(tmp_path).encode() not in r.data


def test_form_decode_secret_no_store(client, tmp_path):
    cover = make_png(tmp_path / "c.png")
    with open(cover, "rb") as f:
        up = upload(client, "/image/encode", data=f.read(), secret="hi")
    down = upload(client, "/image/decode", data=up.data, filename="stego.png")
    assert "no-store" in down.headers.get("Cache-Control", "")


def test_payload_bytes_invalid_keeps_report(client):
    r = client.post("/capacity", data={"cover_text": "hello", "payload_bytes": "abc"},
                    content_type="multipart/form-data")
    assert r.status_code == 200 and b"whole number" in r.data.lower()


def test_capacity_helper_and_detect(client, tmp_path):
    r = client.post("/capacity", data={"cover_text": "hello", "payload_bytes": "10"},
                    content_type="multipart/form-data")
    assert r.status_code == 200 and b"recommendation" in r.data.lower()
    cover = make_png(tmp_path / "d.png")
    with open(cover, "rb") as f:
        up = upload(client, "/image/encode", data=f.read(), secret="detect-me")
    det = upload(client, "/detect", data=up.data, filename="stego.png")
    assert det.status_code == 200 and b"detect-me" in det.data
