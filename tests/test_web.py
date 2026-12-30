import io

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
