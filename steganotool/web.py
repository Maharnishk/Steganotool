"""Server-side web UI: forms over the existing stego modules.

Stateless by design: uploads land in a TemporaryDirectory, are processed,
read back into the response, and deleted. Nothing is stored or logged
beyond method/path/status (Flask's default access log).
"""

import html
import json
import os
import re
import tempfile
from pathlib import Path

from flask import Flask, Response, request, send_file
from werkzeug.exceptions import HTTPException

from . import image_stego

WARNING = (
    "Files, secrets and passwords are processed on this server and deleted "
    "after each request. Do not enter secrets that must never leave your "
    "machine here — use the CLI locally for those."
)

NAV = [
    ("Image encode", "/image/encode"), ("Image decode", "/image/decode"),
    ("Image capacity", "/image/capacity"),
    ("Audio encode", "/audio/encode"), ("Audio decode", "/audio/decode"),
    ("Audio capacity", "/audio/capacity"),
    ("PDF encode", "/pdf/encode"), ("PDF decode", "/pdf/decode"),
    ("QR generate", "/qr/generate"), ("QR decode", "/qr/decode"),
    ("QR read", "/qr/read"), ("QR capacity", "/qr/capacity"),
    ("Text encode", "/text/encode"), ("Text decode", "/text/decode"),
    ("Capacity", "/capacity"), ("Detect", "/detect"),
]

PAGE = """<!doctype html><title>{title} — steganotool</title>
<nav>{nav}</nav><main><h1>{title}</h1>
<p><strong>Privacy:</strong> {warning}</p>{error}{body}</main>"""

FILE = '<input type="file" name="{name}"{req}>'
TEXT = '<input type="text" name="{name}" placeholder="{ph}">'
AREA = '<textarea name="{name}" rows="4" cols="60" placeholder="{ph}"></textarea>'
PASSWORD = '<input type="password" name="password" placeholder="password (optional)">'
SELECT = '<select name="{name}">{opts}</select>'


def _page(title, body="", error=""):
    nav = " · ".join(f'<a href="{u}">{html.escape(n)}</a>' for n, u in NAV)
    err = f'<p style="color:red">{html.escape(error)}</p>' if error else ""
    return PAGE.format(title=html.escape(title), nav=nav,
                       warning=html.escape(WARNING), error=err, body=body)


def _form(action, fields, submit="Submit"):
    return (f'<form method="post" action="{action}" '
            f'enctype="multipart/form-data">' + "<br>".join(fields) +
            f'<br><input type="submit" value="{submit}"></form>')


def _clean(message):
    # Module errors embed temp paths; never show server filesystem paths.
    message = re.sub(r"[A-Za-z]:\\[^\s'\"]+", "<file>", str(message))
    return re.sub(r"/(?:tmp|var|home|Users)[^\s'\"]*", "<file>", message)


def _password():
    return request.form.get("password") or None


def _secret():
    f = request.files.get("secret_file")
    if f and f.filename:
        return f.read()
    text = request.form.get("secret", "")
    if text:
        return text.encode()
    raise ValueError("secret is required")


def _save_upload(storage):
    td = tempfile.TemporaryDirectory()
    suffix = Path(storage.filename or "").suffix.lower()
    suffix = re.sub(r"[^a-z0-9.]", "", suffix) or ".bin"
    path = str(Path(td.name) / f"carrier{suffix}")
    storage.save(path)
    return td, path


def _ext_of(storage):
    suffix = Path(storage.filename or "").suffix.lower()
    return re.sub(r"[^a-z0-9.]", "", suffix) or ".bin"


def _send_bytes(data, filename):
    return send_file(_bytes_io(data), as_attachment=True,
                     download_name=filename)


def _bytes_io(data):
    import io
    return io.BytesIO(data)


def _secret_response(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _send_bytes(data, "secret.txt")
    body = f"<pre>{html.escape(text)}</pre>"
    return Response(_page("Decoded secret", body), mimetype="text/html")


def create_app(max_upload_mb=None):
    app = Flask(__name__)
    limit_mb = max_upload_mb
    if limit_mb is None:
        limit_mb = float(os.environ.get("STEGO_MAX_UPLOAD_MB", "25"))
    app.config["MAX_CONTENT_LENGTH"] = int(limit_mb * 1024 * 1024)

    @app.errorhandler(413)
    def too_large(_e):
        return _page("Upload too large",
                     f"<p>upload limit exceeded (max "
                     f"{app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024) or '<1'} MB)</p>",
                     ), 413

    @app.get("/")
    def home():
        return _page("steganotool",
                     "<p>Hide or reveal secrets in images, audio, PDFs, QR "
                     "codes and text. <code>git</code> and <code>batch</code> "
                     "are CLI-only (they need a local repo/directory).</p>")

    # ------------------------------------------------------------- image --
    enc_fields = [f"Carrier: {FILE.format(name='carrier', req=' required')}",
                  f"Secret text: {TEXT.format(name='secret', ph='secret')}",
                  f"Secret file: {FILE.format(name='secret_file', req='')}",
                  f"Password: {PASSWORD}"]

    def image_form(kind):
        if kind == "capacity":
            fields = [f"Carrier: {FILE.format(name='carrier', req=' required')}"]
        elif kind == "encode":
            fields = enc_fields
        else:
            fields = [f"Carrier: {FILE.format(name='carrier', req=' required')}",
                      f"Password: {PASSWORD}"]
        return _page(f"Image {kind}", _form(f"/image/{kind}", fields))

    def image_post(kind):
        td = None
        try:
            storage = request.files["carrier"]
            td, path = _save_upload(storage)
            if kind == "capacity":
                info = image_stego.capacity(path)
                return _page("Image capacity",
                             f"<pre>capacity: {html.escape(json.dumps(info, indent=2))}</pre>")
            if kind == "encode":
                out = str(Path(td.name) / f"stego{_ext_of(storage)}")
                image_stego.encode(path, out, _secret(), _password())
                return _send_bytes(Path(out).read_bytes(),
                                   f"stego{_ext_of(storage)}")
            data = image_stego.decode(path, _password())
            return _secret_response(data)
        except HTTPException:
            raise  # e.g. 413 from Flask's own upload-limit check
        except Exception as e:  # module validation errors -> back to form
            return _page(f"Image {kind}", _form(f"/image/{kind}", enc_fields),
                         error=_clean(e))
        finally:
            if td:
                td.cleanup()

    def _route(path, getfn, postfn, endpoint):
        def view():
            if request.method == "POST":
                return postfn()
            return getfn()
        app.add_url_rule(path, endpoint=endpoint, view_func=view,
                         methods=["GET", "POST"])

    _route("/image/encode", lambda: image_form("encode"),
           lambda: image_post("encode"), "image_encode")
    _route("/image/decode", lambda: image_form("decode"),
           lambda: image_post("decode"), "image_decode")
    _route("/image/capacity", lambda: image_form("capacity"),
           lambda: image_post("capacity"), "image_capacity")

    return app


app = create_app()
