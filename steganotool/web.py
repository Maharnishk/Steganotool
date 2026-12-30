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

from . import audio_stego, capacity as capacity_mod, image_stego, pdf_stego, qr_stego, text_stego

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
        data = f.read()
        if data:
            return data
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


def _save_into(td_name, storage):
    path = str(Path(td_name) / f"carrier{_ext_of(storage)}")
    storage.save(path)
    return path


def _carrier(td_name):
    storage = request.files.get("carrier")
    if not storage or not storage.filename:
        raise ValueError("carrier file required")
    return storage, _save_into(td_name, storage)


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

    # ------------------------------------------- shared form machinery --
    dec_fields = [f"Carrier: {FILE.format(name='carrier', req=' required')}",
                  f"Password: {PASSWORD}"]
    cap_fields = [f"Carrier: {FILE.format(name='carrier', req=' required')}"]

    def _run(title, path, fields, op):
        td = tempfile.TemporaryDirectory()
        try:
            return op(td.name)
        except HTTPException:
            raise
        except Exception as e:
            return _page(title, _form(path, fields), error=_clean(e))
        finally:
            td.cleanup()

    def _reg(path, title, fields, op, endpoint):
        _route(path, lambda: _page(title, _form(path, fields)),
               lambda: _run(title, path, fields, op), endpoint)

    def _cap_page(info):
        return _page("Capacity",
                     f"<pre>capacity: {html.escape(_clean(json.dumps(info, indent=2)))}</pre>")

    # ------------------------------------------------------------- audio --
    def audio_encode(td):
        storage, path = _carrier(td)
        out = str(Path(td) / f"stego{_ext_of(storage)}")
        audio_stego.encode(path, out, _secret(), _password())
        return _send_bytes(Path(out).read_bytes(), f"stego{_ext_of(storage)}")

    def audio_decode(td):
        _, path = _carrier(td)
        return _secret_response(audio_stego.decode(path, _password()))

    _reg("/audio/encode", "Audio encode", enc_fields, audio_encode, "audio_encode")
    _reg("/audio/decode", "Audio decode", dec_fields, audio_decode, "audio_decode")
    _reg("/audio/capacity", "Audio capacity", cap_fields,
         lambda td: _cap_page(audio_stego.capacity(_carrier(td)[1])),
         "audio_capacity")

    # --------------------------------------------------------------- pdf --
    pdf_methods = SELECT.format(name="method", opts="".join(
        f'<option value="{m}">{m}</option>'
        for m in ("metadata", "invisible", "whitespace")))
    pdf_enc = [f"Carrier (optional): {FILE.format(name='carrier', req='')}",
               f"Secret text: {TEXT.format(name='secret', ph='secret')}",
               f"Secret file: {FILE.format(name='secret_file', req='')}",
               f"Password: {PASSWORD}", f"Method: {pdf_methods}"]
    pdf_dec_methods = SELECT.format(name="method", opts="".join(
        f'<option value="{m}">{m}</option>'
        for m in ("auto", "metadata", "invisible", "whitespace")))
    pdf_dec = [f"Carrier: {FILE.format(name='carrier', req=' required')}",
               f"Password: {PASSWORD}", f"Method: {pdf_dec_methods}"]

    def pdf_encode(td):
        storage = request.files.get("carrier")
        src = (_save_into(td, storage)
               if storage and storage.filename else None)
        out = str(Path(td) / "stego.pdf")
        method = request.form.get("method", "metadata")
        pdf_stego.encode(src, out, _secret(), _password(), method=method)
        return _send_bytes(Path(out).read_bytes(), "stego.pdf")

    def pdf_decode(td):
        _, path = _carrier(td)
        method = request.form.get("method", "auto")
        return _secret_response(
            pdf_stego.decode(path, _password(), method=method))

    _reg("/pdf/encode", "PDF encode", pdf_enc, pdf_encode, "pdf_encode")
    _reg("/pdf/decode", "PDF decode", pdf_dec, pdf_decode, "pdf_decode")

    # ---------------------------------------------------------------- qr --
    ec = SELECT.format(name="ec_level", opts="".join(
        f'<option value="{m}"{" selected" if m == "H" else ""}>{m}</option>'
        for m in ("L", "M", "Q", "H")))
    qr_gen = [f"Visible text: {TEXT.format(name='cover_text', ph='visible QR content')}",
              f"Secret text: {TEXT.format(name='secret', ph='hidden secret (optional)')}",
              f"Secret file: {FILE.format(name='secret_file', req='')}",
              f"Password: {PASSWORD}", f"Error correction: {ec}"]

    def qr_generate(td):
        try:
            secret = _secret()
        except ValueError:
            secret = None
        out = str(Path(td) / "stego.png")
        qr_stego.generate(request.form.get("cover_text", ""), out,
                          secret=secret, password=_password(),
                          ec_level=request.form.get("ec_level", "H"))
        return _send_bytes(Path(out).read_bytes(), "stego.png")

    def qr_decode(td):
        _, path = _carrier(td)
        return _secret_response(qr_stego.decode_secret(path, _password()))

    def qr_read(td):
        _, path = _carrier(td)
        try:
            text = qr_stego.decode_visible(path)
        except ImportError:
            return _page("QR read", "<p>unavailable on this deployment "
                         "(install the <code>cv</code> extra for OpenCV)</p>")
        return _page("QR read", f"<pre>{html.escape(text)}</pre>")

    _reg("/qr/generate", "QR generate", qr_gen, qr_generate, "qr_generate")
    _reg("/qr/decode", "QR decode", dec_fields, qr_decode, "qr_decode")
    _reg("/qr/read", "QR read", cap_fields, qr_read, "qr_read")
    _reg("/qr/capacity", "QR capacity", cap_fields,
         lambda td: _cap_page(qr_stego.capacity(_carrier(td)[1])),
         "qr_capacity")

    # -------------------------------------------------------------- text --
    modes = SELECT.format(name="mode", opts="".join(
        f'<option value="{m}">{m}</option>' for m in ("append", "interleave")))
    text_enc = [f"Cover text: {AREA.format(name='cover', ph='cover text')}",
                f"Cover file: {FILE.format(name='carrier', req='')}",
                f"Secret text: {TEXT.format(name='secret', ph='secret')}",
                f"Secret file: {FILE.format(name='secret_file', req='')}",
                f"Password: {PASSWORD}", f"Mode: {modes}"]
    text_dec = [f"Stego text: {AREA.format(name='stego_text', ph='paste stego text')}",
                f"Or file: {FILE.format(name='carrier', req='')}",
                f"Password: {PASSWORD}"]

    def _text_input(field):
        storage = request.files.get("carrier")
        if storage and storage.filename:
            return storage.read().decode("utf-8")
        return request.form.get(field, "")

    def text_encode(_td):
        cover = _text_input("cover")
        if not cover:
            raise ValueError("cover text required")
        out = text_stego.encode(cover, _secret(), _password(),
                                mode=request.form.get("mode", "append"))
        return _send_bytes(out.encode(), "stego.txt")

    def text_decode(_td):
        stego = _text_input("stego_text")
        if not stego:
            raise ValueError("stego text required")
        return _secret_response(text_stego.decode(stego, _password()))

    _reg("/text/encode", "Text encode", text_enc, text_encode, "text_encode")
    _reg("/text/decode", "Text decode", text_dec, text_decode, "text_decode")

    # --------------------------------------------------- capacity/detect --
    cap_helper = [f"Carrier file (optional): {FILE.format(name='carrier', req='')}",
                  f"Cover text: {AREA.format(name='cover_text', ph='cover text (optional)')}",
                  f"Payload bytes: {TEXT.format(name='payload_bytes', ph='optional')}"]

    def capacity_helper(td):
        storage = request.files.get("carrier")
        cover_text = request.form.get("cover_text", "") or None
        if storage and storage.filename:
            report = capacity_mod.report(path=_save_into(td, storage))
        elif cover_text:
            report = capacity_mod.report(cover_text=cover_text)
        else:
            raise ValueError("provide a carrier file or cover text")
        body = f"<pre>{html.escape(_clean(json.dumps(report, indent=2)))}</pre>"
        raw = request.form.get("payload_bytes", "")
        if raw:
            body += f"<p>recommendation: {html.escape(capacity_mod.recommend(int(raw)))}</p>"
        return _page("Capacity", body)

    def detect(td):
        from .cli import try_autodetect
        _, path = _carrier(td)
        return _secret_response(try_autodetect(path, _password()))

    _reg("/capacity", "Capacity", cap_helper, capacity_helper, "capacity")
    _reg("/detect", "Detect", dec_fields, detect, "detect")

    return app


app = create_app()
