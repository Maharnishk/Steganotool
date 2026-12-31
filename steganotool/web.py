"""Server-side web UI: a responsive front end over the existing stego modules.

One registry (`OPS`) describes every operation (format x mode, its form
fields, and its handler). The browser page and the JSON-ish API share the
same endpoints: requests carrying `X-Stego-Api: 1` get JSON for
decode/capacity/error outcomes and file blobs for encodes, plain form
posts get full pages. Stateless by design: uploads land in a
TemporaryDirectory, are processed, read back into the response, and are
deleted. Nothing is stored; secrets/passwords are never logged.
"""

import base64
import html
import io
import json
import os
import re
import tempfile
import zipfile
from dataclasses import dataclass, field as dc_field
from pathlib import Path

from flask import Flask, Response, jsonify, redirect, render_template, request, send_file
from werkzeug.exceptions import HTTPException

from . import audio_stego, capacity as capacity_mod, image_stego, pdf_stego, qr_stego, text_stego

WARNING = (
    "Files, secrets and passwords are processed on this server and deleted "
    "after each request. Do not enter secrets that must never leave your "
    "machine here — use the CLI locally for those."
)


@dataclass
class Field:
    kind: str  # file | text | textarea | password | select
    name: str
    label: str
    required: bool = False
    placeholder: str = ""
    options: tuple = ()
    selected: str | None = None


@dataclass
class Op:
    fmt: str
    mode: str
    title: str
    description: str
    action: str
    submit: str
    fields: list = dc_field(default_factory=list)

    @property
    def key(self):
        return (self.fmt, self.mode)


def _f(kind, name, label, **kw):
    return Field(kind, name, label, **kw)


CARRIER = _f("file", "carrier", "Carrier file", required=True)
CARRIER_OPT = _f("file", "carrier", "Carrier file (optional)")
SECRET_TEXT = _f("text", "secret", "Secret text", placeholder="Type the secret")
SECRET_FILE = _f("file", "secret_file", "Or upload the secret as a file")
PASSWORD = _f("password", "password", "Password", placeholder="Optional — leave blank for no encryption")

OPS = [
    Op("image", "encode", "Hide a secret in an image",
       "Upload a PNG or BMP and a secret. The output looks identical but carries your secret in its pixels.",
       "/image/encode", "Encode image", [CARRIER, SECRET_TEXT, SECRET_FILE, PASSWORD]),
    Op("image", "decode", "Reveal a secret from an image",
       "Upload a PNG or BMP produced by stego (web or CLI) and recover the hidden secret.",
       "/image/decode", "Decode image", [CARRIER, PASSWORD]),
    Op("image", "capacity", "Image capacity",
       "How many bytes can this image carry?",
       "/image/capacity", "Check capacity", [CARRIER]),
    Op("audio", "encode", "Hide a secret in audio",
       "Upload a WAV or FLAC and a secret. The output format matches the input.",
       "/audio/encode", "Encode audio", [CARRIER, SECRET_TEXT, SECRET_FILE, PASSWORD]),
    Op("audio", "decode", "Reveal a secret from audio",
       "Upload a WAV or FLAC produced by stego and recover the hidden secret.",
       "/audio/decode", "Decode audio", [CARRIER, PASSWORD]),
    Op("audio", "capacity", "Audio capacity",
       "How many bytes can this audio file carry?",
       "/audio/capacity", "Check capacity", [CARRIER]),
    Op("pdf", "encode", "Hide a secret in a PDF",
       "Upload a PDF, or leave the carrier empty to start from a blank document, then pick a hiding method.",
       "/pdf/encode", "Encode PDF",
       [CARRIER_OPT, SECRET_TEXT, SECRET_FILE, PASSWORD,
        _f("select", "method", "Method", options=("metadata", "invisible", "whitespace"))]),
    Op("pdf", "decode", "Reveal a secret from a PDF",
       "Upload a PDF produced by stego and recover the hidden secret.",
       "/pdf/decode", "Decode PDF",
       [CARRIER, PASSWORD,
        _f("select", "method", "Method", options=("auto", "metadata", "invisible", "whitespace"))]),
    Op("qr", "generate", "Create a QR code with a hidden secret",
       "The QR still scans to the visible text, but secretly carries your secret. Needs the cv extra only for reading back.",
       "/qr/generate", "Generate QR",
       [_f("text", "cover_text", "Visible QR content", required=True,
           placeholder="https://example.com"),
        _f("text", "secret", "Hidden secret (optional)", placeholder="Leave blank for a plain QR"),
        SECRET_FILE, PASSWORD,
        _f("select", "ec_level", "Error correction", options=("L", "M", "Q", "H"), selected="H")]),
    Op("qr", "decode", "Reveal the hidden secret in a QR code",
       "Upload a QR PNG produced by stego and recover its hidden secret.",
       "/qr/decode", "Decode QR secret", [CARRIER, PASSWORD]),
    Op("qr", "read", "Read a QR code's visible content",
       "Decode what a QR scans to. Requires OpenCV (the cv extra) on the server.",
       "/qr/read", "Read QR", [CARRIER]),
    Op("qr", "capacity", "QR capacity",
       "How much can this QR image carry?",
       "/qr/capacity", "Check capacity", [CARRIER]),
    Op("text", "encode", "Hide a secret in text",
       "Zero-width characters carry the secret invisibly inside ordinary-looking text.",
       "/text/encode", "Encode text",
       [_f("textarea", "cover", "Cover text", placeholder="Text that will seem unchanged"),
        _f("file", "carrier", "Or upload cover text (.txt)"),
        SECRET_TEXT, SECRET_FILE, PASSWORD,
        _f("select", "mode", "Mode", options=("append", "interleave"))]),
    Op("text", "decode", "Reveal a secret from text",
       "Paste stego text (or upload it) and recover the hidden secret.",
       "/text/decode", "Decode text",
       [_f("textarea", "stego_text", "Stego text", placeholder="Paste the stego text here"),
        _f("file", "carrier", "Or upload stego text (.txt)"), PASSWORD]),
    Op("tools", "capacity", "Capacity report",
       "Upload a carrier or paste cover text, optionally with a payload size, and get a capacity report plus a recommendation.",
       "/capacity", "Get report",
       [_f("file", "carrier", "Carrier file (optional)"),
        _f("textarea", "cover_text", "Cover text (optional)"),
        _f("text", "payload_bytes", "Payload bytes (optional)", placeholder="e.g. 500")]),
    Op("tools", "detect", "Detect and decode",
       "Upload any stego file; the format is auto-detected and the secret recovered.",
       "/detect", "Detect and decode", [CARRIER, PASSWORD]),
]

OPS_BY_KEY = {op.key: op for op in OPS}

FORMATS = [
    {"id": "image", "label": "Images", "icon": "IMG",
     "modes": [("encode", "Hide in image"), ("decode", "Extract from image"), ("capacity", "Check capacity")]},
    {"id": "audio", "label": "Audio", "icon": "AUD",
     "modes": [("encode", "Hide in audio"), ("decode", "Extract from audio"), ("capacity", "Check capacity")]},
    {"id": "pdf", "label": "PDF", "icon": "PDF",
     "modes": [("encode", "Hide in PDF"), ("decode", "Extract from PDF")]},
    {"id": "qr", "label": "QR codes", "icon": "QR",
     "modes": [("generate", "Create QR"), ("decode", "Extract secret"), ("read", "Read visible"), ("capacity", "Check capacity")]},
    {"id": "text", "label": "Text", "icon": "TXT",
     "modes": [("encode", "Hide in text"), ("decode", "Extract from text")]},
    {"id": "tools", "label": "Tools", "icon": "TOOL",
     "modes": [("capacity", "Capacity report"), ("detect", "Auto-detect")]},
]

_ACCEPT = {
    "image": ".png,.bmp,image/png,image/bmp",
    "audio": ".wav,.flac,audio/wav,audio/flac",
    "pdf": ".pdf,application/pdf",
    "qr": ".png,.bmp,image/png,image/bmp",
    "text": ".txt,text/plain",
    "tools": "",
}


def _render_fields(fields, fmt=""):
    parts = []
    for f in fields:
        fid = f"f-{f.name}"
        req = " required" if f.required else ""
        label = f'<label for="{fid}">{html.escape(f.label)}</label>'
        if f.kind == "file":
            accept = _ACCEPT.get(fmt, "") if f.name == "carrier" else ""
            accept_attr = f' accept="{accept}"' if accept else ""
            control = f'<input type="file" id="{fid}" name="{f.name}"{req}{accept_attr}>'
        elif f.kind == "password":
            control = (f'<input type="password" id="{fid}" name="{f.name}" '
                       f'placeholder="{html.escape(f.placeholder)}" autocomplete="off">')
        elif f.kind == "textarea":
            control = (f'<textarea id="{fid}" name="{f.name}" rows="4"{req} '
                       f'placeholder="{html.escape(f.placeholder)}"></textarea>')
        elif f.kind == "select":
            opts = "".join(
                f'<option value="{html.escape(o)}"'
                f'{" selected" if o == f.selected else ""}>{html.escape(o)}</option>'
                for o in f.options)
            control = f'<select id="{fid}" name="{f.name}">{opts}</select>'
        else:
            control = (f'<input type="text" id="{fid}" name="{f.name}"{req} '
                       f'placeholder="{html.escape(f.placeholder)}">')
        parts.append(f'<div class="field">{label}{control}</div>')
    return "".join(parts)


def _clean(message, td_name=None):
    message = str(message)
    if td_name:
        message = message.replace(td_name, "<file>")
        message = message.replace(str(Path(td_name)), "<file>")
    message = re.sub(r"[A-Za-z]:\\(?:[^\s'\"]+\\?)+", "<file>", message)
    return re.sub(r"/(?:[^\s'\"]+/)*tmp[^\s'\"]*", "<file>", message)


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


def _ext_of(storage):
    name = Path(storage.filename or "").name
    if name.startswith(".") and len(name) > 1 and name[1:].isalnum():
        return "." + name[1:].lower()
    suffix = Path(name).suffix.lower()
    return re.sub(r"[^a-z0-9.]", "", suffix) or ".bin"


def _save_into(td_name, storage):
    path = str(Path(td_name) / f"carrier{_ext_of(storage)}")
    storage.save(path)
    return path


def _carrier(td_name):
    storage = request.files.get("carrier")
    if not storage or not storage.filename:
        raise ValueError("carrier file required")
    return storage, _save_into(td_name, storage)


def _send_bytes(data, filename):
    resp = send_file(_bytes_io(data), as_attachment=True,
                     download_name=filename)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _bytes_io(data):
    return io.BytesIO(data)


def _cli_zip_bytes():
    package = Path(__file__).resolve().parent
    root = package.parent
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(package.glob("*.py")):
            z.write(path, f"steganotool-cli/steganotool/{path.name}")
        for sub in ("templates", "static"):
            for path in sorted((package / sub).glob("*")):
                if path.is_file():
                    z.write(path, f"steganotool-cli/steganotool/{sub}/{path.name}")
        for name in ("pyproject.toml", "README.md", "requirements.txt"):
            path = root / name
            if path.is_file():
                z.write(path, f"steganotool-cli/{name}")
        z.writestr("steganotool-cli/INSTALL.txt",
                   "Steganotool CLI\n\n"
                   "1. Unzip this archive.\n"
                   "2. pip install .\n"
                   "3. Run: stego --help\n\n"
                   "Without installing (dependencies installed): "
                   "python -m steganotool <command>\n"
                   "Python 3.11 or newer is required.\n")
    return buf.getvalue()


def _wants_api():
    return request.headers.get("X-Stego-Api") == "1"


def _no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _secret_response(data):
    if _wants_api():
        try:
            return _no_store(jsonify(text=data.decode("utf-8")))
        except UnicodeDecodeError:
            return _no_store(jsonify(binary_base64=base64.b64encode(data).decode(),
                                     filename="secret.bin"))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _no_store(_send_bytes(data, "secret.txt"))
    return _no_store(Response(_page("Decoded secret",
                                     f"<pre>{html.escape(text)}</pre>"),
                               mimetype="text/html"))


def _page(title, body="", error="", fmt="tools", mode="detect"):
    workspace = body
    return render_template("base.html", title=title, warning=WARNING,
                           formats=FORMATS, current_fmt=fmt,
                           current_mode=mode, workspace=workspace)


def _workspace(op, error=""):
    modes = next((f["modes"] for f in FORMATS if f["id"] == op.fmt), [])
    cli_prefix = "" if op.fmt == "tools" else f"{op.fmt} "
    return render_template("workspace.html", op={
        "title": op.title, "description": op.description,
        "action": op.action, "submit": op.submit},
        fields_html=_render_fields(op.fields, op.fmt), error=error,
        fmt=op.fmt, mode=op.mode, modes=modes,
        cli_hint=f"stego {cli_prefix}{op.mode} …")


def _op_page(op, error=""):
    return render_template("base.html", title=op.title, warning=WARNING,
                           formats=FORMATS, current_fmt=op.fmt,
                           current_mode=op.mode,
                           workspace=_workspace(op, error))


def _cap_response(info, title="Capacity"):
    if _wants_api():
        return jsonify(result=info)
    return Response(_page(title,
                          f"<pre>capacity: "
                          f"{html.escape(_clean(json.dumps(info, indent=2)))}</pre>"),
                    mimetype="text/html")


def _limit_mb(max_upload_mb):
    if max_upload_mb is not None:
        return max_upload_mb
    try:
        value = float(os.environ.get("STEGO_MAX_UPLOAD_MB", "25"))
    except ValueError:
        return 25
    return value if value > 0 else 25


def create_app(max_upload_mb=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = int(_limit_mb(max_upload_mb) * 1024 * 1024)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' blob:; media-src 'self' blob:; "
            "frame-src 'self' blob:; style-src 'self'; script-src 'self'; "
            "connect-src 'self' blob:; form-action 'self'; base-uri 'self'; "
            "frame-ancestors 'none'")
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        if resp.mimetype == "text/html":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/favicon.ico")
    def favicon():
        return "", 204

    @app.get("/download/cli")
    def download_cli():
        return _send_bytes(_cli_zip_bytes(), "steganotool-cli.zip")

    @app.errorhandler(413)
    def too_large(_e):
        msg = "upload limit exceeded"
        if _wants_api():
            return jsonify(error=msg), 413
        page = _op_page(OPS_BY_KEY[("image", "encode")], error=msg)
        return page, 413

    @app.get("/")
    def home():
        key = (request.args.get("fmt", "image"), request.args.get("mode", "encode"))
        op = OPS_BY_KEY.get(key, OPS_BY_KEY[("image", "encode")])
        if request.args.get("partial") == "1":
            return Response(_workspace(op), mimetype="text/html")
        return _op_page(op)

    def _run(op, fn):
        td = tempfile.TemporaryDirectory()
        try:
            return fn(td.name)
        except HTTPException:
            raise
        except Exception as e:
            msg = _clean(e, td.name)
            if _wants_api():
                return jsonify(error=msg), 400
            return _op_page(op, error=msg)
        finally:
            td.cleanup()

    def _reg(op, fn):
        def view():
            if request.method == "POST":
                return _run(op, fn)
            return redirect(f"/?fmt={op.fmt}&mode={op.mode}")
        app.add_url_rule(op.action, endpoint=f"{op.fmt}_{op.mode}",
                         view_func=view, methods=["GET", "POST"])

    def by_key(fmt, mode):
        return OPS_BY_KEY[(fmt, mode)]

    # ------------------------------------------------------------- image --
    def image_encode(td):
        storage, path = _carrier(td)
        out = str(Path(td) / f"stego{_ext_of(storage)}")
        image_stego.encode(path, out, _secret(), _password())
        return _send_bytes(Path(out).read_bytes(), f"stego{_ext_of(storage)}")

    def image_decode(td):
        _, path = _carrier(td)
        return _secret_response(image_stego.decode(path, _password()))

    _reg(by_key("image", "encode"), image_encode)
    _reg(by_key("image", "decode"), image_decode)
    _reg(by_key("image", "capacity"),
         lambda td: _cap_response(image_stego.capacity(_carrier(td)[1])))

    # ------------------------------------------------------------- audio --
    def audio_encode(td):
        storage, path = _carrier(td)
        out = str(Path(td) / f"stego{_ext_of(storage)}")
        audio_stego.encode(path, out, _secret(), _password())
        return _send_bytes(Path(out).read_bytes(), f"stego{_ext_of(storage)}")

    def audio_decode(td):
        _, path = _carrier(td)
        return _secret_response(audio_stego.decode(path, _password()))

    _reg(by_key("audio", "encode"), audio_encode)
    _reg(by_key("audio", "decode"), audio_decode)
    _reg(by_key("audio", "capacity"),
         lambda td: _cap_response(audio_stego.capacity(_carrier(td)[1])))

    # --------------------------------------------------------------- pdf --
    def pdf_encode(td):
        storage = request.files.get("carrier")
        src = (_save_into(td, storage)
               if storage and storage.filename else None)
        out = str(Path(td) / "stego.pdf")
        pdf_stego.encode(src, out, _secret(), _password(),
                         method=request.form.get("method", "metadata"))
        return _send_bytes(Path(out).read_bytes(), "stego.pdf")

    def pdf_decode(td):
        _, path = _carrier(td)
        return _secret_response(pdf_stego.decode(
            path, _password(), method=request.form.get("method", "auto")))

    _reg(by_key("pdf", "encode"), pdf_encode)
    _reg(by_key("pdf", "decode"), pdf_decode)

    # ---------------------------------------------------------------- qr --
    def qr_generate(td):
        try:
            secret = _secret()
        except ValueError:
            secret = None
        cover_text = request.form.get("cover_text", "")
        if len(cover_text) > 2000:
            raise ValueError("cover text too long (max 2000 characters)")
        out = str(Path(td) / "stego.png")
        qr_stego.generate(cover_text, out,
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
            if _wants_api():
                return jsonify(unavailable=True,
                               error="unavailable on this deployment")
            return Response(_page("QR read",
                                  "<p>unavailable on this deployment "
                                  "(install the <code>cv</code> extra for OpenCV)</p>"),
                            mimetype="text/html")
        if _wants_api():
            return jsonify(text=text)
        return Response(_page("QR read", f"<pre>{html.escape(text)}</pre>"),
                        mimetype="text/html")

    _reg(by_key("qr", "generate"), qr_generate)
    _reg(by_key("qr", "decode"), qr_decode)
    _reg(by_key("qr", "read"), qr_read)
    _reg(by_key("qr", "capacity"),
         lambda td: _cap_response(qr_stego.capacity(_carrier(td)[1])))

    # -------------------------------------------------------------- text --
    def _text_input(field_name):
        storage = request.files.get("carrier")
        if storage and storage.filename:
            return storage.read().decode("utf-8")
        return request.form.get(field_name, "")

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

    _reg(by_key("text", "encode"), text_encode)
    _reg(by_key("text", "decode"), text_decode)

    # --------------------------------------------------- capacity/detect --
    def capacity_helper(td):
        storage = request.files.get("carrier")
        cover_text = request.form.get("cover_text", "") or None
        if storage and storage.filename:
            report = capacity_mod.report(path=_save_into(td, storage))
        elif cover_text:
            report = capacity_mod.report(cover_text=cover_text)
        else:
            raise ValueError("provide a carrier file or cover text")
        recommendation = None
        rec_error = None
        raw = request.form.get("payload_bytes", "")
        if raw:
            try:
                recommendation = capacity_mod.recommend(int(raw))
            except ValueError:
                rec_error = "payload_bytes must be a whole number"
        if _wants_api():
            payload = {"result": report}
            if recommendation is not None:
                payload["recommendation"] = recommendation
            if rec_error:
                payload["recommendation_error"] = rec_error
            return jsonify(**payload)
        body = f"<pre>{html.escape(_clean(json.dumps(report, indent=2), td))}</pre>"
        if recommendation is not None:
            body += f"<p>recommendation: {html.escape(recommendation)}</p>"
        if rec_error:
            body += f'<p class="alert-error">{html.escape(rec_error)}</p>'
        return Response(_page("Capacity", body), mimetype="text/html")

    def detect(td):
        from .cli import try_autodetect
        _, path = _carrier(td)
        return _secret_response(try_autodetect(path, _password()))

    _reg(by_key("tools", "capacity"), capacity_helper)
    _reg(by_key("tools", "detect"), detect)

    return app


app = create_app()
