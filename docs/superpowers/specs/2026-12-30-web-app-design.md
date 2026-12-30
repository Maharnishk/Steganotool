# Web app design — stego as a public website (Approach A: server-side)

Date: 2026-12-30 · Status: awaiting approval · Size: small project (one new module)

## Why

The CLI (`stego image|audio|qr|text|pdf|git …`) is for people comfortable in a terminal.
A public web page lets anyone hide/reveal a secret in a file without installing Python.
Success looks like: open the site, upload a carrier, type a secret (optional password),
download the stego file — and the reverse — with output byte-compatible with the CLI.

## Goals

- Every CLI capability except `git` and `batch` (both need a local filesystem/repo):
  - Image (PNG/BMP): encode, decode, capacity
  - Audio (WAV/FLAC): encode, decode, capacity
  - PDF: encode (metadata|invisible|whitespace), decode (auto by default), capacity
  - QR: generate (visible text + hidden secret), decode secret, read visible, capacity
  - Text: zero-width encode (append|interleave), decode
  - Helpers: capacity report, detect (auto-detect format)
- Password semantics identical to the CLI: blank = no encryption; otherwise the
  existing AES-256-GCM wrapping in `crypto.py` applies, so web ↔ CLI files interoperate.
- Hostable publicly with one command / one WSGI entry point; no database, no accounts.

## Non-goals / anti-goals

- No browser-only processing (Approach B) and no client-side crypto (Approach C): rejected
  for cost/interop risk — a JS rewrite of all formats + crypto would not be byte-compatible.
- No persistence: storing uploads/secrets server-side would make the site a secret honeypot.
  That is the failure mode to avoid even if the pages "work".
- `git` encode/decode and `batch` stay CLI-only (they operate on a repo/directory).

## Constraints (accepted with Approach A)

- **The server sees everything**: uploaded cover files, secrets, and passwords transit and
  are processed on the server. TLS terminates there. The UI must state this plainly:
  "Files and passwords are processed on the server and deleted after each request.
  Do not use this public site for secrets that must stay off a third party's machine —
  use the CLI locally for those."
- Existing modules are path-based (`encode(input_path, output_path, data, password)`),
  so uploads are written to temp files, processed, read back, and deleted in `finally`.
- No new cryptography, no format changes: the web layer only calls existing functions.
- Existing size/format guards in the modules (e.g. PDF/pixel limits) still apply; errors
  from them are shown to the user as-is.

## Approach chosen

**A. Server-side Flask app in one new module, `steganotool/web.py`** (as considered 2026-12-30):

- Flask (one new dependency) over FastAPI: the app is plain forms + file downloads;
  Flask's `request.files`/form handling covers it with far fewer moving parts, and
  inline Jinja templates keep it to a single file — no frontend build, no npm.
- Stdlib-only rejected: hand-rolled multipart parsing + a production server is more
  code and more risk than one well-known dependency.
- Entry points: `stego web` (local dev via `steganotool.cli`) and
  `gunicorn steganotool.web:app` (production). `flask`/`gunicorn` go in a new
  optional `web` extra in `pyproject.toml` (`pip install .[web]`), NOT core
  dependencies: `gunicorn` does not install on Windows, and CLI-only users
  should not pay for the web stack. (Builder-check fix.)
- `stego web` flags (builder's call): `--host` (default `127.0.0.1`),
  `--port` (default `5000`); upload ceiling env var `STEGO_MAX_UPLOAD_MB`
  (default 25). GET and POST share one route per operation.
- Not every module is path-based (builder-check fix): `text_stego.encode`
  takes/returns strings, `qr_stego.generate` creates its own carrier, and
  `pdf_stego.encode(input_path=None)` creates a blank PDF. Only image/audio/
  pdf-with-carrier use the temp-file pattern; the others call directly.
  Uploads keep only their sanitized extension (all format dispatch is
  extension-driven); the basename is discarded. Output names: input
  extension for audio-in/audio-out, `stego.png` (QR), `stego.txt` (text).

## Shape of the app (what a visitor sees)

One page per operation, linked from a home page. Each encode page shows:
carrier upload (where applicable), secret field (text or file), optional password,
format-specific options (PDF method, text mode, QR error-correction level),
and a warning banner about server visibility. Decode pages mirror this.
Capacity/detect pages take an upload (and optional password for detect) and show the result.

```
GET  /
POST /image/encode        POST /image/decode        POST /image/capacity
POST /audio/encode        POST /audio/decode        POST /audio/capacity
POST /pdf/encode          POST /pdf/decode
POST /qr/generate         POST /qr/decode           POST /qr/read   POST /qr/capacity
POST /text/encode         POST /text/decode
POST /capacity            POST /detect
```

## Rules that matter

- **Stateless & ephemeral**: each request writes uploads to a `TemporaryDirectory`,
  reads the result into the response, and deletes everything before responding.
  Nothing is logged except method/path/status (never secrets, passwords, or filenames).
- **Upload ceiling**: `MAX_CONTENT_LENGTH` (default 25 MB, env-overridable) so a public
  endpoint can't be filled with arbitrarily large files.
- **Downloads**: stego files return as attachments with fixed safe names
  (`stego.<ext>`, `secret.txt`); decoded secrets are shown on-page and offered as a file.
- **Errors**: validation/module errors (wrong format, secret too large for carrier,
  wrong password) render on the form page; no stack traces, no 500s for expected
  failures. Module messages are shown with temp paths stripped first — several
  embed the filesystem path (e.g. `qr_stego.decode_visible`'s "cannot read image …"),
  and rendering them verbatim would leak server paths. Oversized uploads (413)
  re-render the form with the limit stated.
- **Blank password = `None`** (builder-check fix): the CLI deliberately passes
  `""` through and `crypto.wrap()` rejects it, but an HTML form's empty field must
  mean "no password", so the web layer special-cases `"" → None`. A non-blank
  password supplied for an unencrypted payload still errors (existing behavior).
- **Secret input**: file upload beats typed text when both are given (mirrors
  `cli._read_secret`); an empty secret is a validation error, except QR generate
  where empty means `secret=None`. Decoded secrets render on-page only if valid
  UTF-8; otherwise download-only.
- **PDF**: carrier upload is optional — blank means `encode(input_path=None)`,
  i.e. a blank carrier PDF, matching the CLI. No `/pdf/capacity` route: the CLI
  has none and `pdf_stego.capacity()` ignores its path argument (static table).
- **Capacity page parity**: `/capacity` accepts an upload *or* cover text plus an
  optional `payload_bytes`, mirroring `capacity.report(path, cover_text)` /
  `recommend()` and the CLI flags — an upload alone cannot reproduce text capacity.
- **Detect page**: shows the recovered secret only. `cli.try_autodetect()` returns
  bytes with no format label, and reimplementing its sniffing just for a label is
  not worth it.
- **QR read (decided 2026-12-30)**: `qr_stego.decode_visible()` needs OpenCV,
  currently only the optional `cv` extra. The web app degrades gracefully —
  `/qr/read` works if the deployment installed the `cv` extra, otherwise it shows
  an "unavailable on this deployment" page. OpenCV is NOT promoted to core
  dependencies (heavy native install for CLI users who never read QR codes).

## Builder's calls (defaults chosen, correctable)

- Flask + inline templates in `steganotool/web.py`; no JS framework, no CSS build.
- No auth, no CSRF token library: forms are same-origin POSTs with no cookies/state,
  so there is no session to forge — revisit if cookies are ever added.
- Deployment documented for a generic WSGI host (gunicorn command in README);
  no specific platform (Render/Fly/VPS) chosen.
- `git` and `batch` links absent from the site, with one line on the home page
  saying they are CLI-only.

## Verification (when built)

- Existing test suite still passes unchanged.
- New tests: each web encode→decode round-trips; a CLI-produced stego file decodes
  on the web and vice versa (interop is the point of Approach A); temp dir is empty
  after requests; oversized upload is rejected.
- Manual smoke: run `stego web`, do one round-trip per format in a browser.
