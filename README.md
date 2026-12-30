# Steganography Multi-Tool

Hide secret data across **six media types** with one toolkit and one encryption layer:

| Format | Technique | Capacity (rule of thumb) |
|---|---|---|
| Images (PNG/BMP) | LSB pixel encoding | `w × h × 3 bits` (~1.4 MB for 800×600) |
| Audio (WAV/FLAC) | LSB sample encoding | ~110 KB per 10 s of 44.1 kHz stereo 16-bit |
| QR codes | LSB payload in QR image (EC-H redundancy keeps it scannable) | tens of KB |
| Plaintext | Zero-width Unicode (`U+200B`/`U+200C`/`U+FEFF`) | unlimited (append) / 1 bit per cover char (interleave) |
| PDF | Metadata / invisible text layer / trailing comment whitespace | KBs – unlimited |
| Git commits | Timestamp residues (2 bits/commit) / trailing message whitespace | 2 bits per commit / unlimited per message |

Every format wraps the payload in **AES-256-GCM** (PBKDF2-HMAC-SHA256, 600k iterations, stored in the payload so it can rise later; older 200k payloads still decrypt) when a password is given, so extraction without the key yields only noise.

## Install

```bash
pip install -r requirements.txt
# or
pip install -e .
```

Requires Python ≥ 3.11 (Pillow 13 needs it). `opencv-python` is needed only for `qr read` (verifying the visible QR content).

## Web UI

The same operations (except `git` and `batch`, which need a local repo/directory) are available as a website:

```bash
pip install -e '.[web]'
stego web                       # http://127.0.0.1:5000  (--host/--port to change)
# production (Linux):
gunicorn steganotool.web:app
```

Uploads are processed in a temp directory that is deleted after each request; nothing is stored. The upload ceiling defaults to 25 MB — override with `STEGO_MAX_UPLOAD_MB`. **Privacy:** on a hosted instance the server sees uploaded files, secrets, and passwords — don't use a public deployment for secrets that must stay on your machine; use the CLI locally for those. Web and CLI files are interchangeable.

## Quick start

```bash
# Images
stego image encode -i cover.png -o stego.png --secret "hello" --password s3cr3t
stego image decode -i stego.png --password s3cr3t
stego image capacity -i cover.png

# Audio (WAV or FLAC; output must match input type)
stego audio encode -i cover.wav -o stego.wav --secret-file secret.bin --password s3cr3t
stego audio decode -i stego.wav --password s3cr3t

# QR: still scans to the cover URL, secretly carries --secret
stego qr generate --cover https://example.com -o qr.png --secret "hidden" --password s3cr3t
stego qr decode -i qr.png --password s3cr3t
stego qr read -i qr.png          # visible content

# Zero-width text (output looks identical to the cover)
stego text encode --cover "meet at dawn" --secret "midnight" -o stego.txt --password s3cr3t
stego text decode --input-file stego.txt --password s3cr3t

# PDF (methods: metadata | invisible | whitespace)
stego pdf encode -i doc.pdf -o stego.pdf --secret "hidden" --method invisible --password s3cr3t
stego pdf decode -i stego.pdf --method auto --password s3cr3t

# Git (run inside a repo; timestamp spreads bits over many commits)
stego git encode --repo . --secret "hi" --method whitespace
stego git decode --repo . --method whitespace
stego git encode --repo . --secret "hi" --method timestamp   # 2 bits/commit

# Helpers
stego capacity -i cover.png --payload-bytes 500   # report + recommendation
stego detect -i suspicious.png --password s3cr3t  # auto-detect format
stego batch --carrier image --glob "carriers/*.png" --outdir out/ --secret "same for all"
```

`--password` may be given before *or* after the subcommand. Prefer `--password-env VAR` (read the password from an environment variable) or `--password-prompt` (hidden prompt) — a plain `--password value` is visible in shell history and the process list. `--secret-file` reads raw bytes from disk (preferred for binary payloads); `--secret` takes UTF-8 text.

Security notes:

- Supplying a password for a payload that was stored **unencrypted** is an error (previously it was silently ignored), and ancient unframed payloads are now rejected instead of passed through raw.
- Oversized carriers are refused on decode (over 100M pixels, or PDFs over 100 MB) to stop decompression-bomb memory exhaustion from untrusted files.
- `git encode` never runs the target repo's hooks or fsmonitor program, so encoding inside an untrusted clone is safe from hook execution.

## Python API

```python
from steganotool import image_stego, qr_stego, text_stego, pdf_stego, audio_stego, git_stego

image_stego.encode("cover.png", "stego.png", b"secret", password="pw")
assert image_stego.decode("stego.png", password="pw") == b"secret"

qr_stego.generate("https://example.com", "qr.png", secret=b"hidden")
assert qr_stego.decode_visible("qr.png") == "https://example.com"

stego_txt = text_stego.encode("meet at dawn", b"midnight")
assert text_stego.visible_text(stego_txt) == "meet at dawn"
```

## Perceptual identity

- **Images/audio/QR:** only least-significant bits change (≤1/255 per channel, ≤1 step per sample) — pixel- and sample-identical to casual inspection; QR still scans.
- **Text:** zero-width characters have no glyph — the rendered string is unchanged (`visible_text()` proves it).
- **PDF whitespace:** hidden bits live in `%` comments after `%%EOF`; extracted page text is byte-identical to the original.
- **PDF invisible layer:** white 1 pt text on a white page corner.
- **Git timestamps:** history shifts by ≤3 s per commit.

## Limitations

- Lossy formats destroy LSB channels: JPEG/MP3/OGG are refused on purpose.
- FLAC embedding uses the file's native bit depth; exotic subtypes fall back to 16-bit.
- Zero-width characters can be stripped by aggressive input sanitizers; `interleave` mode needs a cover longer than the secret.
- Trailing-whitespace channels (PDF comments aside) can be stripped by editors/forges that trim whitespace — prefer `timestamp` (git) or `metadata` (PDF) for hostile pipelines.
- Git timestamp encoding rewrites history chronology by seconds and needs many commits for large payloads (4 commits/byte + 16 for the length prefix).

See [`docs/THEORY.md`](docs/THEORY.md) for the theory, steganalysis notes, and real-world context behind each technique.

## Tests

```bash
python -m unittest discover -s tests -v
```
