"""Unified CLI: stego <format> <encode|decode> ... + helpers."""
from __future__ import annotations

import argparse
import getpass
import glob
import json
import os
import subprocess
import sys


def _read_secret(args) -> bytes:
    if args.secret_file:
        with open(args.secret_file, "rb") as f:
            return f.read()
    if args.secret is not None:
        return args.secret.encode("utf-8")
    # stdin fallback
    if not sys.stdin.isatty():
        data = sys.stdin.buffer.read()
        if data:
            return data
    raise SystemExit("provide --secret TEXT or --secret-file PATH")


def _write_output(data: bytes, path: str | None) -> None:
    if path:
        with open(path, "wb") as f:
            f.write(data)
        print(f"Wrote {len(data)} bytes -> {path}")
    else:
        try:
            sys.stdout.write(data.decode("utf-8"))
        except UnicodeDecodeError:
            sys.stdout.buffer.write(data)


# ---------------------------------------------------------------- builders --

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="stego",
        description="Multi-format steganography toolkit")
    p.add_argument("--password", default=None,
                   help="AES-256 password (optional but recommended; "
                        "may also be given after the subcommand)")
    p.add_argument("--password-env", default=None, metavar="VAR",
                   help="read password from environment variable VAR "
                        "(keeps it out of argv/shell history)")
    p.add_argument("--password-prompt", action="store_true",
                   help="prompt for password without echoing it")
    sub = p.add_subparsers(dest="command", required=True)

    def _pw(parser):
        # SUPPRESS default so a global --password is not clobbered when the
        # flag is only given before the subcommand.
        parser.add_argument("--password", default=argparse.SUPPRESS,
                            help="AES-256 password (overrides global)")
        parser.add_argument("--password-env", default=argparse.SUPPRESS,
                            metavar="VAR",
                            help="read password from environment variable VAR")
        parser.add_argument("--password-prompt",
                            action="store_true", default=argparse.SUPPRESS,
                            help="prompt for password without echoing it")

    # ---- image ----
    pi = sub.add_parser("image", help="PNG/BMP LSB steganography")
    si = pi.add_subparsers(dest="action", required=True)
    ei = si.add_parser("encode", help="hide data in image")
    ei.add_argument("-i", "--input", required=True)
    ei.add_argument("-o", "--output", required=True)
    ei.add_argument("--secret", default=None)
    ei.add_argument("--secret-file", default=None)
    _pw(ei)
    di = si.add_parser("decode", help="extract data from image")
    di.add_argument("-i", "--input", required=True)
    di.add_argument("-o", "--output", default=None)
    _pw(di)
    ci = si.add_parser("capacity", help="show image capacity")
    ci.add_argument("-i", "--input", required=True)

    # ---- audio ----
    pa = sub.add_parser("audio", help="WAV/FLAC LSB steganography")
    sa = pa.add_subparsers(dest="action", required=True)
    ea = sa.add_parser("encode")
    ea.add_argument("-i", "--input", required=True)
    ea.add_argument("-o", "--output", required=True)
    ea.add_argument("--secret", default=None)
    ea.add_argument("--secret-file", default=None)
    _pw(ea)
    da = sa.add_parser("decode")
    da.add_argument("-i", "--input", required=True)
    da.add_argument("-o", "--output", default=None)
    _pw(da)
    ca = sa.add_parser("capacity")
    ca.add_argument("-i", "--input", required=True)

    # ---- qr ----
    pq = sub.add_parser("qr", help="QR error-correction steganography")
    sq = pq.add_subparsers(dest="action", required=True)
    eq = sq.add_parser("generate",
                       help="generate QR with optional hidden secret")
    eq.add_argument("--cover", required=True, help="visible URL/text")
    eq.add_argument("-o", "--output", required=True)
    eq.add_argument("--secret", default=None)
    eq.add_argument("--secret-file", default=None)
    eq.add_argument("--ec", default="H", help="L/M/Q/H (default H)")
    eq.add_argument("--box-size", type=int, default=10)
    _pw(eq)
    dq = sq.add_parser("decode", help="extract hidden secret from QR PNG")
    dq.add_argument("-i", "--input", required=True)
    dq.add_argument("-o", "--output", default=None)
    _pw(dq)
    rq = sq.add_parser("read", help="read visible QR content")
    rq.add_argument("-i", "--input", required=True)
    cq = sq.add_parser("capacity")
    cq.add_argument("-i", "--input", required=True)

    # ---- text ----
    pt = sub.add_parser("text", help="zero-width Unicode steganography")
    st = pt.add_subparsers(dest="action", required=True)
    et = st.add_parser("encode")
    et.add_argument("--cover", default=None, help="cover text")
    et.add_argument("--cover-file", default=None)
    et.add_argument("-o", "--output", default=None)
    et.add_argument("--secret", default=None)
    et.add_argument("--secret-file", default=None)
    et.add_argument("--mode", default="append",
                    choices=["append", "interleave"])
    _pw(et)
    dt = st.add_parser("decode")
    dt.add_argument("--input-file", default=None)
    dt.add_argument("--stego", default=None, help="stego text directly")
    dt.add_argument("-o", "--output", default=None)
    _pw(dt)

    # ---- pdf ----
    pp = sub.add_parser("pdf", help="PDF steganography")
    sp = pp.add_subparsers(dest="action", required=True)
    ep = sp.add_parser("encode")
    ep.add_argument("-i", "--input", default=None)
    ep.add_argument("-o", "--output", required=True)
    ep.add_argument("--secret", default=None)
    ep.add_argument("--secret-file", default=None)
    ep.add_argument("--method", default="metadata",
                    choices=["metadata", "invisible", "whitespace"])
    _pw(ep)
    dp = sp.add_parser("decode")
    dp.add_argument("-i", "--input", required=True)
    dp.add_argument("-o", "--output", default=None)
    dp.add_argument("--method", default="auto",
                    choices=["auto", "metadata", "invisible", "whitespace"])
    _pw(dp)

    # ---- git ----
    pg = sub.add_parser("git", help="git commit steganography")
    sg = pg.add_subparsers(dest="action", required=True)
    eg = sg.add_parser("encode")
    eg.add_argument("--repo", default=".")
    eg.add_argument("--secret", default=None)
    eg.add_argument("--secret-file", default=None)
    eg.add_argument("--method", default="timestamp",
                    choices=["timestamp", "whitespace"])
    eg.add_argument("--cover-message", default="update")
    _pw(eg)
    dg = sg.add_parser("decode")
    dg.add_argument("--repo", default=".")
    dg.add_argument("-o", "--output", default=None)
    dg.add_argument("--method", default="auto",
                    choices=["auto", "timestamp", "whitespace"])
    _pw(dg)

    # ---- capacity / detect / batch ----
    pc = sub.add_parser("capacity", help="capacity report for a file")
    pc.add_argument("-i", "--input", default=None)
    pc.add_argument("--cover-text", default=None)
    pc.add_argument("--payload-bytes", type=int, default=None)

    pd = sub.add_parser("detect",
                        help="auto-detect format and try decoding")
    pd.add_argument("-i", "--input", required=True)
    pd.add_argument("-o", "--output", default=None)
    _pw(pd)

    pb = sub.add_parser("batch", help="encode a directory of carriers")
    pb.add_argument("--carrier", required=True,
                    choices=["image", "audio", "pdf"])
    pb.add_argument("--glob", required=True,
                    help='e.g. "carriers/*.png"')
    pb.add_argument("--outdir", required=True)
    pb.add_argument("--secret", default=None)
    pb.add_argument("--secret-file", default=None)
    _pw(pb)

    pwb = sub.add_parser("web", help="run the web UI (needs the 'web' extra)")
    pwb.add_argument("--host", default="127.0.0.1")
    pwb.add_argument("--port", type=int, default=5000)
    return p


# ---------------------------------------------------------------- dispatch --

def _resolve_password(args) -> str | None:
    """Precedence: --password-prompt > --password-env > --password."""
    if getattr(args, "password_prompt", False):
        return getpass.getpass("Password: ")
    env_var = getattr(args, "password_env", None)
    if env_var:
        if env_var not in os.environ:
            raise ValueError(
                f"environment variable {env_var} is not set")
        return os.environ[env_var]
    # Keep "" as-is: wrap() rejects it instead of silently storing plaintext.
    return getattr(args, "password", None)


def _dispatch(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.command == "web":
        try:
            from .web import app
        except ImportError as e:
            raise SystemExit(
                "the web UI needs Flask: install with  pip install '.[web]'"
            ) from e
        app.run(host=args.host, port=args.port)
        return
    pwd = _resolve_password(args)

    if args.command == "image":
        from . import image_stego
        if args.action == "encode":
            secret = _read_secret(args)
            info = image_stego.encode(args.input, args.output, secret, pwd)
            print(json.dumps(info, indent=2))
        elif args.action == "decode":
            _write_output(image_stego.decode(args.input, pwd), args.output)
        else:
            print(json.dumps(image_stego.capacity(args.input), indent=2))

    elif args.command == "audio":
        from . import audio_stego
        if args.action == "encode":
            secret = _read_secret(args)
            print(json.dumps(
                audio_stego.encode(args.input, args.output, secret, pwd),
                indent=2))
        elif args.action == "decode":
            _write_output(audio_stego.decode(args.input, pwd), args.output)
        else:
            print(json.dumps(audio_stego.capacity(args.input), indent=2))

    elif args.command == "qr":
        from . import qr_stego
        if args.action == "generate":
            secret = None
            if args.secret is not None or args.secret_file:
                secret = _read_secret(args)
            print(json.dumps(qr_stego.generate(
                args.cover, args.output, secret, pwd,
                ec_level=args.ec, box_size=args.box_size), indent=2))
        elif args.action == "decode":
            _write_output(qr_stego.decode_secret(args.input, pwd),
                          args.output)
        elif args.action == "read":
            print(qr_stego.decode_visible(args.input))
        else:
            print(json.dumps(qr_stego.capacity(args.input), indent=2))

    elif args.command == "text":
        from . import text_stego
        if args.action == "encode":
            cover = args.cover or ""
            if args.cover_file:
                with open(args.cover_file, encoding="utf-8") as f:
                    cover = f.read()
            if not cover:
                raise SystemExit("provide --cover TEXT or --cover-file PATH")
            secret = _read_secret(args)
            stego = text_stego.encode(cover, secret, pwd, args.mode)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(stego)
                print(f"Wrote stego text -> {args.output}")
            else:
                # Zero-width chars are outside cp1252; write UTF-8 bytes.
                sys.stdout.buffer.write(stego.encode("utf-8"))
                sys.stdout.buffer.write(b"\n")
        else:
            if args.input_file:
                with open(args.input_file, encoding="utf-8") as f:
                    stego_t = f.read()
            elif args.stego is not None:
                stego_t = args.stego
            elif not sys.stdin.isatty():
                stego_t = sys.stdin.read()
            else:
                raise SystemExit(
                    "provide --stego TEXT, --input-file PATH, or stdin")
            _write_output(text_stego.decode(stego_t, pwd), args.output)

    elif args.command == "pdf":
        from . import pdf_stego
        if args.action == "encode":
            secret = _read_secret(args)
            print(json.dumps(pdf_stego.encode(
                args.input, args.output, secret, pwd, args.method),
                indent=2))
        else:
            _write_output(pdf_stego.decode(args.input, pwd, args.method),
                          args.output)

    elif args.command == "git":
        from . import git_stego
        if args.action == "encode":
            secret = _read_secret(args)
            print(json.dumps(git_stego.encode(
                args.repo, secret, pwd, args.method, args.cover_message),
                indent=2))
        else:
            _write_output(
                git_stego.decode(args.repo, pwd, args.method), args.output)

    elif args.command == "capacity":
        from . import capacity as cap
        print(json.dumps(cap.report(args.input, args.cover_text), indent=2))
        if args.payload_bytes is not None:
            print(f"Recommended format for {args.payload_bytes} bytes: "
                  f"{cap.recommend(args.payload_bytes)}")

    elif args.command == "detect":
        data = try_autodetect(args.input, pwd)
        _write_output(data, args.output)

    elif args.command == "batch":
        secret = _read_secret(args)
        files = sorted(glob.glob(args.glob))
        if not files:
            raise SystemExit(f"no files matched '{args.glob}'")
        os.makedirs(args.outdir, exist_ok=True)
        ok, fail = 0, 0
        seen_dst: set[str] = set()
        for src in files:
            base = os.path.basename(src)
            dst = os.path.join(args.outdir, base)
            try:
                if os.path.abspath(dst) == os.path.abspath(src):
                    raise ValueError(
                        "output would overwrite the carrier itself; "
                        "choose a different --outdir")
                if os.path.abspath(dst) in seen_dst:
                    raise ValueError(
                        "output name collides with an earlier carrier")
                seen_dst.add(os.path.abspath(dst))
                fmt = args.carrier
                if fmt == "image":
                    from . import image_stego
                    image_stego.encode(src, dst, secret, pwd)
                elif fmt == "audio":
                    from . import audio_stego
                    audio_stego.encode(src, dst, secret, pwd)
                elif fmt == "pdf":
                    from . import pdf_stego
                    pdf_stego.encode(src, dst, secret, pwd)
                else:
                    raise SystemExit(f"unsupported batch format '{fmt}'")
                print(f"OK {src} -> {dst}")
                ok += 1
            except Exception as exc:  # noqa: BLE001
                print(f"FAIL {src}: {exc}")
                fail += 1
        print(f"Batch done: {ok} ok, {fail} failed")


def main(argv: list[str] | None = None) -> None:
    """CLI boundary: turn failures into one clean error line, exit 1."""
    try:
        _dispatch(argv)
    except SystemExit:
        raise
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip() if isinstance(exc.stderr, str) else ""
        raise SystemExit(f"error: {detail or exc}") from None
    except Exception as exc:  # noqa: BLE001 - boundary handler
        raise SystemExit(f"error: {exc}") from None


def try_autodetect(path: str, password: str | None = None) -> bytes:
    """Guess the carrier type by extension/content and attempt decode."""
    ext = os.path.splitext(path)[1].lower()
    errors: list[str] = []
    if ext in (".png", ".bmp", ".qr.png") or ext == ".png":
        # Try QR-secret first (superset framing), then plain image.
        try:
            from . import qr_stego
            return qr_stego.decode_secret(path, password)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"qr: {exc}")
        try:
            from . import image_stego
            return image_stego.decode(path, password)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"image: {exc}")
    if ext in (".wav", ".flac"):
        from . import audio_stego
        return audio_stego.decode(path, password)
    if ext == ".pdf":
        from . import pdf_stego
        return pdf_stego.decode(path, password, "auto")
    if ext in (".txt", ".md", ""):
        try:
            with open(path, encoding="utf-8") as f:
                content = f.read()
        except UnicodeDecodeError:
            content = ""
        if content and any(c in content for c in ("\u200b", "\u200c",
                                                  "\ufeff")):
            from . import text_stego
            return text_stego.decode(content, password)
    # Content sniffing fallback: PDF magic, WAV magic, PNG magic.
    with open(path, "rb") as f:
        head = f.read(16)
    if head.startswith(b"%PDF"):
        from . import pdf_stego
        return pdf_stego.decode(path, password, "auto")
    if head.startswith(b"RIFF"):
        from . import audio_stego
        return audio_stego.decode(path, password)
    if head.startswith(b"\x89PNG"):
        from . import image_stego
        try:
            return image_stego.decode(path, password)
        except Exception:
            from . import qr_stego
            return qr_stego.decode_secret(path, password)
    raise ValueError("could not auto-detect payload: " + " | ".join(errors))


if __name__ == "__main__":
    main()
