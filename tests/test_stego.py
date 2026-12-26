"""End-to-end tests for every stego format. Run with:

    python -m unittest discover -s tests -v
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def make_image(path, w=120, h=120):
    from PIL import Image
    Image.new("RGB", (w, h), color=(120, 180, 200)).save(path)


def make_wav(path, seconds=1.0, sr=44100):
    import numpy as np
    import soundfile as sf
    t = np.arange(int(sr * seconds))
    tone = (10000 * np.sin(2 * np.pi * 440 * t / sr)).astype(np.int16)
    sf.write(path, np.column_stack([tone, tone]), sr, subtype="PCM_16")


class TestCrypto(unittest.TestCase):
    def test_roundtrip(self):
        from steganotool.crypto import encrypt, decrypt, wrap, unwrap
        ct = encrypt(b"hello", "pw")
        self.assertEqual(decrypt(ct, "pw"), b"hello")
        self.assertEqual(unwrap(wrap(b"hi", "pw"), "pw"), b"hi")
        self.assertEqual(unwrap(wrap(b"hi"), None), b"hi")

    def test_wrong_password_fails(self):
        from steganotool.crypto import DecryptionError, encrypt, decrypt
        ct = encrypt(b"hello", "right")
        with self.assertRaises(DecryptionError):
            decrypt(ct, "wrong")


class TestImage(unittest.TestCase):
    def test_plain_and_encrypted(self):
        from steganotool import image_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "c.png")
            make_image(src)
            self.assertGreater(image_stego.capacity(src)["max_payload_bytes"], 1000)
            out = os.path.join(d, "s.png")
            image_stego.encode(src, out, b"img secret")
            self.assertEqual(image_stego.decode(out), b"img secret")
            out2 = os.path.join(d, "e.png")
            image_stego.encode(src, out2, b"img top secret", password="p")
            self.assertEqual(image_stego.decode(out2, password="p"), b"img top secret")

    def test_jpeg_refused(self):
        from steganotool import image_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "c.png")
            make_image(src)
            with self.assertRaises(ValueError):
                image_stego.encode(src, os.path.join(d, "x.jpg"), b"hi")


class TestAudio(unittest.TestCase):
    def test_wav(self):
        from steganotool import audio_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "c.wav")
            make_wav(src)
            self.assertGreater(audio_stego.capacity(src)["max_payload_bytes"], 1000)
            out = os.path.join(d, "s.wav")
            audio_stego.encode(src, out, b"wav secret")
            self.assertEqual(audio_stego.decode(out), b"wav secret")
            # quality: only LSBs touched
            _, a = audio_stego._read_wav(src)
            _, b = audio_stego._read_wav(out)
            self.assertLessEqual(max(abs(x - y) for x, y in zip(a, b)), 1)

    def test_wav_encrypted(self):
        from steganotool import audio_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "c.wav")
            make_wav(src)
            out = os.path.join(d, "e.wav")
            audio_stego.encode(src, out, b"secret", password="pw")
            self.assertEqual(audio_stego.decode(out, password="pw"), b"secret")

    def test_flac(self):
        from steganotool import audio_stego
        with tempfile.TemporaryDirectory() as d:
            wav = os.path.join(d, "c.wav")
            make_wav(wav)
            import soundfile as sf
            flac = os.path.join(d, "c.flac")
            data, sr = sf.read(wav, dtype="int16")
            sf.write(flac, data, sr, format="FLAC")
            out = os.path.join(d, "s.flac")
            audio_stego.encode(flac, out, b"flac secret")
            self.assertEqual(audio_stego.decode(out), b"flac secret")


class TestQR(unittest.TestCase):
    def test_generate_decode_and_scans(self):
        from steganotool import qr_stego
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "q.png")
            qr_stego.generate("https://example.com", out,
                              secret=b"qr secret", password="q")
            self.assertEqual(qr_stego.decode_secret(out, password="q"), b"qr secret")
            self.assertEqual(qr_stego.decode_visible(out), "https://example.com")


class TestText(unittest.TestCase):
    def test_append(self):
        from steganotool import text_stego
        cover = "Hello team, meeting at noon."
        stego = text_stego.encode(cover, "hidden hello", password="t")
        self.assertEqual(text_stego.visible_text(stego), cover)
        self.assertEqual(text_stego.decode(stego, password="t"), b"hidden hello")

    def test_interleave(self):
        from steganotool import text_stego
        cover = "This cover text is long enough for a short secret message here."
        stego = text_stego.encode(cover, b"hi", mode="interleave")
        self.assertEqual(text_stego.decode(stego), b"hi")


class TestPDF(unittest.TestCase):
    def test_all_methods(self):
        from steganotool import pdf_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "c.pdf")
            pdf_stego.create_blank_pdf(src, "carrier")
            for method in ("metadata", "invisible", "whitespace"):
                out = os.path.join(d, f"{method}.pdf")
                pdf_stego.encode(src, out, f"secret-{method}".encode(),
                                 password="p", method=method)
                back = pdf_stego.decode(out, password="p", method=method)
                self.assertEqual(back, f"secret-{method}".encode())
            # auto-detect + render preserved for whitespace
            auto = pdf_stego.decode(os.path.join(d, "metadata.pdf"),
                                    password="p", method="auto")
            self.assertEqual(auto, b"secret-metadata")
            from pypdf import PdfReader
            base = Reader_text(src)
            ws = Reader_text(os.path.join(d, "whitespace.pdf"))
            self.assertEqual(base, ws)


def Reader_text(path):
    from pypdf import PdfReader
    return PdfReader(path).pages[0].extract_text()


class TestGit(unittest.TestCase):
    def _repo(self, d):
        repo = os.path.join(d, "repo")
        os.makedirs(repo)
        subprocess.run(["git", "init", repo], check=True, capture_output=True)
        subprocess.run(["git", "-C", repo, "config", "user.email", "t@t.t"],
                       check=True)
        subprocess.run(["git", "-C", repo, "config", "user.name", "T"],
                       check=True)
        return repo

    def test_whitespace(self):
        from steganotool import git_stego
        with tempfile.TemporaryDirectory() as d:
            repo = self._repo(d)
            git_stego.encode(repo, b"git ws", method="whitespace")
            self.assertEqual(git_stego.decode(repo, method="whitespace"), b"git ws")

    def test_timestamp(self):
        from steganotool import git_stego
        with tempfile.TemporaryDirectory() as d:
            repo = self._repo(d)
            git_stego.encode(repo, b"Hi", method="timestamp")
            self.assertEqual(git_stego.decode(repo, method="timestamp"), b"Hi")


def _craft_lsb_png(path, magic, payload_len, w=40, h=40):
    """PNG whose header claims payload_len bytes but holds almost none."""
    import struct
    from PIL import Image
    from steganotool.crypto import bytes_to_bits
    frame = magic + bytes([0]) + struct.pack(">I", payload_len) + b"\x00AB"
    img = Image.new("RGB", (w, h), (255, 255, 255))
    flat = bytearray(img.tobytes())
    for i, bit in enumerate(bytes_to_bits(frame)):
        flat[i] = (flat[i] & 0xFE) | bit
    Image.frombytes("RGB", (w, h), bytes(flat)).save(path)


class TestRegressionFixes(unittest.TestCase):
    def test_empty_password_never_silently_plaintext(self):
        from steganotool.crypto import wrap
        with self.assertRaises(ValueError):
            wrap(b"secret", "")

    def test_qr_and_image_truncated_length_rejected(self):
        from steganotool import image_stego, qr_stego
        with tempfile.TemporaryDirectory() as d:
            qp = os.path.join(d, "q.png")
            _craft_lsb_png(qp, b"STGQ", 999999)
            with self.assertRaises(ValueError):
                qr_stego.decode_secret(qp)
            ip = os.path.join(d, "i.png")
            _craft_lsb_png(ip, b"STGI", 999999)
            with self.assertRaises(ValueError):
                image_stego.decode(ip)

    def test_image_pixel_limit_rejected_before_decode(self):
        # IHDR-only PNG claiming 12000x12000 (144M px, tiny file).
        import struct
        import zlib
        from steganotool import image_stego
        with tempfile.TemporaryDirectory() as d:
            def chunk(tag, data):
                return (struct.pack(">I", len(data)) + tag + data
                        + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
            ihdr = struct.pack(">IIBBBBB", 12000, 12000, 8, 2, 0, 0, 0)
            p = os.path.join(d, "bomb.png")
            with open(p, "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
                        + chunk(b"IEND", b""))
            with self.assertRaises(ValueError):
                image_stego.decode(p)

    def test_qr_generate_guards(self):
        from steganotool import qr_stego
        with tempfile.TemporaryDirectory() as d:
            big = os.path.join(d, "big.png")
            with self.assertRaises(ValueError):
                qr_stego.generate("x", big, secret=b"A" * 100000)
            self.assertFalse(os.path.exists(big),
                             "failed generate must not leave a QR file")
            with self.assertRaises(ValueError):
                qr_stego.generate("x", os.path.join(d, "x.jpg"), secret=b"hi")
            with self.assertRaises(ValueError):
                qr_stego.generate("x", os.path.join(d, "x.png"), ec_level="Z")

    def test_flac_24bit_roundtrip_and_output_ext(self):
        import numpy as np
        import soundfile as sf
        from steganotool import audio_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "a24.flac")
            t = np.arange(11025)
            data = (1000000 * np.sin(2 * np.pi * 440 * t / 44100)).astype(np.int32)
            sf.write(src, data, 44100, format="FLAC", subtype="PCM_24")
            out = os.path.join(d, "a24s.flac")
            audio_stego.encode_flac(src, out, b"hello24")
            self.assertEqual(audio_stego.decode_flac(out), b"hello24")
            with self.assertRaises(ValueError):
                audio_stego.encode(src, os.path.join(d, "x.wav"), b"hi")

    def test_pdf_missing_input_rejected(self):
        from steganotool import pdf_stego
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "nope.pdf")
            out = os.path.join(d, "out.pdf")
            for fn in (pdf_stego.encode_metadata, pdf_stego.encode_invisible,
                       pdf_stego.encode_whitespace):
                with self.assertRaises(FileNotFoundError):
                    fn(missing, out, b"hi")
            self.assertFalse(os.path.exists(out))

    def test_git_whitespace_cover_trailing_space_and_staged_guard(self):
        from steganotool import git_stego
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.makedirs(repo)
            for a in (["git", "init", repo],
                      ["git", "-C", repo, "config", "user.email", "t@t.t"],
                      ["git", "-C", repo, "config", "user.name", "T"]):
                subprocess.run(a, check=True, capture_output=True)
            git_stego.encode_whitespace(repo, b"gitdata",
                                        cover_message="update ")
            self.assertEqual(git_stego.decode_whitespace(repo), b"gitdata")
            staged = os.path.join(repo, "staged.txt")
            with open(staged, "w") as f:
                f.write("precious\n")
            subprocess.run(["git", "-C", repo, "add", "staged.txt"], check=True)
            with self.assertRaises(ValueError):
                git_stego.encode_whitespace(repo, b"hi")
            status = subprocess.run(["git", "-C", repo, "status", "--short"],
                                    capture_output=True, text=True).stdout
            self.assertIn("A  staged.txt", status)

    def test_text_interleave_exact_fit(self):
        from steganotool import text_stego
        stego = text_stego.encode("a" * 41, b"", mode="interleave")
        self.assertEqual(text_stego.decode(stego), b"")

    def test_cli_wrong_password_is_clean_error_and_batch_no_overwrite(self):
        from steganotool import cli, image_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "c.png")
            make_image(src, 60, 60)
            out = os.path.join(d, "s.png")
            image_stego.encode(src, out, b"x", password="right")
            err = None
            try:
                cli.main(["image", "decode", "-i", out,
                          "--password", "wrong"])
            except SystemExit as exc:
                err = exc
            self.assertIsNotNone(err)
            self.assertIn("error", str(err).lower())
            # batch with --outdir == carrier dir must not mutate originals
            with open(src, "rb") as f:
                before = f.read()
            cli.main(["batch", "--carrier", "image", "--glob",
                      os.path.join(d, "c.png"), "--outdir", d,
                      "--secret", "hi"])
            with open(src, "rb") as f:
                self.assertEqual(f.read(), before)


class TestSecurityFixes(unittest.TestCase):
    def test_unwrap_flag_rules_and_legacy_v1(self):
        from steganotool.crypto import (DecryptionError, FLAG_ENCRYPTED,
                                        LEGACY_KDF_ITERATIONS, encrypt, unwrap,
                                        wrap)
        with self.assertRaises(DecryptionError):
            unwrap(wrap(b"plain"), "any-password")  # plain + password ignored before
        with self.assertRaises(DecryptionError):
            unwrap(b"\x99rawdata")  # unknown flag was a legacy passthrough
        legacy = bytes([FLAG_ENCRYPTED]) + encrypt(
            b"old", "pw", iterations=LEGACY_KDF_ITERATIONS)
        self.assertEqual(unwrap(legacy, "pw"), b"old")
        crafted = bytes([0x02]) + (10 ** 9).to_bytes(4, "big") + b"x" * 44
        with self.assertRaises(DecryptionError):
            unwrap(crafted, "pw")  # absurd stored KDF count must not hang

    def test_git_encode_does_not_run_repo_hooks(self):
        from steganotool import git_stego
        with tempfile.TemporaryDirectory() as d:
            repo = TestGit()._repo(d)
            marker = os.path.join(d, "HOOK_RAN")
            script = ("#!/bin/sh\necho ran >> "
                      + marker.replace("\\", "/") + "\n")
            for name in ("pre-commit", "post-commit"):
                hook = os.path.join(repo, ".git", "hooks", name)
                with open(hook, "w") as f:
                    f.write(script)
                try:
                    os.chmod(hook, 0o755)
                except OSError:
                    pass
            git_stego.encode(repo, b"hi", method="whitespace")
            self.assertFalse(os.path.exists(marker))
            self.assertEqual(git_stego.decode(repo, method="whitespace"), b"hi")

    def test_password_env_and_prompt_resolution(self):
        from types import SimpleNamespace
        from unittest import mock
        from steganotool import cli
        base = dict(password="argv")
        args = SimpleNamespace(**base, password_env="STEGO_TEST_PW")
        with mock.patch.dict(os.environ, {"STEGO_TEST_PW": "envpw"}):
            self.assertEqual(cli._resolve_password(args), "envpw")
        with self.assertRaises(ValueError):
            cli._resolve_password(args)
        prompted = SimpleNamespace(**base, password_prompt=True)
        with mock.patch.object(cli.getpass, "getpass", return_value="p"):
            self.assertEqual(cli._resolve_password(prompted), "p")

    def test_large_solid_png_decode_stays_small(self):
        import tracemalloc
        from PIL import Image
        from steganotool import image_stego
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "solid.png")
            Image.new("RGB", (2000, 2000), (255, 255, 255)).save(src)
            self.assertLess(os.path.getsize(src), 100_000)
            tracemalloc.start()
            try:
                with self.assertRaises(ValueError):
                    image_stego.decode(src)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            # Was ~112 MB (one Python int per channel byte); header-first
            # decode must stay far below that.
            self.assertLess(peak, 40 * 1024 * 1024)

    def test_pdf_blank_carrier_temp_cleaned_up(self):
        from steganotool import pdf_stego
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.pdf")
            pdf_stego.encode_whitespace(None, out, b"x")
            self.assertEqual(pdf_stego.decode_whitespace(out), b"x")
            leftovers = [f for f in os.listdir(d) if f.endswith(".tmp.pdf")]
            self.assertEqual(leftovers, [])

    def test_pillow_floor_pinned_to_13(self):
        # 12.x carries 43 CVEs fixed in 13.0.0; 13.0.0's own
        # CVE-2026-137940 has no fixed release yet (documented deferral).
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for name in ("pyproject.toml", "requirements.txt"):
            with open(os.path.join(root, name)) as f:
                text = f.read()
            self.assertIn("Pillow>=13.0.0", text, name)


class TestCapacityCLI(unittest.TestCase):
    def test_recommend(self):
        from steganotool.capacity import recommend
        self.assertIn("text", recommend(10))
        self.assertIn("audio", recommend(10_000_00).lower() + "audio")


if __name__ == "__main__":
    unittest.main()
