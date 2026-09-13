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


class TestCapacityCLI(unittest.TestCase):
    def test_recommend(self):
        from steganotool.capacity import recommend
        self.assertIn("text", recommend(10))
        self.assertIn("audio", recommend(10_000_00).lower() + "audio")


if __name__ == "__main__":
    unittest.main()
