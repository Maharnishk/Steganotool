"""End-to-end demo: hides one message in all six formats, then recovers it.

Run:  python examples/demo.py
"""
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image

from steganotool import audio_stego, git_stego, image_stego, pdf_stego, qr_stego, text_stego

OUT = os.path.join(os.path.dirname(__file__), "demo_out")
os.makedirs(OUT, exist_ok=True)
SECRET = b"the eagle flies at midnight"
PW = "demo-password"


def main():
    # carriers
    cover_png = os.path.join(OUT, "cover.png")
    Image.new("RGB", (300, 300), (90, 140, 180)).save(cover_png)
    cover_wav = os.path.join(OUT, "cover.wav")
    import numpy as np
    import soundfile as sf
    t = np.arange(44100)
    tone = (8000 * np.sin(2 * np.pi * 440 * t / 44100)).astype(np.int16)
    sf.write(cover_wav, np.column_stack([tone, tone]), 44100, subtype="PCM_16")
    carrier_pdf = os.path.join(OUT, "carrier.pdf")
    pdf_stego.create_blank_pdf(carrier_pdf, "Demo carrier document.")

    # 1. image
    image_stego.encode(cover_png, f"{OUT}/img.png", SECRET, PW)
    assert image_stego.decode(f"{OUT}/img.png", PW) == SECRET
    print("image:      OK")

    # 2. audio
    audio_stego.encode(cover_wav, f"{OUT}/audio.wav", SECRET, PW)
    assert audio_stego.decode(f"{OUT}/audio.wav", PW) == SECRET
    print("audio:      OK")

    # 3. qr (still scans to cover URL)
    qr_stego.generate("https://example.com", f"{OUT}/qr.png", SECRET, PW)
    assert qr_stego.decode_secret(f"{OUT}/qr.png", PW) == SECRET
    assert qr_stego.decode_visible(f"{OUT}/qr.png") == "https://example.com"
    print("qr:         OK (scans + hidden)")

    # 4. zero-width text
    stego_txt = text_stego.encode("meet at dawn", SECRET, PW)
    assert text_stego.visible_text(stego_txt) == "meet at dawn"
    assert text_stego.decode(stego_txt, PW) == SECRET
    print("text:       OK (renders as 'meet at dawn')")

    # 5. pdf x3
    for method in ("metadata", "invisible", "whitespace"):
        pdf_stego.encode(carrier_pdf, f"{OUT}/doc_{method}.pdf", SECRET, PW, method)
        assert pdf_stego.decode(f"{OUT}/doc_{method}.pdf", PW, method) == SECRET
    print("pdf x3:     OK")

    # 6. git
    repo = os.path.join(OUT, "repo")
    shutil.rmtree(repo, ignore_errors=True)
    os.makedirs(repo, exist_ok=True)
    subprocess.run(["git", "init", repo], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo, "config", "user.email", "d@d.d"], check=True)
    subprocess.run(["git", "-C", repo, "config", "user.name", "D"], check=True)
    git_stego.encode(repo, SECRET, PW, method="whitespace")
    assert git_stego.decode(repo, PW, method="whitespace") == SECRET
    print("git:        OK")

    print(f"\nAll six formats round-tripped '{SECRET.decode()}' (see {OUT}/)")


if __name__ == "__main__":
    main()
