# Theory, steganalysis, and real-world context

## 1. Image LSB steganography (PNG/BMP)

**Theory.** A 24-bit pixel stores R/G/B as three bytes. Replacing each byte's
least significant bit changes intensity by at most 1/255 — below the just
noticeable difference of human vision and dwarfed by sensor noise. Capacity is
`width × height × channels` bits minus a 9-byte header (`STGI` magic + flags +
32-bit length). The payload is AES-GCM encrypted *before* embedding, so the
bit plane is indistinguishable from sensor noise without the key.

Only lossless formats preserve LSBs. JPEG's discrete cosine transform and
chroma subsampling quantize coefficients and destroy the channel — the tool
refuses JPEG explicitly. PNG filters + DEFLATE and BMP raw storage are
bit-exact.

**Steganalysis.** Chi-square / RS analysis detects abnormally balanced LSB
planes in flat regions (skies, gradients); encrypted payloads *maximize* this
signal since ciphertext is uniform. Defenses: prefer noisy natural photos over
computer graphics, keep payloads small relative to capacity, and avoid
re-compression workflows.

## 2. Audio LSB steganography (WAV/FLAC)

**Theory.** PCM stores amplitude as integers (typically 16-bit). An LSB flip
is a 1-step amplitude change — about −90 to −96 dBFS for 16-bit audio, masked
by dither and ambient noise. Capacity is one bit per frame byte (WAV) or per
sample (FLAC): a 30 s 44.1 kHz stereo 16-bit clip holds ~330 KB. The tool
operates on raw frame bytes (WAV, via stdlib `wave`) or native-width integers
(FLAC, via `soundfile`), so the file still decodes and plays identically;
peak sample delta is provably ≤ 1.

FLAC subtlety: `soundfile` upscales PCM_16 to int32 by `<< 16` on read, so
embedding in int32 LSBs would be truncated on write. The tool embeds in the
*native* width's LSB (int16 for PCM_16), verified by round-trip tests.

**Steganalysis.** LSB flipping raises the noise floor measurably in silence;
detectors compare expected quantization noise vs observed, or compress with
FLAC and flag files that compress worse than expected. Mitigation: use busy
mixes rather than silence, keep messages short.

## 3. QR codes and error-correction exploitation

**Theory.** QR symbols add Reed–Solomon parity: at level H roughly 30% of
codewords can be erased yet the symbol still decodes. That redundancy is a
budget you can spend on damage *or* on a covert channel. This tool renders the
cover QR at EC level H, then LSB-embeds the (encrypted) secret into the image
pixels. Because an LSB flip moves a pixel by 1/255, binarization thresholds
(≈128) never flip a module — the code scans identically (verified with
OpenCV's `QRCodeDetector`) while carrying kilobytes of hidden data.

True codeword-level EC-bit surgery (re-encoding parity to spell the secret) is
possible with full control of the Reed–Solomon blocks but requires a custom
matrix encoder; the LSB-on-QR approach achieves the same observable property
(scans-the-same + hidden payload) with standard libraries.

**Steganalysis.** A QR whose Drawer pattern deviates from a canonical encoder
at the pixel level, or whose version/EC level is oversized for its visible
content, invites suspicion. Keep `box_size` natural and secrets modest.

## 4. Zero-width Unicode text

**Theory.** `U+200B` (ZWSP), `U+200C` (ZWNJ), `U+200D` (ZWJ), `U+FEFF` have no
glyph — renderers advance zero pixels. Mapping `ZWSP→0, ZWNJ→1` turns any
cover string into a binary channel framed by `U+FEFF` sentinels plus a 32-bit
length prefix. `append` mode adds an invisible suffix (unlimited capacity);
`interleave` weaves one invisible char per inter-character gap (capacity ≈
cover length, stealthier under cursor inspection). Platforms like Discord and
Slack preserve these codepoints in transit, making innocent chat a carrier.

**Steganalysis.** Trivially detected by codepoint inspection (`cat -v`,
hexdump, or highlighting) — invisibility is perceptual, not forensic.
Normalization (NFKC), sanitizers, or "remove formatting" features strip the
channel. It provides secrecy against casual readers, not against analysts.

## 5. PDF steganography

Three channels, combinable:

1. **Metadata** — base64 payload in `/Keywords`. Invisible in every renderer;
   trivially visible in a metadata inspector. Best for benign watermarking.
2. **Invisible text layer** — white 1 pt `[[STEGO:<base64>]]` overlaid at the
   page corner (reportlab overlay merged with pypdf). Renders invisibly on
   white paper; extracts via text extraction. Defeated by "select all",
   re-printing, or rasterization.
3. **Whitespace/comments** — bits encoded as `SPACE=0 / TAB=1` inside `%`
   comment lines appended after `%%EOF`. `%` comments are ignored by readers,
   xref offsets before `%%EOF` are untouched, and extracted page text is
   byte-identical. Appending (not inserting) is what keeps the cross-reference
   table valid — an earlier implementation inserted before `%%EOF` and broke
   `startxref` parsing, caught by tests.

**Steganalysis.** Metadata diffing, text-layer selection, and byte-level
comparison against a known-original each expose one channel. Forensic tools
flag trailing data after `%%EOF` and oversized metadata.

## 6. Git-commit steganography

1. **Timestamp channel** — 2 bits per commit: the committer epoch `t` is
   nudged forward 0–3 s so `t % 4` equals the wanted chunk. A 32-bit length
   prefix frames the message. Timeline distortion is seconds — invisible in
   `git log` but statistically detectable (residues uniform instead of
   bursty-human).
2. **Whitespace channel** — trailing `SPACE=0 / TAB=1` runs in the commit body
   (`--cleanup=verbatim` preserves them). One commit carries kilobytes, but
   forges and `git log` web UIs often trim trailing whitespace on display
   (the bytes survive in the object store).

Both wrap payloads in the universal AES layer, so history without the key
shows only random-looking residues.

## 7. Real-world use

Steganography is among the oldest tradecraft disciplines — from Herodotus's
waxed tablets to digital dead drops. Documented modern patterns include
whistleblowers exfiltrating documents inside innocuous media, malware
command-and-control hiding instructions in images (e.g. malvertising chains),
and watermarking/tracing of leaked assets. Journalists and researchers use
benign variants (metadata watermarks, canary tokens) defensively. The same
properties that protect a source protect an attacker — study detection
(steganalysis) alongside embedding, handle keys responsibly, and stay within
applicable law.

## 8. Choosing a format

- ≤ 200 B secrets: zero-width text or one git-whitespace commit.
- KBs with a visible cover story: QR (scans normally) or PDF metadata.
- ~100 KB–1 MB: PNG photo or short WAV.
- Largest / streaming: WAV/FLAC audio or PDF whitespace.
- Hostile whitespace-stripping pipeline: image/audio LSB or git timestamps.
