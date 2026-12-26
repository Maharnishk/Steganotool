"""Git-commit steganography: covert channel in repository history.

Two channels (combinable):

1. Timestamp channel -- 2 bits per commit. The committer/author unix epoch
   `t` satisfies `t % 4 == chunk`. The encoder creates empty commits and
   nudges each timestamp forward 0-3 s to hit the wanted residue. The
   decoder reads `git log` timestamps oldest-first and reassembles bytes.
   A 32-bit big-endian length prefix (16 commits) frames the message, so
   the decoder knows how many commits to read. Timeline distortion is at
   most 3 s per commit -- invisible in normal history views.

2. Whitespace channel -- trailing SPACE=0 / TAB=1 runs appended to commit
   messages. Git preserves them in the message body (though some forges
   strip them on display -- documented limitation). One commit can carry
   an entire message: header line + blank + "Cover." + invisible suffix.
   Framing identical: 32-bit length prefix + wrapped payload.

Both channels wrap the payload with the universal AES layer first, so
history without the key shows only random-looking residues/whitespace.
"""
from __future__ import annotations

import os
import struct
import subprocess
import tempfile

from .crypto import bits_to_bytes, bytes_to_bits, unwrap, wrap

TIMESTAMP_BITS_PER_COMMIT = 2
LENGTH_PREFIX_BYTES = 4

# Empty dir used as core.hooksPath so encoding in an untrusted repo can
# never execute that repo's hooks; fsmonitor (a repo-configured program)
# is disabled for every git invocation below.
_EMPTY_HOOKS = tempfile.mkdtemp(prefix="steganotool-no-hooks-")


def _git(repo: str, *args: str, env: dict | None = None,
         no_hooks: bool = False) -> str:
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    cmd = ["git", "-C", repo, "-c", "core.fsmonitor=false"]
    if no_hooks:
        cmd += ["-c", f"core.hooksPath={_EMPTY_HOOKS}"]
    out = subprocess.run(
        [*cmd, *args],
        capture_output=True, text=True, env=full_env, check=True,
    )
    return out.stdout


def _ensure_index_clean(repo: str) -> None:
    """Refuse to encode over staged work: git commit would swallow it."""
    r = subprocess.run(["git", "-C", repo, "-c", "core.fsmonitor=false",
                        "diff", "--cached", "--quiet"],
                       capture_output=True)
    if r.returncode == 1:
        raise ValueError(
            "staged changes present; commit or stash them first "
            "(stego commits would include them)")
    if r.returncode not in (0, 1):
        raise ValueError(f"cannot inspect git index in '{repo}'")


def is_repo(path: str) -> bool:
    try:
        _git(path, "rev-parse", "--git-dir")
        return True
    except Exception:
        return False


# ------------------------------------------------------- timestamp channel --

def _frame(secret: bytes) -> list[int]:
    header = struct.pack(">I", len(secret))
    return bytes_to_bits(header + secret)


def _unframe(bits: list[int]) -> bytes:
    if len(bits) < 32:
        raise ValueError("not enough commits to hold length prefix")
    length = 0
    for b in bits[:32]:
        length = (length << 1) | b
    total = 32 + length * 8
    if len(bits) < total:
        raise ValueError(
            f"history too short: need {(total + 1) // 2} commits, "
            f"found {len(bits) // 2}")
    return bits_to_bytes(bits[32:total])


def encode_timestamp(
    repo: str,
    secret: bytes | str,
    password: str | None = None,
    cover_message: str = "update",
    base_epoch: int | None = None,
) -> dict:
    """Create one empty commit per 2 payload bits with modulated timestamps."""
    _ensure_index_clean(repo)
    import time
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    wrapped = wrap(secret, password)
    bits = _frame(wrapped)
    # pad to even count (2 bits per commit)
    while len(bits) % 2:
        bits.append(0)

    now = int(base_epoch if base_epoch is not None else time.time())
    t = now
    commits = 0
    for i in range(0, len(bits), 2):
        chunk = (bits[i] << 1) | bits[i + 1]
        while (t % 4) != chunk:
            t += 1
        datestr = f"{t} +0000"
        env = {"GIT_AUTHOR_DATE": datestr, "GIT_COMMITTER_DATE": datestr}
        _git(repo, "commit", "--allow-empty", "--no-verify", "-m",
             f"{cover_message} ({commits + 1}/{len(bits) // 2})", env=env,
             no_hooks=True)
        commits += 1
        t += 1  # keep chronology strictly increasing
    return {"method": "timestamp", "commits": commits,
            "payload_bytes": len(secret), "encrypted": bool(password)}


def decode_timestamp(
    repo: str,
    password: str | None = None,
    max_commits: int = 100_000,
) -> bytes:
    out = _git(repo, "log", f"--max-count={max_commits}",
               "--reverse", "--format=%ct")
    stamps = [int(x) for x in out.split() if x.strip().lstrip("-").isdigit()]
    if len(stamps) * 2 < 32:
        raise ValueError("no timestamp payload found (history too short)")
    bits: list[int] = []
    for t in stamps:
        bits.extend([(t >> 1) & 1, t & 1])  # t % 4 as two bits, MSB first
    # The length prefix tells us how many commits belong to the message;
    # they are the OLDEST commits only if the whole history is ours. In
    # mixed histories callers should pass max_commits / range. We decode
    # from the oldest commit forward.
    wrapped = _unframe(bits)
    return unwrap(wrapped, password)


# ------------------------------------------------------ whitespace channel --

def _ws_encode(payload: bytes) -> str:
    return "".join(" " if b == 0 else "\t" for b in bytes_to_bits(payload))


def _ws_decode(suffix: str) -> bytes:
    bits = [0 if c == " " else 1 for c in suffix if c in (" ", "\t")]
    if len(bits) < 32:
        raise ValueError("no whitespace payload found")
    length = 0
    for b in bits[:32]:
        length = (length << 1) | b
    total = 32 + length * 8
    if len(bits) < total:
        raise ValueError("truncated whitespace payload in commit message")
    return bits_to_bytes(bits[32:total])


def _trailing_ws(line: str) -> str:
    i = len(line)
    while i > 0 and line[i - 1] in (" ", "\t"):
        i -= 1
    return line[i:]


def encode_whitespace(
    repo: str,
    secret: bytes | str,
    password: str | None = None,
    cover_message: str = "update",
) -> dict:
    _ensure_index_clean(repo)
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    wrapped = wrap(secret, password)
    frame = struct.pack(">I", len(wrapped)) + wrapped
    suffix = _ws_encode(frame)
    # Decoder reads trailing whitespace on every line, so cover lines must
    # carry none or their spaces shift the payload bits.
    cover = "\n".join(line.rstrip(" \t") for line in cover_message.splitlines())
    # Body line carrying the suffix; --cleanup=verbatim preserves it.
    message = f"{cover}\n\ncarrier{suffix}"
    _git(repo, "commit", "--allow-empty", "--no-verify",
         "--cleanup=verbatim", "-m", message, no_hooks=True)
    return {"method": "whitespace", "commits": 1,
            "payload_bytes": len(secret), "embedded_chars": len(suffix),
            "encrypted": bool(password)}


def decode_whitespace(
    repo: str,
    password: str | None = None,
    max_commits: int = 1000,
) -> bytes:
    out = _git(repo, "log", f"--max-count={max_commits}",
               "--reverse", "--format=%B%x1e")
    errors = []
    # Messages are oldest-first; payload may sit in any one of them; the
    # newest single-commit encoding is most likely wanted, so scan newest
    # first for a decodable suffix.
    bodies = [b for b in out.split("\x1e")]
    for body in reversed(bodies):
        suffix = "".join(_trailing_ws(line) for line in body.splitlines())
        if not suffix:
            continue
        try:
            return unwrap(_ws_decode(suffix), password)
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))
    raise ValueError("no whitespace payload found in commit messages"
                     + (": " + errors[0] if errors else ""))


# --------------------------------------------------------------- unified ----

def encode(
    repo: str,
    secret: bytes | str,
    password: str | None = None,
    method: str = "timestamp",
    cover_message: str = "update",
) -> dict:
    method = method.lower()
    if method == "timestamp":
        return encode_timestamp(repo, secret, password, cover_message)
    if method == "whitespace":
        return encode_whitespace(repo, secret, password, cover_message)
    raise ValueError(f"unknown git method '{method}'")


def decode(
    repo: str,
    password: str | None = None,
    method: str = "auto",
    max_commits: int = 100_000,
) -> bytes:
    method = method.lower()
    if method == "timestamp":
        return decode_timestamp(repo, password, max_commits)
    if method == "whitespace":
        return decode_whitespace(repo, password, min(max_commits, 5000))
    if method == "auto":
        errors = []
        for fn in (decode_whitespace, decode_timestamp):
            try:
                return fn(repo, password)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fn.__name__}: {exc}")
        raise ValueError("no git payload found (" + "; ".join(errors) + ")")
    raise ValueError(f"unknown git method '{method}'")


def capacity(num_commits: int, method: str = "timestamp") -> dict:
    if method == "timestamp":
        gross = num_commits * 2 // 8
        return {"method": "timestamp", "commits": num_commits,
                "max_payload_bytes": max(0, gross - LENGTH_PREFIX_BYTES - 1),
                "note": "2 bits per commit minus 4-byte length prefix "
                        "and 1-byte crypto flag"}
    gross = "unlimited per commit (message size limit ~1MB)"
    return {"method": "whitespace", "commits": num_commits,
            "max_payload_bytes": gross}
