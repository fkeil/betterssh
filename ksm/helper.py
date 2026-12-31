"""Asks `bssh-ksm` one question, as bssh does it."""
import json, os, struct, subprocess

FRONT = b"BSSHKSM1"


def frame(text):
    return FRONT + struct.pack("<I", len(text)) + text


def ask(program, question, test=None, ms=20000):
    """The answer, and everything about how the process ended."""
    text = json.dumps({"ms": ms, "ask": question, **({"test": test} if test else {})}).encode()
    p = subprocess.run([program], input=frame(text), capture_output=True, env={}, timeout=ms / 1000 + 5)
    assert (p.returncode, p.stderr) == (0, b""), p
    n = struct.unpack("<I", p.stdout[8:12])[0]
    assert p.stdout[:8] == FRONT and len(p.stdout) == 12 + n, p.stdout[:20]
    return json.loads(p.stdout[12:])
