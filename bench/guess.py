#!/usr/bin/env python3
"""What lengths tell about a secret on the screen, for each way of compressing output (docs/protocol.md 6.6): bench/guess.py [SECRETS]

The attacker sees only the length of each piece on the line, and can put text of their own on the same screen as a secret, as somebody can who
writes into a log file or a chat that the user looks at. They look for the secret one character after the other: a guess that is right repeats
one character more of it. Each guess is written in two orders with the same letters, so that only a repetition counts and not the letter.
After each character the right one is put in, so that every character is counted by itself. By chance one of 36 is right, 3 %.

"quiet": nothing else on the screen changes. "moving": a clock, loads and a table do, but in the same way for both orders: a real attacker has to
ask more often for that. With padding, lengths go up to a multiple of 64, and the
attacker writes 0 to 85 more characters of noise before the guess, which finds the edge of a step.

"deflate, no references" makes its codes from the letters of the piece itself. So its length does say something about which letters the secret
has. This attack does not ask for that: 3 % there means only that repeating the secret is no help.

The packing of native/press.blood is done again here, with its tables, once as it is and once with references to everything. That the real one
does not tell a guess from another is a test of its own in native/press_tests.blood. Takes about a minute, needs nothing but Python."""
import multiprocessing, os, random, re, string, sys, zlib

ABC = string.ascii_lowercase + string.digits
NOISE = string.ascii_letters + string.digits + "+/"
KNOWN, CHARS = 3, 6  # The attacker has the first ones already, and looks for that many.
WINDOW, STEP = 4096, 64
text = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../native/press.blood")).read()
LENGTHS = {k: [int(c, 16) for c in re.search(rf'const {k}: str = "([0-9a-f]+)"', text)[1]] for k in ("TEXT", "CONTROL", "DISTANCE")}


# What is no text: whole control sequences, other control characters, runs of blanks, and lines and boxes.
SEQUENCE = rb"\x1b(?:[78=>M\\]|[()*+][B0]|\[[0-?]*[ -/]*[@-~])"
FREE = re.compile(rb"(%s)|[\x00-\x1a\x1c-\x1f\x7f]|  +|\xe2[\x94-\x96][\x80-\xbf]" % SEQUENCE)


def marks(b):
    """For each byte: does CONTROL count for it, may a reference cover it, and does it go on with a sequence that began before it?"""
    inside, free, goes_on, s = [], [False] * len(b), [False] * len(b), 0
    at = 0
    while m := FREE.search(b, at):
        at = m.end()
        if m[1] and len(m[1]) > 48:
            at = m.start() + 1
            continue
        for i in range(*m.span()):
            free[i], goes_on[i] = True, bool(m[1]) and i > m.start()
    for x in b:
        inside.append(s != 0)
        s = 1 if x == 27 else {1: 2 if x == 91 else 3 if x in b"()*+" else 0, 2: 2 if 32 <= x < 64 else 0}.get(s, 0)
    return inside, free, goes_on


def value(x, small):
    """The symbol of a length or a distance, and how many bits follow."""
    if x < small:
        return x, 0
    k = x.bit_length() - 1
    return 2 * k + (x >> (k - 1) & 1) + (2 if small == 8 else 0), k - 1


def press(pieces, everything=False):
    """The size of the last piece in the format of 6.6."""
    old = b"".join(pieces[:-1])[-WINDOW:]
    b = old + pieces[-1]
    a, z = marks(old), marks(pieces[-1])
    inside, free, goes_on = (x + y for x, y in zip(a, z))
    if everything:
        free, goes_on = [True] * len(b), [False] * len(b)
    places, bits, i = {}, 0, 0
    while i < len(b):
        best = far = 0
        if i >= len(old):
            for p in () if goes_on[i] else reversed(places.get(b[i:i + 3], [])[-16:]):
                n = 0
                while i + n < len(b) and n < 514 and free[i + n] and free[p + n] and b[p + n] == b[i + n]:
                    n += 1
                while n and i + n < len(b) and goes_on[i + n]:
                    n -= 1
                if n >= 3 and n > best and i - p <= WINDOW:
                    best, far = n, i - p
            table = LENGTHS["CONTROL" if inside[i] else "TEXT"]
            if best:
                (s, more), (d, rest) = value(best - 3, 8), value(far - 1, 4)
                bits += table[256 + s] + more + LENGTHS["DISTANCE"][d] + rest
            else:
                bits += table[b[i]]
        for k in range(i, i + max(best, 1)):
            if not goes_on[k]:
                places.setdefault(b[k:k + 3], []).append(k)
        i += max(best, 1)
    return min(2 + (bits + 7) // 8, len(pieces[-1]))


def stream(pieces):
    z = zlib.compressobj(6, zlib.DEFLATED, -15)
    return [len(z.compress(p) + z.flush(zlib.Z_SYNC_FLUSH)) - 4 for p in pieces][-1]


def letters(pieces):
    """What `ssh -C` does since OpenSSH 10.6: no references at all, only short codes for frequent letters, made anew for each block."""
    z = zlib.compressobj(1, zlib.DEFLATED, 15, 8, zlib.Z_HUFFMAN_ONLY)
    return [len(z.compress(p) + z.flush(zlib.Z_PARTIAL_FLUSH)) for p in pieces][-1]


def alone(pieces):
    z = zlib.compressobj(6, zlib.DEFLATED, -15)
    return len(z.compress(pieces[-1]) + z.flush())


def padded(way):
    return lambda pieces: -(-way(pieces) // STEP) * STEP


# Name: what gives the length of the last piece, and how often each guess is written, each time behind other noise.
WAYS = {
    "not compressed": (lambda pieces: len(pieces[-1]), 8),
    "deflate, one history": (stream, 16),
    "deflate, each alone": (alone, 16),
    "deflate, no references": (letters, 16),
    "one history, steps of 64": (padded(stream), 86),
    "each alone, steps of 64": (padded(alone), 86),
    "press, references to all": (lambda pieces: press(pieces, True), 3),
    "press": (press, 3),
}


def screen(secret, line, rnd):
    """A picture as a program for processes draws it, with the secret in it and below that what the attacker wrote."""
    n = rnd.randrange
    out = [f"\x1b[1;1H\x1b[36mload average: \x1b[1m{n(4)}.{n(100):02d}\x1b[m, up {n(60):02d}:{n(60):02d}\x1b[K"]
    for i in range(12):
        out.append(f"\x1b[{i + 3};1H\x1b[32m{1000 + 7 * i:7}\x1b[m root      20   0 \x1b[36m{n(900):5}\x1b[m M {n(99):3}.{n(10)}  0:{n(60):02d}.{n(100):02d} \x1b[1mworker/{i}\x1b[m\x1b[K")
    return "".join(out + [f"\x1b[16;1Hexport token={secret}\x1b[K\x1b[17;1H\x1b[33m{line}\x1b[m\x1b[K"]).encode()


def attack(job):
    """How many of the characters looked for were found; one of several that look the same counts in part."""
    name, moving, seed = job
    way, times = WAYS[name]
    rnd = random.Random(f"{name} {moving} {seed}")
    secret = "".join(rnd.choice(ABC) for _ in range(12))
    still, found = rnd.random(), 0
    for k in range(KNOWN, KNOWN + CHARS):
        score = {}
        for c in ABC:
            score[c] = 0
            for t in range(times):
                noise = "".join(rnd.choice(NOISE) for _ in range(t % 86 if "steps" in name else 3))
                first, now = (rnd.random(), rnd.random()) if moving else (still, still)
                before = screen(secret, "", random.Random(first))
                for sign, end in ((1, c + "~"), (-1, "~" + c)):
                    score[c] += sign * way([before, screen(secret, f"{noise} token={secret[:k]}{end}", random.Random(now))])
        best = [c for c in ABC if score[c] == min(score.values())]
        found += (secret[k] in best) / len(best)
    return found / CHARS


def sizes(name):
    rnd = random.Random(1)
    pictures = [screen("k3v9x2m7q1zd", "nothing", rnd) for _ in range(20)]
    return sum(WAYS[name][0](pictures[:i + 1]) for i in range(1, 20)) / sum(map(len, pictures[1:]))


if __name__ == "__main__":
    secrets = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    with multiprocessing.Pool(max(2, os.cpu_count() // 4)) as pool:
        size = dict(zip(WAYS, pool.map(sizes, WAYS)))
        jobs = [(name, moving, seed) for name in WAYS for moving in (False, True) for seed in range(secrets)]
        found = dict(zip(jobs, pool.map(attack, jobs, chunksize=1)))
    print(f"{'':26}{'size':>6}{'quiet':>8}{'moving':>8}   characters of the secret found, {secrets * CHARS} looked for (by chance: 3 %)")
    for name in WAYS:
        share = [sum(found[name, moving, s] for s in range(secrets)) / secrets for moving in (False, True)]
        print(f"{name:26}{100 * size[name]:4.0f} %{100 * share[0]:6.0f} %{100 * share[1]:6.0f} %")
