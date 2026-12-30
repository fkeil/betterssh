#!/usr/bin/env python3
"""Terminals that nobody looks at, and who gets to them: the ring of their newest output, detaching, lists of sessions, attaching
(protocol.md 8.6, 8.8). `attach.py PROGRAM CLIENT DRIVER [PART...]`, as an ordinary user; the arguments are those of native.py."""
import os, re, sys, time
from common import *
import drive
from drive import Drive, Way

EXE, CLIENT, drive.PROGRAM = map(os.path.abspath, sys.argv[1:4])
RING = 262144


def server(settings=""):
    return Server(EXE, "PerSourcePenalties no\nMaxStartups 100\nPerSourceMaxStartups none\n" + settings, client=CLIENT).start()


def numbers(n):
    return b"".join(b"%d\n" % i for i in range(1, n + 1))


def pieces(d, channel=1, since=0):
    """The channel's output from line `since` on, as a list of bytes and of the sizes of the gaps between them."""
    all = [b""]
    for w in (l.split() for l in list(d.said[since:])):
        if w[:2] == ["data", str(channel)]:
            all[-1] += bytes.fromhex(w[3])
        elif w[:2] == ["gap", str(channel)]:
            all += [int(w[2]), b""]
    return all


def ring():
    """A program with a terminal goes on while nobody is there, and says as much of it afterwards as there is."""
    normal, none = server(), server("TerminalHistory 0\n")
    wanted = numbers(1500000)

    def begin(s, name, then, count=1500000):
        d = Drive(s)
        d.login()
        d.run("stty -opost -echo; echo up; read x; seq 1 %d; touch %s/%s; %s" % (count, s.dir, name, then), pty=1)
        d.has(1, b"up")
        d.do("hold")
        d.type(1, "go\n")
        d.has(1, b"\n1\n2\n")
        d.do("offline", "cut")
        check("%s: the program ends its work with nobody there" % name, eventually(lambda: os.path.exists("%s/%s" % (s.dir, name)), 15), d.said[-3:])
        return d

    def whole(name, d, tail, size=RING):
        got = pieces(d)
        first, last = got[0].replace(b"up\r\n", b"").replace(b"up\n", b""), b"".join(p for p in got[2:] if type(p) is bytes)
        lost = sum(p for p in got if type(p) is int)
        all = wanted + tail
        check("%s: one gap" % name, len(got) == 3, [p if type(p) is int else len(p) for p in got])
        check("%s: what is there is the beginning and the end" % name, all.startswith(first) and all.endswith(last), (first[-20:], last[:20]))
        check("%s: and the gap is what is missing" % name, len(first) + lost + len(last) == len(all) and size <= len(last) <= size + len(tail), (len(first), lost, len(last), len(all)))

    def terminal():
        d = begin(normal, "terminal", "trap 'echo again' WINCH; while :; do sleep 0.1; done")
        d.do("online", "take")
        d.do("window 1 20000000")
        check("terminal: resumed", d.wait("resumed"), d.said[-3:])
        check("terminal: the program paints its screen again", d.has(1, b"again\n", 20), d.data(1)[-50:])
        whole("terminal", d, b"again\n")
        d.quit()

    def finished():
        d = begin(normal, "finished", "echo bye; exit 7")
        d.do("online", "take", "window 1 20000000")
        check("finished: the exit status comes last", d.wait("exit 1 7 ", 20) and d.wait("close 1"), d.said[-3:])
        whole("finished", d, b"bye\n")
        d.do("close 1")
        d.run("echo next", 2)
        check("finished: the session goes on", d.wait("exit 2 0 "), d.said[-3:])
        d.quit()

    def interrupted():
        """The connection breaks again and again while the missing part is on its way."""
        way = Way(normal.port)
        d = Drive(normal, way.port)
        d.login()
        d.run("stty -opost -echo; echo up; read x; seq 1 1500000; echo bye; exit 7", pty=1)
        d.has(1, b"up")
        d.type(1, "go\n")
        for budget in (300000, 200000, 90000, 60000, 40000, 20000):
            way.budgets = [budget]
            way.cut()
            time.sleep(0.4)
            d.do("wake")
        check("interrupted: it ends as ever", d.wait("exit 1 7 ", 30), d.said[-3:])
        got = pieces(d)
        check("interrupted: every byte once, or in a gap", sum(p if type(p) is int else len(p) for p in got) == len(b"up\n" + wanted + b"bye\n"), [p if type(p) is int else len(p) for p in got])
        check("interrupted: there were gaps", len(got) > 1, len(got))
        at, all = 0, b"up\n" + wanted + b"bye\n"
        good = True
        for p in got:
            good = good and (type(p) is int or all[at:at + len(p)] == p)
            at += p if type(p) is int else len(p)
        check("interrupted: and each at its place", good, [p if type(p) is int else len(p) for p in got])
        d.quit()

    def without():
        d = begin(none, "without", "echo; exec sleep 100")
        d.do("online", "take", "window 1 20000000")
        check("without a ring: only the gap", d.wait("gap 1 .*", 20), d.said[-3:])
        time.sleep(0.3)
        got = pieces(d)
        check("without a ring: all is counted", len(got[0]) - 3 + got[1] + len(got[2]) == len(wanted) + 1 or len(got[0]) - 4 + got[1] + len(got[2]) == len(wanted) + 1, (len(got[0]), got[1:], len(wanted)))
        d.quit()

    def many():
        """65 programs one after the other: what is over takes no place."""
        d = Drive(normal)
        d.login()
        for i in range(1, 71):
            d.run("true", i)
            d.wait("close %d|fail %d .*" % (i, i))
            d.do("close %d" % i)
        check("many: 70 channels in one session", "close 70" in d.said and not any(l.startswith("fail") for l in d.said), d.said[-3:])
        d.quit()

    try:
        all_at_once([terminal, finished, interrupted, without, many])
    finally:
        normal.clear()
        none.clear()


PARTS = {f.__name__: f for f in (ring,)}
all_at_once([PARTS[p] for p in sys.argv[4:] or PARTS], 4)
finish("attach")
