"""What the tests of the native protocol share: nativedrive, a client that does as it is told, and a network that fails."""
import os, re, socket, subprocess, threading, time
from common import *

PROGRAM = None


class Way:
    """A network: passes everything on, until it is cut or frozen. `budgets`: how many bytes in both directions together each
    connection passes before it is cut, for as long as there are any. With `stalls` nothing more gets through instead."""

    stalls = False

    def __init__(self, port, budgets=(), source="127.0.0.1"):
        self.server_port, self.source, self.pairs, self.frozen, self.budgets = port, source, [], set(), list(budgets)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                client, _ = self.listener.accept()
                server = socket.create_connection(("127.0.0.1", self.server_port), source_address=(self.source, 0))
            except OSError:
                return
            n = len(self.pairs)
            self.pairs.append((client, server))
            left = [self.budgets.pop(0) if self.budgets else 1 << 60]
            for a, b in ((client, server), (server, client)):
                threading.Thread(target=self.carry, args=(a, b, n, left), daemon=True).start()

    def carry(self, a, b, n, left):
        try:
            while left[0] > 0:
                x = a.recv(65536)
                if not x:
                    break
                while n in self.frozen:
                    time.sleep(0.02)
                x = x[:left[0]]
                left[0] -= len(x)
                b.sendall(x)
            while self.stalls and left[0] <= 0 and a.fileno() >= 0 and n >= self.passed_over:
                time.sleep(0.02)
        except OSError:
            pass
        self.end(a, b)

    passed_over = 0

    @staticmethod
    def end(*sockets):
        for s in sockets:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def cut(self):
        self.passed_over = len(self.pairs)
        for p in list(self.pairs):
            self.end(*p)

    def freeze(self):
        self.frozen.add(len(self.pairs) - 1)


class Drive:
    def __init__(self, server, port=None, key="key", fifos=None, user=ME):
        self.server, self.said, self.at, self.more = server, [], 0, threading.Condition()
        if fifos:
            self.process = None
            self.input, output = open(fifos[0], "w"), open(fifos[1])
        else:
            self.process = subprocess.Popen([PROGRAM, str(port or server.port), user, "%s/%s" % (server.dir, key)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            self.input, output = self.process.stdin, self.process.stdout
        threading.Thread(target=self.read, args=(output,), daemon=True).start()

    def read(self, output):
        for line in output:
            with self.more:
                self.said.append(line.rstrip("\n"))
                self.more.notify_all()
        with self.more:
            self.said.append("over")
            self.more.notify_all()

    def do(self, *lines):
        try:
            self.input.write("".join(l + "\n" for l in lines))
            self.input.flush()
        except OSError:
            pass
        return self

    def wait(self, what, seconds=30):
        """The next line that matches, from behind the last one that was waited for. None if it does not come."""
        end = time.monotonic() + seconds
        with self.more:
            i = self.at
            while True:
                while i < len(self.said):
                    i += 1
                    if re.fullmatch(what, self.said[i - 1]):
                        self.at = i
                        return self.said[i - 1]
                left = end - time.monotonic()
                if left <= 0 or not self.more.wait(left):
                    if time.monotonic() >= end:
                        return None

    def data(self, channel):
        return b"".join(bytes.fromhex(w[3]) for w in (l.split() for l in list(self.said)) if w[:2] == ["data", str(channel)] and w[3] != "-")

    def has(self, channel, text, seconds=30):
        return eventually(lambda: text in self.data(channel), seconds)

    def login(self):
        self.wait("ready 0")
        self.do("key")
        return self.wait("success .*|failure .*|ended .*|over|refused .*") or "nothing"

    def run(self, command, channel=1, pty=0):
        self.do("open %d exec %d %s" % (channel, pty, command.encode().hex()))
        return self

    def type(self, channel, text):
        self.do("data %d %s" % (channel, text.encode().hex()))

    def fork(self):
        self.server.forks = getattr(self.server, "forks", 0) + 1
        fifos = ["%s/fifo%d.%d" % (self.server.dir, self.server.forks, i) for i in (0, 1)]
        for f in fifos:
            os.mkfifo(f)
        self.do("fork %s %s" % tuple(fifos))
        return Drive(self.server, fifos=fifos)

    def quit(self):
        if "over" not in self.said:
            self.do("leave")
            self.wait("ended .*|over|refused .*", 1)
        self.do("quit")
        try:
            self.input.close()
        except OSError:
            pass
        if self.process:
            self.process.wait(10)
