# SPDX-License-Identifier: AGPL-3.0-only
"""Single-use host gate for an isolated, synthetic guest. No storage commands or retry path."""
from contextlib import ExitStack
import hashlib
import os
import re
import stat
import subprocess
import time
import uuid

NS = 1_000_000_000
FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC


class Invalid(Exception):
    pass


def check(flag):
    if not flag:
        raise Invalid()


def sha(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def key(st):
    check(stat.S_ISDIR(st.st_mode))
    return st.st_dev, st.st_ino


def timely(limit):
    if time.monotonic_ns() >= limit:
        raise subprocess.TimeoutExpired("role", 15)


def fresh():
    return str(uuid.uuid4())


class Gate:
    def __init__(self, docs, roots, case, role, nonce, launch, plan, declaration, deadline):
        self.docs = docs
        self.roots = roots
        self.label = (case, role, declaration)
        self.nonce, self.launch = nonce, launch
        self.secret = fresh()
        self.args = ("bcsl", nonce, role, launch, plan, sha("once|" + self.secret))
        self.deadline = int(deadline * NS)
        self.stack, self.pins, self.markers = ExitStack(), [], {}
        self.process = self.permit = self.offset = self.exit_proof = "-"
        self.phase, self.state = "setup", "closed"
        self.times = dict.fromkeys(("launch", "ready", "grant", "reply", "exit", "identity"), "-")
        self.start = None
        self.clock = ("none", "-", "-", "-", "-", "-", "-")

    def pin(self, name, parent=None):
        fd = os.open(name, FLAGS, dir_fd=parent)
        self.stack.callback(os.close, fd)
        inode = key(os.fstat(fd))
        self.pins.append((name, parent, inode))
        return fd

    def __enter__(self):
        try:
            timely(self.deadline)
            root = self.pin(self.docs)
            self.pin(self.nonce, root)
            check(tuple(p[2] for p in self.pins) == self.roots)
            os.mkdir(self.launch, 0o700, dir_fd=root)
            self.ctrl = self.pin(self.launch, root)
            keys = tuple(f"{d}:{i}" for _, _, (d, i) in self.pins)
            self.context = sha("|".join(self.args + keys))
            self.stable()
            return self
        except BaseException:
            self.stack.close()
            raise

    def inspect(self):
        for path, parent, inode in self.pins:
            check(key(os.stat(path, dir_fd=parent, follow_symlinks=False)) == inode)
        check(all(not os.listdir(fd) for fd in self.markers.values()))
        now = set(os.listdir(self.ctrl))
        check(len(now) <= 5 and now.issuperset(self.markers))
        extra = now.difference(self.markers)
        check(len(extra) <= 1)
        if extra:
            name = extra.pop()
            check(name.isascii() and len(name) <= 200)
            self.markers[name] = self.pin(name, self.ctrl)
            check(not os.listdir(self.markers[name]))
            return name
        return None

    def stable(self):
        check(self.inspect() is None)

    def live(self):
        timely(self.end)
        check(not self.queue.control([], 1, 0))
        os.kill(self.pid, 0)
        timely(self.end)

    def wait(self):
        while True:
            self.live()
            name = self.inspect()
            if name is not None:
                self.live()
                return name
            check(not self.queue.control([], 1, 0.01))

    def publish(self, name, release=False):
        self.stable()
        self.live()
        if release:
            # Even an ambiguous publication failure is treated as possible authorization.
            self.state = "issued-unknown"
            self.permit = sha(name)
        os.mkdir(name, 0o700, dir_fd=self.ctrl)
        self.markers[name] = self.pin(name, self.ctrl)
        self.live()

    def phase_begin(self, phase):
        now = time.monotonic_ns()
        if self.phase in self.times:
            self.times[self.phase] = now - self.stamp
        self.phase, self.stamp = phase, now

    def read_ready(self, name, pid):
        check(name.count(".") == 4)
        kind, who, when, tag, context = name.split(".")
        check(kind == "ready" and context == self.context and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", tag))
        check(re.fullmatch("[1-9][0-9]{0,9}", who) and 1 < int(who) <= 2147483647)
        check(pid is None or who == str(pid))
        check(re.fullmatch("[1-9][0-9]{0,19}", when))
        check(self.start <= int(when) <= time.monotonic_ns())
        self.offset = int(when) - self.start
        self.stable()

    def invoke(self, command, device, bundle, used):
        check(self.phase == "setup")
        timely(self.deadline)
        self.phase_begin("launch")
        self.start = self.stamp
        try:
            result = command("xcrun", "simctl", "launch", device, bundle, *self.args, timeout=15)
        finally:
            self.phase_begin("identity")
        self.end = min(self.deadline, self.stamp + 15 * NS)
        timely(self.start + 15 * NS)
        timely(self.end)
        match = re.fullmatch(re.escape(bundle) + r": ([1-9][0-9]{0,9})\n?", result.stdout)
        check(match and result.returncode == 0 and not result.stderr.strip())
        pid = int(match[1])
        check(1 < pid <= 2147483647 and pid not in used)
        used.add(pid)
        self.pid = pid
        self.process = sha('["' + self.nonce + '",' + str(pid) + ']')
        return pid

    def challenge(self, ready):
        # A host interval around one response, never a midpoint estimate of skew.
        ask = f"ask.{fresh()}.{self.end}.{sha(ready)}"
        challenge = sha(ask)
        sent = time.monotonic_ns()
        limit = self.end - self.start
        self.clock = ("offered", challenge, "-", sent - self.start, "-", "-", limit)
        self.publish(ask)
        proof = self.wait()
        received = time.monotonic_ns()
        self.state = "closed-invalid"

        def record(status, tick="-"):
            self.clock = (status, challenge, sha(proof), sent - self.start,
                          tick, received - self.start, limit)

        record("invalid")
        pieces = proof.split(".")
        check(len(pieces) == 4 and pieces[0] == "proof" and pieces[1] == sha(ask + "|" + ready))
        check(re.fullmatch("[1-9][0-9]{0,19}", pieces[2]) and
              pieces[3] == sha(pieces[1] + "." + pieces[2]))
        tick = int(pieces[2])
        check(tick < (1 << 64) and self.start + self.offset <= sent < received)
        if received >= self.end:
            record("expired")
            raise subprocess.TimeoutExpired("role", 15)
        if not sent <= tick <= received:
            record("early" if tick < sent else "late")
            raise Invalid()
        record("bounded", tick - self.start)
        return ask, proof

    def release(self, queue, recheck):
        # The caller has just registered NOTE_EXIT on the independently returned PID.
        check(self.phase == "identity" and self.state == "closed")
        self.queue = queue
        self.phase_begin("ready")
        self.state = "closed-absent"
        try:
            ready = self.wait()
        except (Invalid, OSError):
            self.state = "closed-invalid"
            raise
        self.state = "closed-invalid"
        self.read_ready(ready, self.pid)
        self.state = "closed-waiting"
        self.phase_begin("grant")
        ask, proof = self.challenge(ready)
        recheck()
        permit = "allow." + self.secret + "." + sha("|".join((ready, ask, proof, self.secret)))
        self.publish(permit, release=True)
        check(self.wait() == "spent")
        self.stable()
        self.phase_begin("reply")
        self.live()

    def replied(self):
        self.live()
        self.stable()
        self.live()
        self.phase_begin("validation")

    def finish(self, proof):
        check(self.phase == "integrity" and self.state == "issued-unknown")
        self.stable()
        timely(self.deadline)
        self.exit_proof = proof
        self.state = "observed"

    def __exit__(self, typ, value, tb):
        stage = "launch" if self.process == "-" else self.phase
        self.phase_begin("end")
        # On a missing or ambiguous launcher return make one observation only.
        # Never derive a PID for authorization from this record.
        if self.state == "closed" and self.start is not None:
            self.state = "closed-invalid"
            try:
                name = self.inspect()
                if name is None:
                    self.state = "closed-absent"
                else:
                    self.read_ready(name, None)
                    self.state = "closed-waiting"
            except Exception:
                pass
        try:
            fields = ["Gate17", *self.label, self.process, self.permit, stage, self.state,
                      str(self.offset), *map(str, self.times.values())]
            # Bind the supplemental record to the original exit evidence. No new trial marker.
            seal = sha("|".join(fields + [self.exit_proof]))
            print(*fields, seal, flush=True)
            timing = ["Clock19", *self.label[:2], seal, *map(str, self.clock)]
            print(*timing, sha("|".join(timing)), flush=True)
        finally:
            self.stack.close()
