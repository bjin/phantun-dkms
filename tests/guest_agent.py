"""Host side of the long-lived helper process in the test VM (tests/guest/agent.py)."""

import json
import os
import select
import shlex
import subprocess
import time
from pathlib import Path

AGENT = str(Path(__file__).resolve().parent / "guest" / "agent.py")
# How long a healthy guest may take on top of the timeout inside a request.
GRACE_SEC = 60


class GuestAgent:
    """Runs one request at a time in the guest; see tests/guest/agent.py for them."""

    def __init__(self, vm):
        self.log = open(vm.log_dir / "agent.log", "a")
        self.proc = subprocess.Popen(
            vm.base_ssh_cmd + [f"{vm.guest_env}exec python3 {shlex.quote(AGENT)}"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log,
        )
        self.unread = b""

    def call(self, op, **args):
        self.proc.stdin.write(json.dumps({"op": op, "args": args}).encode() + b"\n")
        self.proc.stdin.flush()
        reply = json.loads(self._read_line(op, args.get("timeout", 0) + GRACE_SEC))
        if "error" in reply:
            raise RuntimeError(f"guest agent request {op} failed: {reply['error']}")
        return reply["ok"]

    def _read_line(self, op, timeout):
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout
        while b"\n" not in self.unread:
            if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                self.close()
                raise TimeoutError(f"guest agent did not answer {op} within {timeout}s")
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                raise RuntimeError(f"guest agent exited during {op}, see {self.log.name}")
            self.unread += chunk
        line, self.unread = self.unread.split(b"\n", 1)
        return line

    def close(self):
        self.proc.kill()
        self.proc.wait()
        self.log.close()


class KernelLog:
    """Kernel messages since this object was created.

    Reads are synchronous: a message that is not returned has not been logged yet.
    """

    def __init__(self, vm):
        self.agent = vm.agent
        self.id = self.agent.call("kmsg_open")
        self.lines = []
        self.position = 0
        self.closed = False

    def read(self):
        """Return all messages so far, or up to close()."""
        if not self.closed:
            self.lines += self.agent.call("kmsg_read", id=self.id)
        return self.lines

    def close(self):
        self.closed = True
        self.agent.call("close", id=self.id)

    def clear(self):
        """Make wait_for() ignore everything logged so far."""
        self.position = len(self.read())

    def wait_for(self, text, timeout=5):
        """Find text in a message that is not older than the previously found one."""
        deadline = time.monotonic() + timeout
        while True:
            for index, line in enumerate(self.read()[self.position :], start=self.position):
                if text in line:
                    self.position = index
                    return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
