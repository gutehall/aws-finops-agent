"""Progress lines on stderr: each step as it starts, repeated while it is still running."""

from __future__ import annotations

import math
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

REPEAT_S = 15.0

# Starts calling `callback` every `interval` seconds; returns a function that stops it.
Ticker = Callable[[float, Callable[[], None]], Callable[[], None]]


def _stderr_line(line: str) -> None:
    sys.stderr.write(f"{line}\n")
    sys.stderr.flush()


def thread_ticker(interval: float, callback: Callable[[], None]) -> Callable[[], None]:
    """A daemon thread that calls `callback` every `interval` seconds until stopped."""
    stopped = threading.Event()

    def run() -> None:
        while not stopped.wait(interval):
            callback()

    threading.Thread(target=run, name="progress", daemon=True).start()
    return stopped.set


@dataclass
class _Step:
    label: str
    started: float
    next_at: float


class Progress:
    def __init__(
        self,
        write: Callable[[str], None] | None = None,
        repeat_s: float = REPEAT_S,
        now: Callable[[], float] | None = None,
        ticker: Ticker | None = None,
    ) -> None:
        self._write = write or _stderr_line
        self._repeat_s = repeat_s
        self._now = now or time.monotonic
        self._ticker = ticker or thread_ticker
        self._running: dict[int, _Step] = {}
        self._next = 0
        self._cancel: Callable[[], None] | None = None
        self._lock = threading.RLock()

    def info(self, line: str) -> None:
        """Print a one-off line."""
        self._write(line)

    def start(self, label: str) -> Callable[[], None]:
        """Print a step and keep repeating it every 15 s until the returned function is called."""
        with self._lock:
            step_id = self._next
            self._next += 1
            started = self._now()
            self._running[step_id] = _Step(label, started, started + self._repeat_s)
            self._write(f"→ {label}")
            # A short tick, so each step repeats 15 s after its own start, not on a shared clock.
            if self._cancel is None:
                self._cancel = self._ticker(min(1.0, self._repeat_s), self._repeat)

        def done() -> None:
            with self._lock:
                self._running.pop(step_id, None)
                if not self._running:
                    self.stop()

        return done

    def stop(self) -> None:
        """Stop repeating; steps still open are dropped."""
        with self._lock:
            if self._cancel is not None:
                self._cancel()
            self._cancel = None
            self._running.clear()

    def _repeat(self) -> None:
        with self._lock:
            now = self._now()
            for step in self._running.values():
                if now < step.next_at:
                    continue
                step.next_at += self._repeat_s
                self._write(f"… still running ({math.floor(now - step.started)}s): {step.label}")
