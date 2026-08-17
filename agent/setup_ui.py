#!/usr/bin/env python3
"""
Console UI for the setup flow.

Deliberately plain: no ANSI escape codes, no colour, no cursor movement beyond
a carriage return. Windows 7 and 8.1 conhost do not process ANSI sequences
(VT support arrived in Windows 10 1511), so an ANSI progress bar renders on the
Win7 victim VM as a screenful of literal "<ESC>[32m" garbage. Carriage-return
redraw works everywhere back to DOS.
"""

import sys
import time


BAR_WIDTH = 34


def _out(text):
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except Exception:
        pass


def supports_redraw():
    """Redraw in place only for a real console; log files want plain lines."""
    try:
        return sys.stdout.isatty()
    except Exception:
        return False


class Progress:
    """
    Staged progress bar.

        [##########------------------------]  30%  Installing Sysmon
    """

    def __init__(self, steps, width=BAR_WIDTH, stream_redraw=None):
        self.steps = list(steps)
        self.total = len(self.steps)
        self.width = width
        self.index = 0
        self.redraw = supports_redraw() if stream_redraw is None else stream_redraw
        self._last_len = 0
        self._started = time.time()
        self.failed = False

    def render(self, label, pct):
        filled = int(round(self.width * pct / 100.0))
        bar = "#" * filled + "-" * (self.width - filled)
        return "  [{}] {:3d}%  {}".format(bar, int(pct), label)

    def start(self, label):
        pct = 100.0 * self.index / self.total
        line = self.render(label, pct)
        if self.redraw:
            pad = " " * max(0, self._last_len - len(line))
            _out("\r" + line + pad)
            self._last_len = len(line)
        else:
            _out(line + "\n")
            self._last_len = 0

    def done(self, label, detail=""):
        self.index += 1
        pct = 100.0 * self.index / self.total
        line = self.render(label, pct)
        if self.redraw:
            pad = " " * max(0, self._last_len - len(line))
            _out("\r" + line + pad + "\n")
            self._last_len = 0
        else:
            _out(line + "\n")
        if detail:
            _out("        {}\n".format(detail))

    def fail(self, label, error):
        self.failed = True
        if self.redraw and self._last_len:
            _out("\n")
            self._last_len = 0
        _out("\n  FAILED: {}\n".format(label))
        for line in str(error).splitlines():
            _out("        {}\n".format(line))
        _out("\n")

    def note(self, text):
        if self.redraw and self._last_len:
            _out("\n")
            self._last_len = 0
        _out("        {}\n".format(text))

    def elapsed(self):
        return time.time() - self._started


def banner(version):
    _out("\n")
    _out("  ============================================================\n")
    _out("    SysmonStreamer Setup  v{}\n".format(version))
    _out("    Host telemetry agent: Sysmon install + TLS log streaming\n")
    _out("  ============================================================\n\n")


def summary(rows, title="Summary"):
    _out("\n  {}\n".format(title))
    _out("  " + "-" * 58 + "\n")
    for key, value in rows:
        _out("    {:<22}{}\n".format(key + ":", value))
    _out("\n")


def outcome(ok, message, hold=True):
    _out("  " + "=" * 58 + "\n")
    _out("    {}\n".format(message))
    _out("  " + "=" * 58 + "\n\n")
    if hold and supports_redraw():
        try:
            _out("  Press Enter to close...")
            sys.stdin.readline()
        except Exception:
            pass


class Step:
    """One named unit of work in the setup sequence."""

    def __init__(self, label, func, detail=None, optional=False):
        self.label = label
        self.func = func
        self.detail = detail       # callable(result) -> str shown under the bar
        self.optional = optional   # failure warns instead of aborting

    def describe(self, result):
        if not self.detail:
            return ""
        try:
            return self.detail(result)
        except Exception:
            return ""


def run_steps(steps, on_error=None):
    """
    Execute steps in order behind a progress bar.

    Returns (ok, context) where context accumulates each step's return value
    keyed by label. Optional steps that fail warn and continue.
    """
    bar = Progress([s.label for s in steps])
    context = {}
    for step in steps:
        bar.start(step.label)
        try:
            result = step.func(context)
            context[step.label] = result
            bar.done(step.label, step.describe(result))
        except Exception as exc:
            if step.optional:
                bar.done(step.label, "skipped: {}".format(exc))
                continue
            bar.fail(step.label, exc)
            if on_error:
                on_error(step, exc)
            return False, context
    return True, context


# --------------------------------------------------------------------------
# Interactive prompts
# --------------------------------------------------------------------------


def interactive():
    """
    True only when there is a real console to prompt on.

    The boot task runs as SYSTEM with no attached console, so stdin reads
    return EOF immediately -- or worse, block. Every prompt below must be
    guarded by this, or the agent silently fails to start after a reboot.
    """
    try:
        return sys.stdin is not None and sys.stdin.isatty() and sys.stdout.isatty()
    except Exception:
        return False


def prompt_text(question, default=None, validate=None, hint=None):
    """
    Ask for a line of text. Returns `default` immediately when non-interactive.

    validate(value) -> (ok, cleaned_or_error_message)
    """
    if not interactive():
        return default

    if hint:
        _out("  {}\n".format(hint))
    suffix = " [{}]".format(default) if default else ""
    while True:
        try:
            _out("  {}{}: ".format(question, suffix))
            raw = sys.stdin.readline()
        except (KeyboardInterrupt, EOFError):
            _out("\n")
            return default
        if raw == "":            # EOF: console vanished mid-prompt
            _out("\n")
            return default
        value = raw.strip()
        if not value:
            if default is not None:
                return default
            _out("    A value is required.\n")
            continue
        if validate is None:
            return value
        ok, result = validate(value)
        if ok:
            return result
        _out("    {}\n".format(result))


def prompt_choice(question, options, default=None):
    """
    options: list of (key, description). Returns the chosen key.
    """
    if not interactive():
        return default
    _out("\n")
    for key, desc in options:
        _out("    [{}] {}\n".format(key, desc))
    keys = [k.lower() for k, _ in options]
    suffix = " [{}]".format(default) if default else ""
    while True:
        try:
            _out("  {}{}: ".format(question, suffix))
            raw = sys.stdin.readline()
        except (KeyboardInterrupt, EOFError):
            _out("\n")
            return default
        if raw == "":
            _out("\n")
            return default
        value = raw.strip().lower()
        if not value and default:
            return default
        if value in keys:
            return value
        _out("    Choose one of: {}\n".format(", ".join(keys)))


def section(title):
    _out("  {}\n".format(title))
    _out("  " + "-" * 58 + "\n")
