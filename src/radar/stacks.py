"""Where code is right now, or was when something stopped it - for a scan that takes far longer than it should.

Python cannot stop a thread from outside, and RADAR does not try to. The sign-in scan keeps each of its checks to a
time limit itself (SignInHistory.time_limit) and says where a check was when its time ran out; what no limit catches -
a loop in Python, a download that hangs, anything in any plugin - the app's watchdog finds (App.check_stalled) and says
where the scan is, from the stack of its thread. Both name functions, files and lines only: never what a frame holds."""
from __future__ import annotations

import sys
import types
from dataclasses import dataclass
from pathlib import PurePath


@dataclass(frozen=True)
class Frame:
    """One step of a stack: the function, the same with its class ('SignInHistory.query'), the file's name, the file as
    Python knows it, the line, the module."""

    name: str
    qualname: str
    file: str
    path: str
    line: int
    module: str

    def __str__(self) -> str:
        return f"{self.name}, {self.file}:{self.line}"

    @property
    def radar(self) -> bool:
        """RADAR's own code, or a plugin it loaded from the plugins folder (plugin_manager names their modules so)."""
        top = self.module.split(".")[0]
        return top == "radar" or top.startswith("radar_user_plugin_")

    @property
    def library(self) -> bool:
        """Python's own library (threading, contextlib ...): never where a check of RADAR's is."""
        return self.module.split(".")[0] in sys.stdlib_module_names


def _frame(f: types.FrameType, line: int | None = None) -> Frame:
    code = f.f_code
    return Frame(code.co_name, getattr(code, "co_qualname", code.co_name), PurePath(code.co_filename).name,
                 code.co_filename, f.f_lineno if line is None else line, str(f.f_globals.get("__name__") or ""))


def of_thread(thread_id: int) -> list[Frame]:
    """The stack of a running thread, the innermost frame first ([]: the thread is gone)."""
    frame: types.FrameType | None = sys._current_frames().get(thread_id)
    out = []
    while frame is not None:
        out.append(_frame(frame))
        frame = frame.f_back
    return out


def of_exception(exc: BaseException) -> list[Frame]:
    """Where an exception came through: from where it was raised outwards to where it was caught (innermost first)."""
    out = []
    tb = exc.__traceback__
    while tb is not None:
        out.append(_frame(tb.tb_frame, tb.tb_lineno))
        tb = tb.tb_next
    return out[::-1]


def place(frames: list[Frame], count: int = 1) -> str:
    """The innermost ``count`` frames of RADAR's own code: 'session_theft, rules.py:1998 - in _judge, plugin.py:300'
    ('' when there is none)."""
    return " - in ".join(str(f) for f in [f for f in frames if f.radar][:count])


# what a scan is doing, by the files of RADAR's own code on its stack (the first that is there decides)
_DOING = ((("graph.py",), "reading from Microsoft"),
          (("auth.py", "identity.py"), "signing in to Microsoft"),
          (("asnames.py",), "looking up the names of networks"),
          (("rules.py", "indicators.py", "proofkeys.py"), "judging sign-ins"),
          (("history.py",), "working on the sign-in history"),
          (("alerts.py", "store.py", "ties.py"), "storing alerts"))


def doing(frames: list[Frame]) -> str:
    """What the code on a stack is doing, in plain words ('reading from Microsoft', 'judging sign-ins' ...)."""
    files = {f.file for f in frames if f.radar}
    if any(f.radar and f.name == "_judge" for f in frames):  # (the sign-in scan running its checks)
        files.add("rules.py")
    return next((words for names, words in _DOING if files.intersection(names)), "working")


def stack_text(frames: list[Frame]) -> str:
    """The whole stack as Python prints one (the outermost frame first) - functions, files and lines, nothing else."""
    return "\n".join(f'  File "{f.path}", line {f.line}, in {f.name}' for f in reversed(frames))
