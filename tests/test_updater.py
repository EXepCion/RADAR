"""Update now: the installer is downloaded from GitHub only, checked against the published checksum, and handed
over - or nothing is installed and RADAR keeps running."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from radar import paths, startup, updater, updates
from radar.updates import Release

BODY = bytes(range(256)) * 40                     # the "installer": 10 240 bytes
SHA = hashlib.sha256(BODY).hexdigest()
NAME = "RADAR-9.2.0-setup.exe"
SETUP_URL = f"https://github.com/EXepCion/RADAR/releases/download/v9.2.0/{NAME}"
SUMS_URL = "https://github.com/EXepCion/RADAR/releases/download/v9.2.0/SHA256SUMS.txt"
STORAGE = "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc?sp=r&sig=x%3D"
SUMS = f"{'cd' * 32}  RADAR-9.2.0-portable.zip\r\n{SHA}  {NAME}\r\n"


def release(**kw):
    values = dict(version="9.2.0", url="https://github.com/EXepCion/RADAR/releases/tag/v9.2.0",
                  setup_name=NAME, setup_size=len(BODY), setup_sha256=SHA)
    values.update(kw)
    return Release(**values)


class Resp:
    def __init__(self, status=200, body=b"", location=None, broken=False):
        self.status_code, self.body, self.broken, self.closed = status, body, broken, False
        self.headers = {"Location": location} if location else {}

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self.body), 1000):
            yield self.body[i:i + 1000]
        if self.broken:
            import requests
            raise requests.exceptions.ConnectionError("connection reset")

    def close(self):
        self.closed = True


class GitHub:
    """A stand-in for requests.get: the release's two files behind a redirect to GitHub's storage, as GitHub does."""

    def __init__(self, body=BODY, sums=SUMS, **routes):
        self.seen, self.calls = [], []
        self.routes = {SETUP_URL: Resp(302, location=STORAGE + "&file=setup"),
                       STORAGE + "&file=setup": Resp(200, body),
                       SUMS_URL: Resp(302, location=STORAGE + "&file=sums"),
                       STORAGE + "&file=sums": Resp(200, sums.encode("ascii"))}
        self.routes.update(routes)

    def __call__(self, url, headers=None, stream=None, timeout=None, allow_redirects=True):
        self.seen.append(url)
        self.calls.append(dict(stream=stream, timeout=timeout, allow_redirects=allow_redirects,
                               agent=headers["User-Agent"]))
        resp = self.routes.get(url)
        return resp if resp is not None else Resp(404)


def folder():
    return paths.data_dir() / "updates"


def leftovers():
    return sorted(p.name for p in folder().iterdir()) if folder().exists() else []


# ------------------------------------------------------------------ download
def test_the_address_is_built_from_the_version_and_never_taken_from_the_reply():
    assert updater.download_url("9.2.0", NAME) == SETUP_URL
    assert updater.download_url("9.2.0", "SHA256SUMS.txt") == SUMS_URL
    for bad in ("9.2.0/../../evil", "latest", "1.0.0-beta", ""):
        with pytest.raises(updater.UpdateError):
            updater.download_url(bad, NAME)
    github = GitHub()
    updater.download(release(url="https://example.com/evil.exe"), get=github)   # the release page's link plays no part
    assert not any("example.com" in url for url in github.seen)


def test_a_good_download_follows_the_redirect_to_github_storage_and_keeps_the_file():
    github, progress = GitHub(), []
    path = updater.download(release(), progress=lambda done, total: progress.append((done, total)), get=github)
    assert path == folder() / NAME and path.read_bytes() == BODY
    assert leftovers() == [NAME]                                   # no .part left behind
    assert github.seen == [SUMS_URL, STORAGE + "&file=sums", SETUP_URL, STORAGE + "&file=setup"]
    assert all(c["allow_redirects"] is False and c["stream"] is True and c["timeout"] for c in github.calls)
    assert all(c["agent"].startswith("RADAR/") for c in github.calls)
    assert progress[-1] == (len(BODY), len(BODY)) and [d for d, _t in progress] == sorted(d for d, _t in progress)
    assert all(r.closed for r in github.routes.values() if r.status_code in (200, 302))


@pytest.mark.parametrize("target", [
    "http://release-assets.githubusercontent.com/x",                  # not https
    "https://example.com/RADAR-9.2.0-setup.exe",                      # another host
    "https://evil-githubusercontent.com/x",                           # (only *.githubusercontent.com)
    "https://githubusercontent.com.example.net/x",
    "https://github.com.example.net/x",
    "https://github.com:8443/x",                                      # another port
    "https://user:secret@github.com/x",                               # credentials in the address
    "ftp://github.com/x",
    "https://evil.example\\.githubusercontent.com/x",                 # (requests would ask evil.example)
    "//evil.example/x",                                               # relative to the scheme only: another host
])
def test_a_redirect_away_from_github_is_refused(target):
    github = GitHub(**{SUMS_URL: Resp(302, location=target)})
    with pytest.raises(updater.UpdateError, match="not GitHub"):
        updater.download(release(), get=github)
    assert target not in github.seen and not any("evil" in url for url in github.seen) and leftovers() == []


def test_a_relative_redirect_on_github_storage_stays_there():
    hop = "https://release-assets.githubusercontent.com/github-production-release-asset/1/sums?sp=r"
    github = GitHub(**{STORAGE + "&file=sums": Resp(302, location="/github-production-release-asset/1/sums?sp=r"),
                       hop: Resp(200, SUMS.encode())})
    assert updater.download(release(), get=github).read_bytes() == BODY
    assert github.seen[:3] == [SUMS_URL, STORAGE + "&file=sums", hop]


def test_a_relative_redirect_on_github_stays_on_github():
    github = GitHub(**{SUMS_URL: Resp(302, location="/EXepCion/RADAR/sums-here"),
                       "https://github.com/EXepCion/RADAR/sums-here": Resp(200, SUMS.encode())})
    assert updater.download(release(), get=github).read_bytes() == BODY
    assert github.seen[1] == "https://github.com/EXepCion/RADAR/sums-here"


@pytest.mark.parametrize("url", [
    SETUP_URL,
    STORAGE,                                                          # where GitHub keeps the files
    "https://release-assets.githubusercontent.com/x",
    "https://objects.githubusercontent.com/github-production-release-asset-2e65be/1/x?X-Amz-Signature=ab%3D",
    "https://github.com:443/x",
    "https://GitHub.com/x",                                           # (a host name in any case is the same host)
    "https://RELEASE-ASSETS.githubusercontent.com/x",
])
def test_github_and_its_storage_are_allowed(url):
    assert updater.allowed(url)


@pytest.mark.parametrize("url", [
    "https://evil.example\\.githubusercontent.com/x",                 # urlsplit: a storage host; requests: evil.example
    "https://evil.example\\@github.com/x",
    "https://github.com\\@evil.example/x",
    "https://github.com@evil.example/x",                              # the part before @ is a user name
    "https://evil.example@github.com/x",                              # ... and none is ever sent
    "https://evil.example%40github.com/x",                            # encoded: not a plain host name
    "https://evil.example%2egithubusercontent.com/x",
    "https://evil.example%5c.githubusercontent.com/x",
    "https://evil.example%2fx.githubusercontent.com/x",
    "https://github.com./x",                                          # a trailing dot: not exactly the host
    "https://release-assets.githubusercontent.com./x",
    "https://.githubusercontent.com/x",
    "https://evil.example .githubusercontent.com/x",                  # spaces and control characters: never
    "https://evil.example\t.githubusercontent.com/x",                 # (urlsplit drops the tab - requests does not)
    "https://evil.example\n.githubusercontent.com/x",
    "https://github.com/x\r\nHost: evil.example",
    "https://github.com/x\x00",
    " https://github.com/x",
    "https://evil.example#.githubusercontent.com/x",
    "https://evil.example?.githubusercontent.com/x",
    "https://evil.example/.githubusercontent.com/x",
    "https://xn--github-.com/x",
    "https://gíthub.com/x",                                           # not a plain DNS name
    "https://[::1]/x",
    "https://github.com:0443/x",
    "https:github.com/x",
    "https:///github.com/x",
    "",
])
def test_an_address_two_parsers_could_read_differently_is_refused(url):
    assert not updater.allowed(url)


def test_endless_redirects_are_given_up():
    github = GitHub(**{SETUP_URL: Resp(302, location=SETUP_URL)})
    with pytest.raises(updater.UpdateError, match="redirected too often"):
        updater.download(release(), get=github)
    assert github.seen.count(SETUP_URL) == updater.MAX_HOPS + 1 and leftovers() == []


@pytest.mark.parametrize("case, routes, words", [
    ("shorter than published", {STORAGE + "&file=setup": Resp(200, BODY[:-10])}, "not complete"),
    ("longer than published", {STORAGE + "&file=setup": Resp(200, BODY + b"x")}, "larger than"),
    ("other content", {STORAGE + "&file=setup": Resp(200, bytes(reversed(BODY)))},
     "did not match the published checksum"),
    ("broken connection", {STORAGE + "&file=setup": Resp(200, BODY[:5000], broken=True)},
     "download from GitHub failed"),
    ("not found", {STORAGE + "&file=setup": Resp(404)}, "GitHub answered 404"),
    ("sums disagree", {STORAGE + "&file=sums": Resp(200, f"{'ef' * 32}  {NAME}\n".encode())}, "does not agree"),
    ("not in the sums", {STORAGE + "&file=sums": Resp(200, f"{SHA}  RADAR-9.2.0-portable.zip\n".encode())},
     "not listed"),
    ("sums missing", {STORAGE + "&file=sums": Resp(404)}, "GitHub answered 404"),
])
def test_a_download_that_does_not_match_leaves_nothing_behind(case, routes, words):
    with pytest.raises(updater.UpdateError) as caught:
        updater.download(release(), get=GitHub(**routes))
    message = str(caught.value)
    assert words in message and "nothing was installed" in message, case
    assert leftovers() == []                                       # no partial file, no installer, no note to start one


def test_the_partial_file_is_removed_when_the_connection_breaks(monkeypatch):
    seen_parts = []
    real_open = open

    def watching_open(path, *a, **k):
        if str(path).endswith(".part"):
            seen_parts.append(Path(path))
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", watching_open)
    with pytest.raises(updater.UpdateError):
        updater.download(release(), get=GitHub(**{STORAGE + "&file=setup": Resp(200, BODY[:5000], broken=True)}))
    assert seen_parts and not seen_parts[0].exists() and leftovers() == []


def test_an_installer_over_the_cap_is_not_downloaded(monkeypatch):
    monkeypatch.setattr(updater, "MAX_SIZE", len(BODY) - 1)
    github = GitHub()
    with pytest.raises(updater.UpdateError, match="larger than RADAR accepts"):
        updater.download(release(), get=github)
    assert github.seen == [] and leftovers() == []


def test_the_cap_is_200_mb():
    assert updater.MAX_SIZE == 200 * 1024 * 1024


def test_a_release_without_a_checkable_installer_is_not_downloaded():
    github = GitHub()
    with pytest.raises(updater.UpdateError):
        updater.download(Release("9.2.0", updates.RELEASES_PAGE), get=github)
    assert github.seen == []


def test_an_older_download_of_the_same_file_is_not_trusted():
    folder().mkdir(parents=True, exist_ok=True)
    (folder() / NAME).write_bytes(b"left from before")
    with pytest.raises(updater.UpdateError):
        updater.download(release(), get=GitHub(**{STORAGE + "&file=setup": Resp(404)}))
    assert leftovers() == []


# ------------------------------------------------------------- hand-over
def test_the_installer_command_line(tmp_path):
    setup, exe, logs = tmp_path / NAME, tmp_path / "Programs" / "RADAR" / "RADAR.exe", tmp_path / "logs"
    common = [str(setup), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/CURRENTUSER", "/NORESTART", "/FORCECLOSEAPPLICATIONS",
              "/UPDATE=1", f"/RELAUNCH={exe}", f"/LOG={logs / 'update-setup.log'}"]
    assert updater.installer_command(setup, exe, True, logs) == common + ["/TASKS=autostart"]
    assert updater.installer_command(setup, exe, False, logs) == common + ["/TASKS="]


def installed_at(tmp_path, monkeypatch, uninstaller=True):
    program = tmp_path / "Programs" / "RADAR"
    program.mkdir(parents=True)
    (program / "RADAR.exe").write_bytes(b"")
    if uninstaller:
        (program / "unins000.exe").write_bytes(b"")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(program / "RADAR.exe"))
    return program / "RADAR.exe"


def test_only_the_installed_program_can_update_itself(tmp_path, monkeypatch):
    assert not updater.installable()                               # run from source (these tests)
    installed_at(tmp_path / "portable", monkeypatch, uninstaller=False)
    assert not updater.installable()                               # the portable zip: no uninstaller beside it
    installed_at(tmp_path / "installed", monkeypatch)
    assert updater.installable()


def test_the_installer_is_started_detached_after_the_note_is_written(tmp_path, monkeypatch):
    exe = installed_at(tmp_path, monkeypatch)
    setup = tmp_path / NAME
    setup.write_bytes(BODY)
    started = []

    def popen(command, **kw):
        started.append((command, kw, json.loads((folder() / "pending.json").read_text(encoding="utf-8"))))
        return SimpleNamespace(pid=1)

    updater.start_installer(setup, "9.2.0", autostart=False, popen=popen, current="9.1.0")
    (command, kw, note), = started
    assert command == updater.installer_command(setup, exe, False, paths.log_dir())
    assert kw["creationflags"] == 0x00000008 | 0x00000200          # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    assert kw["stdin"] == kw["stdout"] == kw["stderr"] == subprocess.DEVNULL and kw["close_fds"] is True
    assert note["from"] == "9.1.0" and note["to"] == "9.2.0" and note["started"]


def test_an_installer_that_cannot_be_started_leaves_a_note_that_says_so(tmp_path, monkeypatch):
    """It is started once RADAR has stopped: the note is for the RADAR that starts instead."""
    installed_at(tmp_path, monkeypatch)

    def popen(command, **kw):
        raise OSError("blocked")

    with pytest.raises(updater.UpdateError, match="could not be started"):
        updater.start_installer(tmp_path / NAME, "9.2.0", autostart=True, popen=popen, current="9.1.0")
    note = json.loads((folder() / "pending.json").read_text(encoding="utf-8"))
    assert note["from"] == "9.1.0" and note["to"] == "9.2.0" and note["installer_started"] is False
    assert updater.take_outcome(current="9.1.0") == (updater.NOT_STARTED, "9.2.0")
    assert updater.take_outcome(current="9.1.0") == ("", "")                    # told once


# ------------------------------------------------------------- next start
def test_the_next_start_tells_how_the_update_went_once_and_cleans_up():
    updater.write_marker("9.1.0", "9.2.0")
    (folder() / NAME).write_bytes(BODY)
    (folder() / "RADAR-9.0.0-setup.exe.part").write_bytes(b"half")
    (folder() / "notes.txt").write_text("not ours")
    assert updater.take_outcome(current="9.2.0") == (updater.UPDATED, "9.2.0")
    assert leftovers() == ["notes.txt"]                            # installers and partial files gone, nothing else
    assert updater.take_outcome(current="9.2.0") == ("", "")        # told once
    updater.write_marker("9.1.0", "9.2.0")
    assert updater.take_outcome(current="9.1.0") == (updater.NOT_COMPLETED, "9.2.0")
    assert updater.take_outcome(current="9.1.0") == ("", "")


def test_a_broken_note_does_not_stop_the_start():
    folder().mkdir(parents=True, exist_ok=True)
    for broken in ("{not json", "[1, 2]", '{"to": "latest"}', ""):
        (folder() / "pending.json").write_text(broken, encoding="utf-8")
        assert updater.take_outcome(current="9.2.0") == ("", "")
        assert not (folder() / "pending.json").exists()
    assert updater.take_outcome(current="9.2.0") == ("", "")        # no folder content at all: nothing


# ------------------------------------------------------------------- the app
@pytest.fixture
def app(monkeypatch):
    from radar.app import App

    a = App()
    a.ui_call = lambda fn, *args: fn(*args)
    a.jobs, a.shown, a.told, a.quits, a.pages = [], [], [], [], []
    a._background = lambda fn, *args, name="": a.jobs.append((fn, args))
    a.show_main = lambda page=None, sub=None: a.shown.append((page, sub))
    a.open_update_page = lambda: a.pages.append(1)
    a.tray = SimpleNamespace(notify=lambda message, title="RADAR", on_click=None: a.told.append((message, on_click)),
                             refresh=lambda: None)
    a.quit = lambda: a.quits.append(1)
    yield a
    a.store.close()


@pytest.fixture
def installed(app, tmp_path, monkeypatch):
    exe = installed_at(tmp_path, monkeypatch)
    monkeypatch.setattr(startup, "is_enabled", lambda: True)
    app.updates.available = release()
    app.started = []                                               # (nothing is ever started by a test)
    monkeypatch.setattr(subprocess, "Popen", lambda command, **kw: app.started.append(command))
    return exe


def run_jobs(app):
    while app.jobs:
        fn, args = app.jobs.pop(0)
        fn(*args)


def downloaded(app=None):
    """A stand-in for updater.download: the checked file is there (and, with ``app``, Exit is chosen meanwhile)."""
    def download(r, progress=None, **k):
        folder().mkdir(parents=True, exist_ok=True)
        (folder() / NAME).write_bytes(BODY)
        if progress is not None:
            progress(len(BODY) // 2, len(BODY))
            progress(len(BODY), len(BODY))
        if app is not None:
            app.stop_event.set()
        return folder() / NAME
    return download


def test_update_now_downloads_closes_and_hands_over_only_once_radar_has_stopped(app, installed, monkeypatch):
    """The installer waits a minute for RADAR to be gone - and RADAR's main loop does not end while a question is
    open. So the worker starts nothing: it leaves the checked file for the end of main(), which starts the
    installer once the loop has ended."""
    from radar.__main__ import after_run

    statuses = []
    monkeypatch.setattr(updater, "download", downloaded())
    real = app._set_update_status
    app._set_update_status = lambda text: (statuses.append(text), real(text))
    assert app.start_update(release()) is True
    assert app.shown == [("settings", "appearance")]               # the progress is in view
    run_jobs(app)
    assert statuses == ["Downloading 0 %", "Downloading 50 %", "Checking the download",
                        "Installing - RADAR closes and starts again"]
    assert app.quits == [1] and app.pending_install == (folder() / NAME, "9.2.0")
    assert app.started == [] and not (folder() / "pending.json").exists()   # nothing yet: RADAR is still running
    after_run(app)                                                 # (main(), once app.run() has returned)
    (command,) = app.started
    assert command[0] == str(folder() / NAME) and command[-1] == "/TASKS=autostart" and "/UPDATE=1" in command
    note = json.loads((folder() / "pending.json").read_text(encoding="utf-8"))
    assert note["to"] == "9.2.0" and note["from"] == updates.__version__


def test_the_hand_over_keeps_start_with_windows_as_it_is(tmp_path, monkeypatch):
    from radar.__main__ import after_run

    exe = installed_at(tmp_path, monkeypatch)
    started = []
    for enabled in (True, False):
        monkeypatch.setattr(startup, "is_enabled", lambda: enabled)
        after_run(SimpleNamespace(restart_requested=False, pending_install=(folder() / NAME, "9.2.0")),
                  popen=lambda command, **kw: started.append((command, kw)))
    assert [command[-1] for command, _kw in started] == ["/TASKS=autostart", "/TASKS="]
    assert all(command == updater.installer_command(folder() / NAME, exe, command[-1] == "/TASKS=autostart",
                                                    paths.log_dir()) for command, _kw in started)
    assert all(kw["creationflags"] == 0x00000008 | 0x00000200 for _command, kw in started)   # it outlives RADAR


def test_an_installer_that_cannot_be_started_after_the_end_starts_radar_again_which_says_so(app, tmp_path,
                                                                                             monkeypatch):
    from radar.__main__ import after_run

    installed_at(tmp_path, monkeypatch)
    monkeypatch.setattr(startup, "is_enabled", lambda: True)
    started = []

    def popen(command, **kw):
        if command[0] == str(folder() / NAME):
            raise OSError("blocked by policy")
        started.append(command)

    after_run(SimpleNamespace(restart_requested=False, pending_install=(folder() / NAME, "99.0.0")), popen=popen)
    assert started == [[sys.executable, "--restarted"]]             # RADAR again (it had already stopped)
    app.tell_update_outcome()                                      # ... and the new start says what happened
    message, on_click = app.told[-1]
    assert message.startswith("The update to RADAR 99.0.0 did not happen: the installer could not be started.")
    assert "update-setup.log" not in message and on_click == app.open_update_page and len(message) <= 255
    app.tell_update_outcome()
    assert len(app.told) == 1                                      # told once


def test_after_a_fresh_start_radar_starts_again_as_before(monkeypatch):
    from radar.__main__ import after_run

    started = []
    after_run(SimpleNamespace(restart_requested=True, pending_install=None),
              popen=lambda command, **kw: started.append(command))
    after_run(SimpleNamespace(restart_requested=False, pending_install=None),
              popen=lambda command, **kw: started.append(command))  # a plain Exit: nothing
    assert started == [[sys.executable, "-m", "radar", "--restarted"]]   # (run from source)


def test_exit_during_the_download_stops_it_and_installs_nothing(app, installed, monkeypatch):
    class Stopping(Resp):
        """The installer's bytes; Exit is chosen in the tray menu after the third piece."""
        given = 0

        def iter_content(self, chunk_size=1):
            for piece in super().iter_content(chunk_size):
                self.given += 1
                if self.given == 3:
                    app.stop_event.set()
                yield piece

    body = Stopping(200, BODY)
    github = GitHub(**{STORAGE + "&file=setup": body})
    real = updater.download
    monkeypatch.setattr(updater, "download", lambda r, progress=None, **k: real(r, progress=progress, get=github))
    app.start_update(release())
    run_jobs(app)
    assert body.given == 3 and body.closed                         # not one piece more is read
    assert app.pending_install is None and app.started == [] and app.quits == [] and app.told == []
    assert leftovers() == [] and app.update_status == ""           # the partial file is gone; nothing to tell


def test_exit_just_as_the_download_is_done_installs_nothing(app, installed, monkeypatch):
    monkeypatch.setattr(updater, "download", downloaded(app))
    app.start_update(release())
    run_jobs(app)
    assert app.pending_install is None and app.started == [] and app.quits == [] and app.told == []
    assert leftovers() == []                                       # the checked file is not kept either


def test_a_second_update_while_one_runs_does_nothing(app, installed):
    assert app.start_update(release()) is True
    assert app.start_update(release()) is False
    assert len(app.jobs) == 1 and app.shown == [("settings", "appearance")]


def test_a_failed_download_is_told_and_can_be_tried_again(app, installed, monkeypatch):
    def fail(r, progress=None, **k):
        raise updater.UpdateError("The download did not match the published checksum; nothing was installed.")

    monkeypatch.setattr(updater, "download", fail)
    app.start_update(release())
    run_jobs(app)
    assert app.told[-1][0] == "The download did not match the published checksum; nothing was installed."
    assert app.quits == [] and app.update_status == "" and app.update_ready() and app.pending_install is None


# ------------------------------------------------------------- the question
@pytest.fixture
def asking(app, installed, monkeypatch):
    """The question is a stand-in: it notes what it named and answers with ``app.answer()``. It opens after the
    turn of the UI queue that asked for it (``app.later``)."""
    from radar.ui import confirm

    app.later, app.asked = [], []
    app.root = SimpleNamespace(after=lambda ms, fn: app.later.append(fn))
    app.answer = lambda: True

    def ask(root, parent, heading, lines, question, yes, no):
        app.asked.append((heading, yes, no))
        return app.answer()

    monkeypatch.setattr(confirm, "ask", ask)
    return app


def answer(app):
    while app.later:
        app.later.pop(0)()


def test_later_starts_nothing(asking):
    asking.answer = lambda: False
    asking._ask_update()
    answer(asking)
    assert asking.asked == [("Update RADAR to 9.2.0?", "Update now", "Later")]
    assert asking.jobs == [] and asking.told == [] and not asking._asking_update


def test_update_now_installs_the_release_the_question_named(asking):
    asking._ask_update()
    answer(asking)
    assert asking.jobs == [(asking._run_update, (release(),))] and asking.shown == [("settings", "appearance")]


@pytest.mark.parametrize("found", [Release("9.3.0", "https://github.com/EXepCion/RADAR/releases/tag/v9.3.0",
                                           "RADAR-9.3.0-setup.exe", 5, "cd" * 32), None])
def test_a_check_while_the_question_is_open_does_not_change_what_is_installed(asking, found):
    def meanwhile():
        asking.updates.available = found                           # the daily check found another one, or none
        return True

    asking.answer = meanwhile
    asking._ask_update()
    answer(asking)
    assert asking.jobs == [(asking._run_update, (release(),))]     # the one the question named


def test_a_release_that_can_no_longer_be_installed_when_the_answer_comes_is_said(asking, monkeypatch):
    def meanwhile():
        monkeypatch.setattr(updater, "installable", lambda: False)  # (the program was removed meanwhile)
        return True

    asking.answer = meanwhile
    asking._ask_update()
    answer(asking)
    message, on_click = asking.told[-1]
    assert asking.jobs == [] and message.startswith("RADAR 9.2.0 can no longer be installed from here")
    assert on_click == asking.open_update_page


def test_a_question_that_fails_can_be_asked_again(asking):
    def broken():
        raise RuntimeError("the window could not be built")

    asking.answer = broken
    asking._ask_update()
    with pytest.raises(RuntimeError):
        answer(asking)
    assert not asking._asking_update and asking.jobs == []
    asking.answer = lambda: True
    asking._ask_update()
    answer(asking)
    assert len(asking.asked) == 2 and len(asking.jobs) == 1


def test_asked_twice_one_question(asking):
    asking._ask_update()
    asking._ask_update()                                           # (a second click before the first question shows)
    answer(asking)
    asking._ask_update()                                           # ... and while the update runs: its progress
    assert len(asking.asked) == 1 and len(asking.jobs) == 1 and asking.later == []
    assert asking.shown == [("settings", "appearance"), ("settings", "appearance")]


def test_without_an_installable_release_the_click_opens_the_release_page(app, tmp_path, monkeypatch):
    app.updates.available = release()
    app._ask_update()                                              # run from source: no Update now
    assert app.pages == [1] and app.jobs == []
    installed_at(tmp_path, monkeypatch)
    app.updates.available = Release("9.2.0", updates.RELEASES_PAGE)  # a release without a checkable installer
    app._ask_update()
    assert app.pages == [1, 1] and not app.update_ready()


def test_the_notification_offers_the_update_when_it_can_be_installed(app, installed):
    app.updates._fetch = lambda: release()
    app.updates._next = 0
    app.check_for_update()
    message, on_click = app.told[-1]
    assert message.endswith("Click here to update.") and on_click == app.offer_update
    app.check_for_update(by_hand=True)                             # asked by hand: said again, the same way
    assert app.told[-1][0].endswith("Click here to update.") and app.told[-1][1] == app.offer_update


def test_the_start_after_an_update_tells_how_it_went(app):
    updater.write_marker("1.0.0", updates.__version__)
    app.tell_update_outcome()
    assert app.told[-1][0] == f"RADAR was updated to {updates.__version__}."
    updater.write_marker(updates.__version__, "99.0.0")
    app.tell_update_outcome()
    message = app.told[-1][0]
    assert message.startswith("The update to RADAR 99.0.0 did not complete") and "update-setup.log" in message
    assert len(message) <= 255                                     # (what a Windows notification holds)
    app.tell_update_outcome()                                      # nothing more to tell
    assert len(app.told) == 2


# ------------------------------------------------------------------- closing
def test_quit_from_another_thread_always_ends_the_main_loop():
    """Exit in the tray menu and Update now call quit() on threads of their own while the Tk thread runs _pump.
    However the two meet, the main loop is told to end: a RADAR without its tray icon must never stay behind (it
    would keep its mutex - and the installer waits for that a minute only)."""
    import queue
    import threading

    from radar.app import App

    a = App()
    try:
        ended, seen = [], []
        a.root = SimpleNamespace(quit=lambda: ended.append(1), after=lambda ms, fn: None)
        a.tray = None

        # quit() queues the end of the loop before it says that RADAR stops: a _pump that sees the one sees the other
        class Stop(threading.Event):
            def set(self):
                seen.append([fn for fn, _args in list(a._ui_queue.queue)])
                super().set()

        a.stop_event = Stop()
        a.scheduler = SimpleNamespace(wake=a._pump)                # (a _pump run right after "RADAR stops")
        a.quit()
        assert seen == [[a.root.quit]] and ended and a._ui_queue.empty()

        # a _pump that has just found the queue empty when quit() runs on the other thread ends the loop all the same
        ended.clear()
        a.stop_event = threading.Event()
        a.scheduler = SimpleNamespace(wake=lambda: None)

        class Meanwhile(queue.Queue):
            def get_nowait(self):
                try:
                    return super().get_nowait()
                except queue.Empty:
                    if not a.stop_event.is_set():
                        a.quit()                                   # the other thread, right now
                    raise

        a._ui_queue = Meanwhile()
        a._pump()
        assert ended and a._ui_queue.empty()
    finally:
        a.store.close()
