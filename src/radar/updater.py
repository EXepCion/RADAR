"""Update now: download a newer release's installer from GitHub, check it, and hand over to it.

Only ever on the user's click (the question RADAR asks first says what happens). The download address is built from
the version number - never taken from a reply - and leads to github.com only; GitHub sends the file itself from its
storage (*.githubusercontent.com), and a redirect anywhere else is refused. The file is kept only when its size and
SHA-256 are the ones GitHub published for that release's installer and the release's SHA256SUMS.txt names the same
checksum. The release files are not code-signed: the check proves that the file is the one GitHub published for that
release, not more. Anything that does not match: the partial file is deleted and nothing is started.

RADAR starts the installer as the very last thing it does, once its main loop has ended (__main__.after_run). The
installer runs silently, waits until RADAR has closed, and starts RADAR again afterwards - also when it fails (see
packaging/radar.iss). A note written before it starts tells the next start how it went; when the installer cannot be
started at all, RADAR starts again by itself and the note says so.

Only the installed program updates itself (the uninstaller lies beside it); the portable copy and a run from source
get the link to the release page instead. No tkinter here: the app calls this on a thread of its own.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from . import __version__, paths, updates

log = logging.getLogger(__name__)

DOWNLOAD_BASE = "https://github.com/EXepCion/RADAR/releases/download"
SUMS_NAME = "SHA256SUMS.txt"
MAX_SIZE = 200 * 1024 * 1024    # bytes: no installer is near this; a reply that claims more is not believed
MAX_SUMS = 64 * 1024            # bytes of SHA256SUMS.txt (a few lines)
MAX_HOPS = 5                    # redirects followed (GitHub needs one)
TIMEOUT = (15, 60)              # seconds: to connect, and between two pieces of the download
DEADLINE = 30 * 60              # seconds for the whole download
CHUNK = 256 * 1024
MARKER = "pending.json"
SETUP_LOG = "update-setup.log"
REDIRECTS = (301, 302, 303, 307, 308)
PLAIN_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")  # a.b, no oddities
UPDATED, NOT_COMPLETED, NOT_STARTED = "updated", "not completed", "not started"
DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)


class UpdateError(Exception):
    """An update that did not happen. ``str()`` is a plain sentence for the user."""


class Cancelled(UpdateError):
    """The download was stopped because RADAR is closing: nothing is kept, and there is nothing to tell."""


def update_dir(create: bool = True) -> Path:
    """Where the installer is downloaded to, with the note about a running update."""
    folder = paths.data_dir() / "updates"
    if create:
        folder.mkdir(parents=True, exist_ok=True)
    return folder


def download_url(version: str, name: str) -> str:
    """The address of a file of the release ``version`` - built here, never taken from what GitHub answered."""
    if not updates.parse_version(version) or str(version).startswith("v"):
        raise UpdateError(f"'{version}' is not a version number; nothing was downloaded.")
    return f"{DOWNLOAD_BASE}/v{version}/{name}"


def allowed(url: str) -> bool:
    """https to github.com, or to GitHub's file storage (*.githubusercontent.com) - nothing else. Strict: an address
    that two parsers could read differently is refused - a backslash, a space or a control character anywhere, a host
    that is not a plain name, a user name, a port spelled oddly - and the host requests would connect to must be the
    one checked here (urlsplit and urllib3 do not end a host at the same characters)."""
    if not isinstance(url, str) or any(ch == "\\" or ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme != "https" or parts.netloc.lower() not in (host, f"{host}:443") or not PLAIN_HOST.fullmatch(host):
        return False
    if not (host == "github.com" or host.endswith(".githubusercontent.com")):
        return False
    return _host_requested(url) == host


def _host_requested(url: str) -> str:
    """The host requests would send ``url`` to, as it prepares the request ("" when it would not)."""
    try:
        import requests
        from urllib3.util import parse_url

        return (parse_url(requests.Request("GET", url).prepare().url).host or "").lower()
    except Exception:  # noqa: BLE001 - an address requests cannot even prepare is not followed
        return ""


def _open(url: str, get: Callable[..., Any]) -> Any:
    """GET ``url`` (streamed); redirects are followed here, one by one, and each must stay with GitHub."""
    headers = {"User-Agent": f"RADAR/{__version__}", "Accept": "application/octet-stream"}
    for _hop in range(MAX_HOPS + 1):
        if not allowed(url):
            raise UpdateError("The download was sent to an address that is not GitHub; nothing was installed.")
        resp = get(url, headers=headers, stream=True, timeout=TIMEOUT, allow_redirects=False)
        if resp.status_code in REDIRECTS:
            location = str(resp.headers.get("Location") or "")
            resp.close()
            url = urljoin(url, location)
            continue
        if resp.status_code != 200:
            resp.close()
            raise UpdateError(f"GitHub answered {resp.status_code} for the download; nothing was installed.")
        return resp
    raise UpdateError("The download was redirected too often; nothing was installed.")


def listed_sha256(text: str, name: str) -> str:
    """The checksum SHA256SUMS.txt gives for ``name`` (lines "<hex>  <file name>"), or ""."""
    for line in text.lstrip("\ufeff").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[1].strip().lstrip("*") == name and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return parts[0].lower()
    return ""


def _read_sums(version: str, get: Callable[..., Any]) -> str:
    resp = _open(download_url(version, SUMS_NAME), get)
    data = b""
    try:
        for chunk in resp.iter_content(4096):
            data += chunk or b""
            if len(data) > MAX_SUMS:
                raise UpdateError("The release's SHA256SUMS.txt is larger than expected; nothing was installed.")
    finally:
        resp.close()
    return data.decode("utf-8", errors="replace")


def _fetch(url: str, part: Path, release: updates.Release, get: Callable[..., Any],
           progress: Callable[[int, int], None] | None) -> None:
    """Stream the installer into ``part``, hashed while it is written; raise unless size and checksum match."""
    total, done, sha = release.setup_size, 0, hashlib.sha256()
    deadline = time.monotonic() + DEADLINE
    resp = _open(url, get)
    try:
        with open(part, "wb") as out:
            for chunk in resp.iter_content(CHUNK):
                if not chunk:
                    continue
                done += len(chunk)
                if done > total:  # (also the cap: total is at most MAX_SIZE)
                    raise UpdateError("The download is larger than the installer GitHub published; "
                                      "nothing was installed.")
                if time.monotonic() > deadline:
                    raise UpdateError("The download took too long; nothing was installed.")
                sha.update(chunk)
                out.write(chunk)
                if progress is not None:
                    progress(done, total)
    finally:
        resp.close()
    if done != total:
        raise UpdateError(f"The download is not complete ({done:,} of {total:,} bytes); nothing was installed.")
    if sha.hexdigest() != release.setup_sha256:
        raise UpdateError("The download did not match the published checksum; nothing was installed.")


def download(release: updates.Release, progress: Callable[[int, int], None] | None = None,
             get: Callable[..., Any] | None = None) -> Path:
    """Download the release's installer into the updates folder and check it. Returns the checked file; raises
    UpdateError (and leaves no partial file) when anything does not match. ``progress(done, total)`` in bytes."""
    if not release.installable:
        raise UpdateError("This release has no installer with a published checksum; nothing was downloaded.")
    if release.setup_size > MAX_SIZE:
        raise UpdateError("The installer is larger than RADAR accepts; nothing was downloaded.")
    if get is None:
        import requests

        get = requests.get
    name = release.setup_name
    folder = update_dir()
    part, final = folder / f"{name}.part", folder / name
    _remove(final)  # a file left from before is not trusted: it is downloaded and checked again
    try:
        listed = listed_sha256(_read_sums(release.version, get), name)
        if not listed:
            raise UpdateError("The installer is not listed in the release's SHA256SUMS.txt; nothing was installed.")
        if listed != release.setup_sha256:
            raise UpdateError("The release's SHA256SUMS.txt does not agree with the checksum GitHub published; "
                              "nothing was installed.")
        _fetch(download_url(release.version, name), part, release, get, progress)
        os.replace(part, final)
    except UpdateError:
        _remove(part)
        raise
    except Exception as exc:  # noqa: BLE001 - no network, a proxy, a full disk: said plainly, nothing kept
        _remove(part)
        log.debug("update download failed", exc_info=True)
        raise UpdateError(f"The download from GitHub failed ({type(exc).__name__}); nothing was installed.") from exc
    return final


def installable() -> bool:
    """Can this program replace itself with an installer? Only the installed one: packaged, with Inno Setup's
    uninstaller beside it. The portable copy and a run from source cannot."""
    if not getattr(sys, "frozen", False):
        return False
    try:
        return (Path(sys.executable).parent / "unins000.exe").is_file()
    except OSError:
        return False


def installer_command(setup: Path, relaunch: Path, autostart: bool, log_dir: Path) -> list[str]:
    """The installer's command line: silent, for this user, closes RADAR and starts ``relaunch`` again afterwards.
    ``autostart`` is what "Start with Windows" is now: an update never switches it on or off."""
    return [str(setup), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/CURRENTUSER", "/NORESTART", "/FORCECLOSEAPPLICATIONS",
            "/UPDATE=1", f"/RELAUNCH={relaunch}", f"/LOG={Path(log_dir) / SETUP_LOG}",
            "/TASKS=autostart" if autostart else "/TASKS="]


def write_marker(from_version: str, to_version: str, installer_started: bool = True) -> Path:
    """The note the next start reads to tell whether the update went through (``installer_started`` False: the
    installer could not even be started)."""
    marker = update_dir() / MARKER
    data: dict[str, Any] = {"from": from_version, "to": to_version,
                            "started": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if not installer_started:
        data["installer_started"] = False
    marker.write_text(json.dumps(data), encoding="utf-8")
    return marker


def start_installer(setup: Path, version: str, autostart: bool, popen: Callable[..., Any] | None = None,
                    relaunch: Path | None = None, current: str = __version__) -> None:
    """Write the note, then start the installer on its own (it outlives RADAR). Called once RADAR has stopped. When
    the installer cannot be started the note says so and UpdateError is raised: the caller starts RADAR again, and
    that start tells it."""
    command = installer_command(setup, Path(relaunch or sys.executable), autostart, paths.log_dir())
    write_marker(current, version)
    try:
        (popen or subprocess.Popen)(command, creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    close_fds=True)
    except Exception as exc:  # noqa: BLE001 - blocked by a policy, file gone: no update
        log.warning("The installer could not be started: %s", exc)
        try:
            write_marker(current, version, installer_started=False)
        except OSError:
            log.warning("The note about the update could not be written", exc_info=True)
        raise UpdateError("The installer could not be started; nothing was installed.") from exc


def take_outcome(current: str = __version__) -> tuple[str, str]:
    """At start: how the last update went - (UPDATED, the version now running), (NOT_COMPLETED, the version it was
    to be), (NOT_STARTED, that version: its installer could not be started) or ("", "") - told once: the note is
    removed. Leftover installers and partial downloads go too. A note that cannot be read is removed and counts as
    nothing: it never stops a start."""
    folder = update_dir(create=False)
    marker, outcome = folder / MARKER, ("", "")
    try:
        if marker.exists():
            data = json.loads(marker.read_text(encoding="utf-8"))
            wanted = str(data.get("to") or "")
            if updates.parse_version(wanted) and not updates.is_newer(wanted, current):
                outcome = (UPDATED, current)
            elif updates.parse_version(wanted):  # still the version from before
                outcome = (NOT_STARTED if data.get("installer_started") is False else NOT_COMPLETED, wanted)
    except Exception as exc:  # noqa: BLE001 - broken, empty, not ours: forgotten
        log.warning("The note about the last update could not be read: %s", exc)
    _remove(marker)
    clean_up()
    return outcome


def clean_up() -> None:
    """Remove downloaded installers and partial downloads (one still running cannot be removed: next time)."""
    folder = update_dir(create=False)
    if not folder.is_dir():
        return
    for path in list(folder.glob("RADAR-*-setup.exe")) + list(folder.glob("*.part")):
        _remove(path)


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.debug("%s could not be removed: %s", path.name, exc)
