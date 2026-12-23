"""JSON configuration with defaults, atomic saves and reload-on-change."""
from __future__ import annotations

import copy
import decimal
import json
import logging
import math
import os
import threading
import time
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

# Public client id of Microsoft's Azure CLI: the "quick start" sign-in identity (see radar.identity). It may read
# the sign-in and audit logs in most tenants without an app registration - at the price of RADAR appearing as
# "Microsoft Azure CLI". Not the default: a new installation asks how to sign in.
AZURE_CLI_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

CORE_DEFAULTS: dict[str, Any] = {
    "auth": {
        "client_id": "",  # empty = not chosen yet: RADAR asks on first start (Settings > Account > Sign-in identity)
        "authority": "https://login.microsoftonline.com/organizations",
        "scopes": ["https://graph.microsoft.com/.default"],
        "use_broker": True,
        "account": "",
    },
    "general": {
        "paused": False,
        "tick_seconds": 30,
        "startup_delay_seconds": 20,
        # a scan that runs longer than this is said - in the log and as a reminder, with where it is (0: never)
        "scan_warn_minutes": 30,
        # requests to Microsoft's sign-in and audit logs within any 10 seconds, at most, from all of RADAR together
        # (Microsoft allows 5 for each application and tenant; 0: no pace)
        "log_requests_per_10_seconds": 4,
        "notify_min_severity": "low",
        "play_sound": True,
        "respect_system_mute": True,
        "flash_window": True,
        "default_snooze": "15 minutes",
        "dark_mode": False,      # tray > Settings > Appearance > Dark mode
        "animations": True,      # tray > Settings > Appearance > Animations (fades, risk bar, reminder glide-in)
        "alert_retention_days": 90,
        "auto_close_low_days": 7,   # Low alerts that were seen and did not change for this long close themselves (0: never)
        "rules_settled_for": "",    # the version whose rules the open reminders were last judged with (after an update)
        "times_zoned": False,       # the alerts stored before times named their zone were brought up to date
        "defaults_moved": {},       # the changed defaults this file was brought to: {setting: new default} (MOVED_DEFAULTS)
        "report_seen": "",          # the figures of the MFA exposure report when RADAR > Reports was last opened
        "open_main_at_start": False,  # open the main window when RADAR starts (off: only the tray icon)
        "check_for_updates": True,   # once a day: is there a newer release on GitHub? (tells; downloads only on Update now)
        "update_notified": "",       # the version the notification was last shown for
        "remind_disk_not_encrypted": True,  # a reminder when the disk RADAR keeps its data on is not encrypted (radar.disk)
        "allowed_user_plugins": [],  # files in the plugins folder that may be loaded (tray menu > Plugins asks)
        "data_tenant": "",           # the tenant the stored data belongs to (radar.tenant); set at the first sign-in
        "start_fresh_for": "",       # set by 'Start fresh for this tenant': carried out at the next start
        "start_fresh_archive": "",
    },
    "plugins": {},
}


class Tiny(float):
    """A number in the settings file too close to 0 for a float: json reads 1e-400 as 0.0. Whatever calculates with
    it gets 0.0, as it always did; count_or_off takes it for what was written - a fraction, never the 0 that switches
    something off. It is written back as it was written (_dumps), and said so in the log (repr)."""

    written: str

    def __new__(cls, written: str) -> "Tiny":
        self = super().__new__(cls, float(written))
        self.written = written
        return self

    def __repr__(self) -> str:
        return self.written

    def __copy__(self) -> "Tiny":
        return self

    def __deepcopy__(self, memo: dict) -> "Tiny":
        return self

    def __reduce__(self) -> tuple:
        return Tiny, (self.written,)


def _parse_float(text: str) -> float:
    """A number with a fraction or an exponent in the settings file, as json reads it - a Tiny when it is too close
    to 0 for a float and is no 0 (1e-400)."""
    number = float(text)
    if number == 0 and any(ch in "123456789" for ch in text.lower().partition("e")[0]):
        return Tiny(text)
    return number


def _dumps(data: Any) -> str:
    """The settings as the file has them - a Tiny as it was written (json would write 0.0: the next start would take
    it for 0)."""
    written: list[str] = []

    def swap(node: Any) -> Any:
        if isinstance(node, Tiny):
            written.append(node.written)
            return f"\0tiny{len(written) - 1}\0"
        if isinstance(node, dict):
            return {key: swap(value) for key, value in node.items()}
        if isinstance(node, list):
            return [swap(value) for value in node]
        return node

    text = json.dumps(swap(data), indent=2, ensure_ascii=False)
    for n, number in enumerate(written):
        text = text.replace(json.dumps(f"\0tiny{n}\0"), number)
    return text


def count_or_off(value: Any) -> int | None:
    """What a setting that counts something, and is switched off by 0, says: the whole number it is (0 or more - also
    written as text, "6"), else None. A fraction, a number below 0, true or false, or anything else says neither: it
    must not switch anything off by the way (int(0.5) and max(0, -3) would - only 0 says off) - nor does a fraction
    too close to 0 for a float (1e-400, in the settings file - a Tiny - or as text). Nor does a whole number too large
    for a float (json reads one of 309 digits or more as such): it is anything else, never an error."""
    if isinstance(value, (bool, Tiny)):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not number.is_integer() or number < 0:   # (nor inf or nan: neither is a whole number)
        return None
    if number == 0 and isinstance(value, str) and _no_zero(value):
        return None
    return int(number)


def _no_zero(text: str) -> bool:
    """Is ``text`` a number other than 0 that a float takes for 0 ("1e-400")?"""
    try:
        return decimal.Decimal(text.strip()) != 0
    except (decimal.InvalidOperation, ValueError):
        return False


def shown(value: Any, most: int = 80) -> str:
    """``value`` as a log line says it: its repr - with true, false, null, NaN and Infinity written as the settings
    file has them - cut short, to ``most`` characters at most, when it is longer - and never an error. Python refuses
    the repr of a whole number of more than 4300 digits: such a number is told by its size."""
    try:
        text = _written(value)
    except Exception:  # noqa: BLE001 - whatever it was: it is told by its kind
        if isinstance(value, int):
            return f"a whole number of about {int(abs(value).bit_length() * 0.30103) + 1:,} digits"
        return f"a {type(value).__name__} that cannot be shown"
    return text if len(text) <= most else f"{text[:most - 30]}... ({len(text):,} characters)"


def _written(value: Any) -> str:
    """repr(value), but true, false and null, NaN and Infinity as JSON (the settings file) writes them - also inside a
    list or a section."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and not isinstance(value, Tiny) and not math.isfinite(value):
        return "NaN" if math.isnan(value) else "Infinity" if value > 0 else "-Infinity"
    if isinstance(value, list):
        return "[" + ", ".join(_written(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_written(k)}: {_written(v)}" for k, v in value.items()) + "}"
    return repr(value)


# settings whose value must be of a kind (what tells it - None: not of it -, what that is in words): one that is not
# counts as the default, said in the log once (get)
CHECKED: dict[tuple[str, ...], tuple[Any, str]] = {
    ("general", "log_requests_per_10_seconds"): (count_or_off, "a whole number of 1 or more, or 0 (no pace)"),
}


# Defaults that changed: (the version that changed it, where the setting is in the file, its default before, its default
# from then on). Every settings file holds the defaults written out (deep_fill, ConfigManager.ensure_plugin), so a new
# default alone changes nothing where RADAR ran before: a file that still holds the old one - exactly it, as the version
# before wrote it - gets the new one, once, said in the log (move_defaults). Any other value is the user's and stays -
# text of the number ("30"), 30.0, true ... -, and so does the old value set again afterwards: general.defaults_moved
# keeps that it was done.
MOVED_DEFAULTS: tuple[tuple[str, tuple[str, ...], Any, Any], ...] = (
    # Microsoft lists audit entries up to an hour late (radar.plugins.directory_audit.OVERLAP_MINUTES)
    ("1.0.16", ("plugins", "directory_audit", "settings", "overlap_minutes"), 30, 90),
    # ... and a sign-in by hand up to 1-2 hours late - the sign-in that caused a reported MFA prompt, which its rule
    # waits 120 minutes for (radar.plugins.signin_threats: interactive_overlap_minutes)
    ("1.0.16", ("plugins", "signin_threats", "settings", "interactive_overlap_minutes"), 60, 120),
)


def move_defaults(data: dict) -> tuple[bool, list[tuple[str, str, Any, Any]]]:
    """The defaults that changed (MOVED_DEFAULTS) brought into ``data`` - the settings as read from the file - where it
    holds the old one; each marked as done in general.defaults_moved ({setting: the default it was brought to}), also
    where nothing was moved: a new file (its sections are filled in with the new default), a value of the user's.
    Returns (whether ``data`` changed, what was moved: [(version, setting, old, new)]). A file whose general section is
    no section has no place for the mark: it is left as it is."""
    general = data.get("general")
    if not isinstance(general, dict):
        return False, []
    done = general.get("defaults_moved")
    done = done if isinstance(done, dict) else {}
    changed, moved = False, []
    for version, path, old, new in MOVED_DEFAULTS:
        name = ".".join(path)
        if name in done and done[name] == new:
            continue
        node: Any = data
        for part in path[:-1]:
            node = node.get(part) if isinstance(node, dict) else None
        value = node.get(path[-1]) if isinstance(node, dict) else None
        if type(value) is type(old) and value == old:  # (not "30", 30.0 or true: whoever wrote those meant them)
            node[path[-1]] = copy.deepcopy(new)
            moved.append((version, name, old, new))
        done[name] = copy.deepcopy(new)
        changed = True
    if changed:
        general["defaults_moved"] = done
    return changed, moved


def deep_fill(target: dict, defaults: dict) -> bool:
    """Copy keys from ``defaults`` that are missing in ``target`` (recursively).

    Existing values are never overwritten. Returns True if anything was added.
    """
    changed = False
    for key, value in defaults.items():
        if key not in target:
            target[key] = copy.deepcopy(value)
            changed = True
        elif isinstance(value, dict) and isinstance(target[key], dict):
            changed |= deep_fill(target[key], value)
    return changed


class ConfigManager:
    """Thread-safe access to config.json. Every setter persists immediately - on top of what was saved into the file
    by hand meanwhile, never over it.

    A file that cannot be read (a slip in an edit, a damaged file) is left as it is: nothing is written into it until
    it can be read again (``last_error`` says why). Meanwhile the values read last are used - at start, when there are
    none, the defaults, in memory only (``defaults_only``).

    ``read_only``: for a second process (the live map). It reads the file and follows its changes, but never repairs,
    moves or writes it - an invalid file (being edited) leaves it with the values it read last. Only the tray app
    looks after the file."""

    def __init__(self, path: Path, read_only: bool = False):
        self.path = Path(path)
        self.read_only = read_only
        self._lock = threading.RLock()
        self._data: dict[str, Any] = {}
        self._mtime: int | None = None
        self._plugin_defaults: dict[str, dict[str, Any]] = {}  # plugin id -> its section as declared (ensure_plugin)
        self.last_error: str | None = None  # why the file cannot be read (None: it can)
        self.defaults_only = False  # it could not be read at start: the defaults are used, in memory only
        self._unseen = False  # values read by the way (get/set) that reload_if_changed has not reported yet
        self._said: set[tuple[tuple[str, ...], str]] = set()  # the values of CHECKED settings said in the log already
        self.load()

    # ------------------------------------------------------------------ io
    def _stat(self) -> int | None:
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return None

    def load(self) -> bool:
        """(Re)load from disk - completed with the defaults it lacks, and with those that changed (move_defaults).
        Returns False if the file could not be read: it is left as it is, and the values read last stay in use - at
        start the defaults, in memory only (see the class)."""
        with self._lock:
            data: dict[str, Any] = {}
            if self.path.exists():
                try:
                    data = json.loads(self.path.read_text(encoding="utf-8-sig"), parse_float=_parse_float)
                    if not isinstance(data, dict):
                        raise ValueError("the top level must be a JSON object")
                except (OSError, ValueError) as exc:
                    if str(exc) != self.last_error:
                        log.error("config.json cannot be read: %s", exc)
                    self.last_error = str(exc)
                    self._mtime = self._stat()
                    if not self._data:  # nothing was read yet: the defaults, in memory only
                        self._data = copy.deepcopy(CORE_DEFAULTS)
                        self.defaults_only = not self.read_only
                    return False  # keep running with the last good configuration
            self.last_error, self.defaults_only = None, False
            changed = deep_fill(data, CORE_DEFAULTS) | self._fill_plugins(data)
            moved: list[tuple[str, str, Any, Any]] = []
            if not self.read_only:  # (a reader takes the file as it is)
                stepped, moved = move_defaults(data)
                changed |= stepped
            self._data = data
            if (changed or not self.path.exists()) and not self.read_only:
                self._save_locked()  # (the defaults moved go with the rest: in one write)
            else:
                self._mtime = self._stat()
            for version, name, old, new in moved:  # (said once the file holds it - a save that failed: at the next start)
                log.info("config.json: %s is %s now, its default since RADAR %s - it was %s, the default before (set "
                         "it to that again to keep it: this is done once)", name, shown(new), version, shown(old))
            return True

    def _fill_plugins(self, data: dict[str, Any]) -> bool:
        """The sections of the plugins that are loaded, completed from what they declare (see ensure_plugin). A file
        edited by hand that lost them would otherwise switch scanning off - a plugin without its section counts as
        disabled - until the next start, which puts them back anyway. Returns True if anything was added."""
        if not self._plugin_defaults:
            return False
        changed = False
        if not isinstance(data.get("plugins"), dict):
            data["plugins"], changed = {}, True
        for plugin_id, defaults in self._plugin_defaults.items():
            entry = data["plugins"].get(plugin_id)
            if not isinstance(entry, dict):
                log.warning("config.json has no settings for the plugin '%s' any more: its defaults are put back "
                            "(without them it would count as switched off until RADAR starts again)", plugin_id)
                entry = data["plugins"][plugin_id] = {}
            changed |= deep_fill(entry, defaults)
        return changed

    def _save_locked(self) -> None:
        if self.read_only or self.last_error:
            return  # (a reader never writes; a file that cannot be read is left as it is)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:  # on the disk before it replaces the file (a power cut ...)
            fh.write(_dumps(self._data))
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(5):
            try:
                os.replace(tmp, self.path)
                break
            except PermissionError:  # Windows: a scanner or an editor has the file open for a moment
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
        self._mtime = self._stat()

    def save(self) -> None:
        with self._lock:
            self._save_locked()

    def reload_if_changed(self) -> bool:
        """Reload when the file was edited externally - and, while it cannot be read, try again. Returns True if new
        values were applied (also those a get or set read on the way since the last call)."""
        with self._lock:
            unseen, self._unseen = self._unseen, False
            mtime = self._stat()
            if mtime is None:
                self._gone_locked()
            elif mtime != self._mtime or self.last_error:
                if mtime != self._mtime:
                    log.info("config.json changed on disk, reloading")
                return self.load() or unseen
            return unseen

    def _gone_locked(self) -> None:
        """The file that could not be read was deleted: there is nothing left to keep as it is - what is in use (at
        start: the defaults) is written again."""
        if self.last_error and not self.read_only and not self.path.exists():
            log.info("config.json that could not be read was deleted: the settings in use are written again")
            self.last_error, self.defaults_only = None, False
            self._save_locked()

    def set_aside(self) -> Path | None:
        """The file that cannot be read is kept as config.invalid-<time>.json, and the values in use (at start: the
        defaults) are written in its place. Returns where it was kept (None: nothing to set aside)."""
        with self._lock:
            if self.read_only or not self.last_error:
                return None
            kept = self.path.with_name(f"config.invalid-{time.strftime('%Y%m%d-%H%M%S')}.json")  # not a shown time: a file name
            if self.path.exists():
                os.replace(self.path, kept)
            self.last_error, self.defaults_only = None, False
            self._save_locked()
            return kept

    def _catch_up_locked(self) -> None:
        """What was saved into the file by hand and not read yet is read before a value is read or written: what RADAR
        writes goes on top of it, never over it."""
        if self.read_only:
            return
        mtime = self._stat()
        if mtime is None:
            self._gone_locked()
        elif mtime != self._mtime:
            log.info("config.json changed on disk, reloading")
            self._unseen |= self.load()

    # ------------------------------------------------------------- access
    def get(self, *path: str, default: Any = None) -> Any:
        with self._lock:
            self._catch_up_locked()
            node: Any = self._data
            for part in path:
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            if path in CHECKED and CHECKED[path][0](node) is None:
                return self._unfit_locked(path, node)
            return copy.deepcopy(node)

    def _unfit_locked(self, path: tuple[str, ...], value: Any) -> Any:
        """A CHECKED setting's value is not of its kind: its default is used. Said once for each such value - one is
        read before every request to the logs (log_requests_per_10_seconds)."""
        node: Any = CORE_DEFAULTS
        for part in path:
            node = node[part]
        said = shown(value)
        if (path, said) not in self._said:
            self._said.add((path, said))
            log.warning("config.json: %s is %s, not %s - the default, %r, is used", ".".join(path), said,
                        CHECKED[path][1], node)
        return copy.deepcopy(node)

    def set(self, *path: str, value: Any) -> None:
        if not path:
            raise ValueError("path required")
        with self._lock:
            self._catch_up_locked()
            node = self._data
            for part in path[:-1]:
                nxt = node.get(part)
                if not isinstance(nxt, dict):
                    nxt = node[part] = {}
                node = nxt
            node[path[-1]] = copy.deepcopy(value)
            self._save_locked()

    def ensure_plugin(self, plugin) -> None:
        """Create/complete the config section of a plugin from its declared defaults."""
        defaults = {
            "enabled": bool(plugin.default_enabled),
            "interval_minutes": plugin.default_interval_minutes,
            "rules": {rule.id: bool(rule.default_enabled) for rule in plugin.rules},
            "settings": copy.deepcopy(plugin.default_settings),
        }
        with self._lock:
            self._plugin_defaults[plugin.id] = defaults  # (a reload that finds the section gone puts it back)
            self._catch_up_locked()
            plugins = self._data.setdefault("plugins", {})
            if not isinstance(plugins, dict):
                plugins = self._data["plugins"] = {}
            entry = plugins.setdefault(plugin.id, {})
            if not isinstance(entry, dict):
                entry = plugins[plugin.id] = {}
            if deep_fill(entry, defaults):
                self._save_locked()
