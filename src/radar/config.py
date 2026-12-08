"""JSON configuration with defaults, atomic saves and reload-on-change."""
from __future__ import annotations

import copy
import json
import logging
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
        self.load()

    # ------------------------------------------------------------------ io
    def _stat(self) -> int | None:
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return None

    def load(self) -> bool:
        """(Re)load from disk. Returns False if the file could not be read: it is left as it is, and the values read
        last stay in use - at start the defaults, in memory only (see the class)."""
        with self._lock:
            data: dict[str, Any] = {}
            if self.path.exists():
                try:
                    data = json.loads(self.path.read_text(encoding="utf-8-sig"))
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
            self._data = data
            if (changed or not self.path.exists()) and not self.read_only:
                self._save_locked()
            else:
                self._mtime = self._stat()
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
            fh.write(json.dumps(self._data, indent=2, ensure_ascii=False))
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
