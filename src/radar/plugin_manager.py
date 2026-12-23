"""Discovers plugins (built-in package + user drop-in folder) and runs them in isolation."""
from __future__ import annotations

import copy
import importlib
import importlib.util
import inspect
import logging
import pkgutil
import re
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Callable

from . import paths
from .config import ConfigManager, shown
from .graph import GraphClient
from .plugin_api import Finding, Plugin, PluginContext, PluginState
from .store import Store

log = logging.getLogger(__name__)
_ID_RE = re.compile(r"^[a-z0-9_]+$")


@dataclass
class PluginRuntime:
    plugin: Plugin
    source: str
    last_run: datetime | None = None
    last_success: datetime | None = None
    last_error: str | None = None
    status_text: str = ""
    last_findings: int = 0
    running: bool = False

    @property
    def builtin(self) -> bool:
        return self.source == "built-in"


@dataclass
class LoadError:
    source: str
    error: str


class PluginManager:
    def __init__(self, cfg: ConfigManager, store: Store, graph_factory: Callable[[], GraphClient],
                 user_dir: Path, stop_event: threading.Event, builtin_package: str = "radar.plugins"):
        self._cfg = cfg
        self._store = store
        self._graph_factory = graph_factory
        self.user_dir = Path(user_dir)
        self._stop = stop_event
        self._builtin_package = builtin_package
        self._lock = threading.RLock()
        self._contexts: dict[str, PluginContext] = {}  # plugin id -> the context of its last run
        self._said: set[tuple[str, str]] = set()  # settings of no use said in the log already: (name, value as shown)
        self.runtimes: dict[str, PluginRuntime] = {}
        self.load_errors: list[LoadError] = []
        self.unapproved: list[str] = []  # files in the plugin folder the user has not allowed yet (not loaded)

    # ---------------------------------------------------------- discovery
    def allowed_user_plugins(self) -> list[str]:
        return [str(n) for n in (self._cfg.get("general", "allowed_user_plugins", default=[]) or [])]

    def allow_user_plugin(self, name: str) -> None:
        names = self.allowed_user_plugins()
        if name not in names:
            self._cfg.set("general", "allowed_user_plugins", value=names + [name])
    def discover(self) -> None:
        with self._lock:
            previous = self.runtimes
            self.runtimes = {}
            self.load_errors = []
            self.unapproved = []
            self._load_builtin()
            self._load_user_dir()
            for pid, rt in self.runtimes.items():  # keep run history across reloads
                old = previous.get(pid)
                if old:
                    rt.last_run, rt.last_success, rt.last_error = old.last_run, old.last_success, old.last_error
                    rt.status_text, rt.last_findings = old.status_text, old.last_findings
                self._cfg.ensure_plugin(rt.plugin)
            log.info("Plugins: %s; load errors: %d", ", ".join(self.runtimes) or "none", len(self.load_errors))

    def _register(self, module: ModuleType, source: str) -> None:
        found = 0
        for obj in list(vars(module).values()):
            if not (inspect.isclass(obj) and issubclass(obj, Plugin) and obj is not Plugin):
                continue
            if inspect.isabstract(obj) or not obj.__module__.startswith(module.__name__):
                continue
            pid = getattr(obj, "id", "")
            if not _ID_RE.match(pid or ""):
                self.load_errors.append(LoadError(source, f"{obj.__name__}: id must match [a-z0-9_]+"))
                continue
            if pid in self.runtimes:
                self.load_errors.append(LoadError(source, f"duplicate plugin id '{pid}'"))
                continue
            plugin = obj()
            plugin.name = plugin.name or pid
            self.runtimes[pid] = PluginRuntime(plugin=plugin, source=source)
            found += 1
        if not found:
            self.load_errors.append(LoadError(source, "no Plugin subclass found"))

    def _load_builtin(self) -> None:
        pkg = importlib.import_module(self._builtin_package)
        for info in pkgutil.iter_modules(pkg.__path__):
            if info.name.startswith("_"):
                continue
            name = f"{self._builtin_package}.{info.name}"
            try:
                self._register(importlib.import_module(name), "built-in")
            except Exception as exc:
                log.exception("Failed to load built-in plugin %s", name)
                self.load_errors.append(LoadError(name, f"{type(exc).__name__}: {exc}"))

    def _load_user_dir(self) -> None:
        if not self.user_dir.is_dir():
            return
        allowed = set(self.allowed_user_plugins())
        for path in sorted(self.user_dir.iterdir()):
            if path.name.startswith(("_", ".")):
                continue
            if path.is_file() and path.suffix == ".py":
                init, search = path, None
            elif path.is_dir() and (path / "__init__.py").is_file():
                init, search = path / "__init__.py", [str(path)]
            else:
                continue
            if path.name not in allowed:  # importing it would already run it: wait for the user's word
                self.unapproved.append(path.name)
                log.warning("User plugin %s is not loaded: not allowed yet (RADAR > Settings > Plugins)", path.name)
                continue
            modname = f"radar_user_plugin_{re.sub(r'[^0-9a-zA-Z_]', '_', path.stem)}"
            try:
                spec = importlib.util.spec_from_file_location(modname, init, submodule_search_locations=search)
                if spec is None or spec.loader is None:
                    raise ImportError("cannot create module spec")
                module = importlib.util.module_from_spec(spec)
                sys.modules[modname] = module
                spec.loader.exec_module(module)
                self._register(module, str(path))
            except Exception as exc:
                sys.modules.pop(modname, None)
                log.exception("Failed to load user plugin %s", path)
                self.load_errors.append(LoadError(str(path), f"{type(exc).__name__}: {exc}"))

    # -------------------------------------------------------------- query
    def ordered(self) -> list[PluginRuntime]:
        with self._lock:
            return sorted(self.runtimes.values(), key=lambda rt: (not rt.builtin, rt.plugin.name.lower()))

    def get(self, plugin_id: str) -> PluginRuntime | None:
        return self.runtimes.get(plugin_id)

    def is_enabled(self, plugin_id: str) -> bool:
        return bool(self._cfg.get("plugins", plugin_id, "enabled", default=False))

    def set_enabled(self, plugin_id: str, enabled: bool) -> None:
        self._cfg.set("plugins", plugin_id, "enabled", value=bool(enabled))

    def rule_enabled(self, plugin_id: str, rule_id: str) -> bool:
        return bool(self._cfg.get("plugins", plugin_id, "rules", rule_id, default=False))

    def set_rule_enabled(self, plugin_id: str, rule_id: str, enabled: bool) -> None:
        self._cfg.set("plugins", plugin_id, "rules", rule_id, value=bool(enabled))

    def interval_seconds(self, plugin_id: str) -> int:
        """The seconds between two scans of the plugin (interval_minutes) - a minute at least. One that is no number
        of minutes (text, null, nan, infinity, a number too large for a float) counts as the plugin's default, said in
        the log once: it never fails the scheduler's tick that asks."""
        rt = self.runtimes.get(plugin_id)
        default = rt.plugin.default_interval_minutes if rt else 15
        value = self._cfg.get("plugins", plugin_id, "interval_minutes", default=default)
        try:
            seconds = int(float(value) * 60)
        except (TypeError, ValueError, OverflowError):
            self._unfit(f"plugins.{plugin_id}.interval_minutes", value, "a number of minutes",
                        f"the default, {default}, is used")
            seconds = int(default * 60)
        return max(60, seconds)

    def _unfit(self, name: str, value: object, what: str, instead: str) -> None:
        """Say once for each setting and value that it is not what it must be, and what is used instead."""
        said = shown(value)
        with self._lock:
            if (name, said) in self._said:
                return
            self._said.add((name, said))
        log.warning("config.json: %s is %s, not %s - %s", name, said, what, instead)

    def delivered(self, plugin_id: str) -> None:
        """The findings of the plugin's last run are in the alert store."""
        ctx = self._contexts.get(plugin_id)
        if ctx is not None:
            ctx.delivered()

    def incomplete(self, plugin_id: str) -> list[str]:
        """Why the plugin's last run could not judge everything ([]: it could)."""
        ctx = self._contexts.get(plugin_id)
        return list(ctx.incomplete) if ctx is not None else []

    def failing(self, plugin_id: str) -> list[str]:
        """What keeps failing and was left out of the plugin's last run ([]: nothing)."""
        ctx = self._contexts.get(plugin_id)
        return list(ctx.failing) if ctx is not None else []

    def behind(self, plugin_id: str) -> list[str]:
        """What the plugin's last run says it does not keep up with ([]: it keeps up - or the run failed)."""
        ctx = self._contexts.get(plugin_id)
        return list(ctx.behind) if ctx is not None else []

    def again(self, plugin_id: str) -> bool:
        """The plugin's last run has more to do right away (PluginContext.again; False after a run that failed)."""
        ctx = self._contexts.get(plugin_id)
        return bool(ctx is not None and ctx.again)

    # ---------------------------------------------------------------- run
    def build_context(self, plugin_id: str, defer: bool = False) -> PluginContext:
        rt = self.runtimes[plugin_id]
        rules_cfg = self._cfg.get("plugins", plugin_id, "rules", default={}) or {}
        if not isinstance(rules_cfg, dict):   # (no {rule: true/false}: each rule as it is by default)
            self._unfit(f"plugins.{plugin_id}.rules", rules_cfg, "{rule: true or false}", "each rule is on or off as "
                        "it is by default")
            rules_cfg = {}
        enabled_rules = frozenset(r.id for r in rt.plugin.rules if rules_cfg.get(r.id, r.default_enabled))
        settings = self._cfg.get("plugins", plugin_id, "settings", default={})
        if not settings:   # (null, [], "", 0, false: no settings at all - each as when it is missing, as it always was)
            settings = {}
        elif not isinstance(settings, dict):   # (no {setting: value}: each setting counts as its default)
            self._unfit(f"plugins.{plugin_id}.settings", settings, "{setting: value}", "each setting counts as its "
                        "default")
            settings = copy.deepcopy(rt.plugin.default_settings)

        def _status(text: str) -> None:
            rt.status_text = text

        return PluginContext(
            plugin_id=plugin_id,
            graph=self._graph_factory(),
            settings=settings,
            enabled_rules=enabled_rules,
            state=PluginState(self._store, plugin_id),
            data_dir=paths.plugin_data_dir(plugin_id),
            log=logging.getLogger(f"radar.plugin.{plugin_id}"),
            stop_event=self._stop,
            status_callback=_status,
            defer=defer,
        )

    def run(self, plugin_id: str, defer: bool = False) -> list[Finding]:
        """Run one plugin. Exceptions propagate (after being recorded on the runtime). ``defer``: the caller
        stores the findings and then calls :meth:`delivered` - only then does the plugin move its bookmarks."""
        rt = self.runtimes[plugin_id]
        rt.running = True
        rt.last_run = datetime.now(timezone.utc)
        self._contexts.pop(plugin_id, None)
        ctx = None
        try:
            ctx = self.build_context(plugin_id, defer)
            findings = list(rt.plugin.run(ctx) or [])
            self._contexts[plugin_id] = ctx
            rt.last_success = datetime.now(timezone.utc)
            rt.last_error = None
            rt.last_findings = len(findings)
            return findings
        except Exception as exc:
            rt.last_error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            rt.running = False
            # what the run asked of Microsoft Graph (also when it failed: a run that was told "too many requests"
            # says how many it had made)
            used = ctx.graph.usage() if ctx is not None and hasattr(ctx.graph, "usage") else ""
            if used:
                logging.getLogger(__name__).info("%s: %s", plugin_id, used)
