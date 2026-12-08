"""One installation, one tenant: the stored data (alerts, sign-in history, baselines, checkpoints) belongs to the
tenant it was read from, and is never mixed with another one.

The tenant of the first successful sign-in is remembered (``general.data_tenant``). A later sign-in to a different
tenant gets no token to work with (``allows`` says no; nothing is read or stored). The user can then sign in with an
account of the original tenant again - or start fresh: the stored data is moved to ``archive/<tenant>-<date>`` in the
data folder, RADAR restarts and builds new baselines for the new tenant. Settings stay (a copy goes into the
archive); offices and exceptions are per tenant and should be looked through afterwards.
"""
from __future__ import annotations

import logging
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

STORED = ("plugin-data", "radar.db", "radar.db-wal", "radar.db-shm")  # what belongs to a tenant (the folder first)


KEPT = ("radar", "data_tenant")  # radar.db's own note of it (store kv): it goes with the data


def known(cfg: Any) -> str:
    return str(cfg.get("general", "data_tenant", default="") or "").strip().lower()


def _written(cfg: Any) -> str:
    """The tenant as it stands in a settings file that cannot be read as a whole (a slip elsewhere in it) - what a
    version before radar.db kept it left there only."""
    import re

    try:
        text = Path(cfg.path).read_text(encoding="utf-8-sig", errors="replace")
    except (OSError, AttributeError, TypeError):
        return ""
    found = re.search(r'"data_tenant"\s*:\s*"([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})"', text)
    return found.group(1).lower() if found else ""


def keep(cfg: Any, store: Any) -> str:
    """The tenant the stored data belongs to is kept in radar.db as well: a settings file that cannot be read, or one
    started over with the defaults, does not lose it (the next sign-in would adopt any tenant into the old data).
    Whichever of the two lacks it gets it - the settings, when they have one, decide. Returns it."""
    mine, kept = known(cfg), str(store.kv_get(*KEPT, "") or "").strip().lower()
    if not mine and not kept and getattr(cfg, "last_error", None):
        kept = _written(cfg)
        if kept:
            store.kv_set(*KEPT, kept)
    if mine and mine != kept:
        store.kv_set(*KEPT, mine)
    elif kept and not mine:
        cfg.set("general", "data_tenant", value=kept)  # (in memory only while the settings file cannot be read)
    return mine or kept


def allows(cfg: Any, tenant_id: str, store: Any = None) -> bool:
    """May data of this tenant be read into this installation? The first tenant seen is adopted. ``store``: radar.db,
    which keeps it too (see keep)."""
    tenant_id = str(tenant_id or "").strip().lower()
    if not tenant_id:
        return True
    mine = keep(cfg, store) if store is not None else known(cfg)
    if not mine:
        cfg.set("general", "data_tenant", value=tenant_id)
        if store is not None:
            store.kv_set(*KEPT, tenant_id)
        log.info("The stored data belongs to tenant %s from now on", tenant_id)
        return True
    return mine == tenant_id


def request_fresh_start(cfg: Any, tenant_id: str, now: datetime | None = None) -> str:
    """Note that the next start archives the stored data and continues with ``tenant_id``. Returns the archive name."""
    name = f"{known(cfg) or 'unknown'}-{(now or datetime.now()).strftime('%Y%m%d-%H%M%S')}"  # not a shown time: a folder name
    cfg.set("general", "start_fresh_archive", value=name)
    cfg.set("general", "start_fresh_for", value=str(tenant_id).strip().lower())
    return name


def pending(cfg: Any) -> str:
    return str(cfg.get("general", "start_fresh_for", default="") or "").strip().lower()


def apply_pending(cfg: Any, data_dir: Path, config_path: Path | None = None, wait: float = 10.0) -> Path | None:
    """At start, before anything is opened: carry out a requested fresh start. Returns the archive folder, or None
    when nothing was requested or a file is still in use (then what was moved already is put back: nothing changes
    for this run and it is tried again at the next start - the old tenant's data stays guarded meanwhile)."""
    tenant_id = pending(cfg)
    if not tenant_id:
        return None
    name = str(cfg.get("general", "start_fresh_archive", default="") or "") or f"unknown-{datetime.now():%Y%m%d-%H%M%S}"  # not a shown time: a folder name
    items = [item for item in STORED if (Path(data_dir) / item).exists()]
    target, n = Path(data_dir) / "archive" / name, 1
    while any((target / item).exists() for item in items):  # what an earlier version left halfway: this goes beside it
        n += 1
        target = Path(data_dir) / "archive" / f"{name}-{n}"
    target.mkdir(parents=True, exist_ok=True)
    moved: list[tuple[Path, Path]] = []
    for item in items:
        source = Path(data_dir) / item
        deadline = time.monotonic() + wait
        while True:
            try:
                source.rename(target / item)
                moved.append((target / item, source))
                break
            except OSError as exc:
                if not source.exists():  # gone meanwhile (radar.db-wal when its holder closed): nothing to move
                    break
                if time.monotonic() >= deadline:
                    for there, back in reversed(moved):  # nothing changes for this run
                        try:
                            there.rename(back)
                        except OSError:
                            log.exception("Fresh start: %s could not be put back from %s", back, there)
                    try:
                        target.rmdir()  # (only if it is empty)
                    except OSError:
                        pass
                    log.error("Fresh start not possible yet: %s is in use (%s); nothing was changed. Close the live "
                              "map and start RADAR again.", source, exc)
                    return None
                time.sleep(0.5)
    if config_path is not None and Path(config_path).exists():
        try:
            shutil.copy2(config_path, target / "config.json")
        except OSError:
            log.warning("The settings could not be copied into the archive", exc_info=True)
    cfg.set("general", "data_tenant", value=tenant_id)
    cfg.set("general", "start_fresh_for", value="")
    cfg.set("general", "start_fresh_archive", value="")
    log.info("Fresh start for tenant %s: the previous data is in %s", tenant_id, target)
    return target
