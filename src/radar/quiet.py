"""Reminders the user switched off: "this rule about this account (or application) - not again", for a time.

Dismissing says "seen". The same routine thing comes back the next day, though, and is dismissed again. From an
alert it can be switched off instead: for the rule it came from and one account or application it is about, until
a date. What then matches is still judged, kept in the alert history ("logged only") and can be the step a later
alert follows on from (radar.ties) - it just does not come up as a reminder.

It never hides what is worse: an entry covers findings up to the level of the alert it was made from - the level the
alert store judges an entry at (alerts.Alert.quiet_level): with what the alert follows on from, not lowered for a
response on record nor raised for a correlation, whatever the alert showed for those. An entry made by 1.0.15 or
before was made at the level the alert showed (``Quiet.shown``).
RADAR's own notices cannot be switched off, nor alerts that are about no account in particular.

An application is its id, not its name: another application - an attacker's, made to look like it - may carry the
name. An entry made from an alert that names the application's id (linkify.APP_ID_FIELD) keeps quiet only findings
about that application by that id. One made by the name alone (before 1.0.15) is held to the application by its id
when the directory holds exactly one of that name; when it holds several, which one was meant is not known and the
entry keeps quiet no finding that names an application's id (``pin``).

Kept in the settings file (``general.quiet_reminders``), so it can be read and edited there too.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

from . import linkify, timefmt

log = logging.getLogger(__name__)

KEY = ("general", "quiet_reminders")
NOTE_FIELD = "Reminder"
APP_PREFIX = "app:"
PERIODS = [("for 30 days", 30), ("for 90 days", 90), ("for a year", 365)]
# conclusions drawn from other alerts (chains.CHAIN_PLUGIN), and RADAR's own notices (alerts.SYSTEM_PLUGIN; not
# imported: alerts imports this module)
NOT_FOR_PLUGINS = ("correlation", "core")
# in an entry made by this version (1.0.16 on): its severity is the level the alert store judges it at
# (alerts.Alert.quiet_level). One without it was made by an earlier version at the level the alert showed (Quiet.shown)
LEVEL_KEY, RATED = "severity_as", "rated"


@dataclass(frozen=True)
class Quiet:
    rule_id: str
    subject: str        # an account (UPN) or "app:<name>", lower case - as alerts name what they are about
    until: datetime
    severity: int       # the highest severity it covers
    since: datetime
    title: str = ""     # the alert it was made from
    #: an application: the service principal ids it is about (none: an account - or an application by its name only)
    ids: tuple[str, ...] = ()
    #: made by an application's name alone, and the directory holds several of that name: which one was meant is not
    #: known - it keeps quiet no finding that names an application's id
    shared: bool = False
    #: made by 1.0.15 or before (no LEVEL_KEY): at the level the alert showed - lower than the one it is judged at where
    #: a response on record had lowered the alert. The alert store keeps to what such an entry kept quiet there
    #: (alerts.AlertCenter._apply_ties)
    shown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule_id, "subject": self.subject, "until": self.until.isoformat(),
                "severity": self.severity, "since": self.since.isoformat(), "title": self.title,
                **({"app_ids": list(self.ids)} if self.ids else {}), **({"name_shared": True} if self.shared else {}),
                **({} if self.shown else {LEVEL_KEY: RATED})}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Quiet | None":
        try:
            ids = d.get("app_ids") or ()
            ids = str(ids).split(",") if isinstance(ids, str) else ids
            return cls(str(d["rule"]), str(d["subject"]).strip().lower(), _time(d["until"]), int(d.get("severity", 1)),
                       _time(d.get("since") or d["until"]), str(d.get("title") or ""),
                       tuple(sorted({str(x).strip().lower() for x in ids if str(x).strip()})),
                       d.get("name_shared") is True, d.get(LEVEL_KEY) != RATED)
        except (KeyError, TypeError, ValueError):
            return None  # an entry somebody edited into something else: ignored

    def note(self) -> str:
        return f"Switched off for {label(self.subject)} until {timefmt.stamp_year(self.until)} (Settings > Reminders)"


def _time(value: Any) -> datetime:
    dt = datetime.fromisoformat(str(value))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def label(subject: str) -> str:
    return f"the application {subject[4:]}" if subject.startswith(APP_PREFIX) else subject


def _app_ids(subject: str, fields: dict | None) -> tuple[str, ...]:
    """The ids a finding's fields give the application ``subject`` names - when it is the application of its "App"
    field (linkify.APP_FIELD). () for an account, and for an application the finding names without its id."""
    fields = fields or {}
    if not subject.startswith(APP_PREFIX) \
            or subject != APP_PREFIX + str(fields.get(linkify.APP_FIELD) or "").strip().lower():
        return ()
    return linkify.app_ids(fields)


def _covers(q: Quiet, fields: dict | None) -> bool:
    """An entry made for an application by its id covers a finding about it by the same id(s) only; one made by a
    name several applications carry, no finding that names the application's id."""
    ids = _app_ids(q.subject, fields)
    if q.ids:
        return bool(ids) and set(ids) <= set(q.ids)
    return not (q.shared and ids)


def _stored(cfg: Any) -> list[Quiet]:
    raw = cfg.get(*KEY, default=[]) or []
    return [q for q in (Quiet.from_dict(d) for d in raw if isinstance(d, dict)) if q is not None]


def _save(cfg: Any, entries: Iterable[Quiet]) -> None:
    cfg.set(*KEY, value=[q.to_dict() for q in entries])


def active(cfg: Any, now: datetime | None = None) -> list[Quiet]:
    """What is switched off right now. Entries whose time is over are cleared away."""
    now = now or datetime.now(timezone.utc)
    stored = _stored(cfg)
    current = [q for q in stored if q.until > now]
    if len(current) != len(stored):
        _save(cfg, current)
    return current


def load(cfg: Any) -> list[Quiet]:
    """Every entry in the settings file (see ``active`` for the ones that still count)."""
    return _stored(cfg)


def choices(alert: Any) -> list[str]:
    """What an alert can be switched off for: the accounts and applications it is about."""
    if getattr(alert, "plugin_id", "") in NOT_FOR_PLUGINS or getattr(alert, "is_system", False) \
            or getattr(alert, "signal", "") or not getattr(alert, "rule_id", ""):
        return []
    return sorted({str(s).strip().lower() for s in getattr(alert, "subjects", None) or [] if str(s).strip()})


def add(cfg: Any, alert: Any, subject: str, days: float, now: datetime | None = None) -> Quiet:
    """Switch the alert's rule off for one of the accounts / applications it is about (replaces an earlier entry),
    up to the level the alert store judges the entry at (alerts.Alert.quiet_level - the card may show another: lower
    for a response on record, higher for a correlation; something that is no alert of the store: its severity). An
    application the alert names by its id is switched off by that id."""
    now = now or datetime.now(timezone.utc)
    subject = subject.strip().lower()
    level = int(getattr(alert, "quiet_level", alert.severity))
    q = Quiet(alert.rule_id, subject, now + timedelta(days=float(days)), level, now, str(alert.title),
              _app_ids(subject, getattr(alert, "fields", None)))
    _save(cfg, [x for x in _stored(cfg) if (x.rule_id, x.subject) != (q.rule_id, q.subject)] + [q])
    return q


def remove(cfg: Any, rule_id: str, subject: str) -> bool:
    stored = _stored(cfg)
    kept = [q for q in stored if (q.rule_id, q.subject) != (rule_id, subject.strip().lower())]
    if len(kept) == len(stored):
        return False
    _save(cfg, kept)
    return True


def match(entries: Iterable[Quiet], rule_id: str, subjects: Iterable[str], severity: Any, now: datetime,
          fields: dict | None = None) -> Quiet | None:
    """The entry that keeps a finding of this rule about these subjects from coming up, if there is one. ``fields``:
    the finding's - an entry made for an application by its id covers only that application by that id."""
    about = {str(s).strip().lower() for s in subjects or []}
    for q in entries or ():
        if q.rule_id == rule_id and q.subject in about and int(severity) <= q.severity and q.until > now \
                and _covers(q, fields):
            return q
    return None


def pin(cfg: Any, findings: Iterable[Any], now: datetime | None = None,
        named: Callable[[str], Iterable[str]] | None = None) -> list[Quiet]:
    """An entry made for an application by its name alone (before 1.0.15), once it would keep quiet a finding that
    names the application's id, asks the directory which applications carry that name now (``named``: their service
    principal ids; asked once per name and call - the scan):

    - exactly one: the entry is held to it by its id - from then on another application of that name comes up;
    - several: which one was meant is not known - the entry no longer keeps quiet a finding that names an
      application's id (it comes up once, and "Don't remind again" on it stores the id); it is held to none;
    - none, or the directory cannot be asked: nothing changes this time - it keeps working by the name.

    What it decides depends on the directory, not on which finding came first. It never covers more than it did.
    Returns the entries that changed."""
    now = now or datetime.now(timezone.utc)
    if named is None:
        return []
    findings = [f for f in findings or () if not getattr(f, "signal", "")]
    stored = _stored(cfg)
    asked: dict[str, tuple[str, ...]] = {}
    changed = []
    for i, q in enumerate(stored):
        if q.ids or q.shared or not q.subject.startswith(APP_PREFIX) or q.until <= now:
            continue
        seen = next((f for f in findings if _app_ids(q.subject, getattr(f, "fields", None))
                     and match([q], f.rule_id, f.subjects, f.severity, now)), None)
        if seen is None:
            continue
        name = str(seen.fields.get(linkify.APP_FIELD) or "").strip()
        if name.lower() not in asked:
            try:
                asked[name.lower()] = tuple(sorted({str(x).strip().lower() for x in named(name) if str(x).strip()}))
            except Exception as exc:  # no connection, no right: by the name, as before - asked again next scan
                log.info("Which applications are named %r could not be asked: %s", name, exc)
                asked[name.lower()] = ()
        ids = asked[name.lower()]
        if ids:
            stored[i] = replace(q, ids=ids) if len(ids) == 1 else replace(q, shared=True)
            changed.append(stored[i])
    if changed:
        _save(cfg, stored)
    return changed
