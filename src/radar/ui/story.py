"""What the screens tell of an alert's story (radar.ties): the lines under a reminder, the steps in its details, what
was done about its accounts since, and how often the same came before.

One row of the reminders is one decision: an alert stands for its earlier steps and for its earlier alerts of the
same rule about the same account (AlertCenter.earlier_same) that are still open - a reminder or snoozed. Dismissing,
snoozing or "don't remind again" on it takes them along; what was dismissed before stays as it was.

Pure functions over the alert store; no Tk. Every time shown carries its zone (radar.timefmt); a date alone needs none.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable

from .. import correlation, linkify, ties, timefmt
from ..alerts import ACTIVE, DISMISSED, SNOOZED, Alert

OPEN = (ACTIVE, SNOOZED)
TITLE_LIMIT = 40          # characters of an earlier step's title in a line under a reminder
SEP = " · "
ELLIPSIS = "…"
MAX_RESPONSES = 4         # responses named in "Since then" (the rest are counted)
MAX_EARLIER = 5           # earlier alerts of the same rule the details lead to (the newest; the rest are counted)
#: what "same ... as before" compares: (the word shown, the fields that hold it - an application: by its id, see
#: _application)
SAME_AS_BEFORE = (("device", ("Device",)), ("address", ("IP address", "IP addresses")),
                  ("country", ("Country",)), ("application", ("Application", "App")))
NONE_SINCE = "No sessions revoked, no password reset since."
CAME_ABOUT, FOLLOWED = "How it came about", "What followed"


# ------------------------------------------------------------------ words
def short_title(title: str, limit: int = TITLE_LIMIT) -> str:
    """A title cut to whole words within ``limit`` characters, ending in an ellipsis when it was cut (a time is
    never left without its zone: see timefmt.keep_whole)."""
    title = " ".join(str(title or "").split())
    if len(title) <= limit:
        return title
    head = title[:limit - 1]
    if " " in head and title[limit - 1] != " ":   # the cut went through a word: it goes
        head = head.rsplit(" ", 1)[0]
    return timefmt.keep_whole(head.rstrip(" ,.;:-–·") + ELLIPSIS)


def ordinal(n: int) -> str:
    """1st, 2nd, 3rd, 4th ... 11th, 12th, 13th ... 21st."""
    suffix = "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def day(dt: datetime) -> str:
    """The day of a time, in local time: '07.12.' (a date: needs no time zone)."""
    return f"{dt.astimezone():%d.%m.}"


def _listed(words: list[str]) -> str:
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


# ------------------------------------------------------------------ reading the store
class Reader:
    """The store read once for a screen: a list asks for the same alert's story and earlier alerts again and again."""

    def __init__(self, center: Any):
        self.center = center
        self._stories: dict[int, list[ties.Step]] = {}
        self._same: dict[int, list[Alert]] = {}

    def story(self, alert: Alert) -> list[ties.Step]:
        if alert.id not in self._stories:
            self._stories[alert.id] = self.center.story(alert) if alert.id else [ties.Step(alert)]
        return self._stories[alert.id]

    def same(self, alert: Alert) -> list[Alert]:
        if alert.id not in self._same:
            self._same[alert.id] = self.center.earlier_same(alert) if alert.id else []
        return self._same[alert.id]

    def by_key(self, key: str) -> Alert | None:
        return self.center._by_key(key)   # (the store's own lookup by key)


def _reader(center: Any, read: Reader | None) -> Reader:
    return read if read is not None and read.center is center else Reader(center)


def earlier_steps(center: Any, alert: Alert, read: Reader | None = None) -> list[Alert]:
    """The steps the alert follows on from - directly or through other steps - oldest first."""
    return [s.alert for s in _reader(center, read).story(alert) if s.alert.id != alert.id]


# ------------------------------------------------------------------ the lines under a reminder
def follows_line(center: Any, alert: Alert, read: Reader | None = None) -> str:
    """'follows on from "<the latest earlier step>", <its time>' (+N more: the other earlier steps), or ''."""
    earlier = earlier_steps(center, alert, read)
    if not earlier:
        return ""
    latest = max(earlier, key=lambda a: (a.when, a.id))
    more = len(earlier) - 1
    return (f'follows on from "{short_title(latest.title)}", {timefmt.stamp(latest.when)}'
            + (f" (+{more} more)" if more else ""))


def follows_of(center: Any, alerts: Iterable[Alert]) -> dict[int, str]:
    """The follows-on line of each of these alerts that has one (alert id -> line)."""
    read = Reader(center)
    out = {}
    for alert in alerts:
        line = follows_line(center, alert, read)
        if line:
            out[alert.id] = line
    return out


def _values(alert: Any, names: tuple[str, ...]) -> frozenset[str]:
    for name in names:
        value = (alert.fields or {}).get(name)
        if value not in (None, ""):
            return frozenset(" ".join(p.split()).lower() for p in re.split(r"[,;\n]+", str(value)) if p.strip())
    return frozenset()


def _application(alert: Any, names: tuple[str, ...]) -> frozenset[str]:
    """What "the same application" compares: an application by its id (linkify.APP_ID_FIELD) - another one may carry
    its name. An alert about an application that names no id (stored before 1.0.15) compares as nothing; the
    application a person signed in to (a sign-in alert's "Application": no id) by its name."""
    ids = linkify.app_ids(alert.fields or {})
    if ids:
        return frozenset(ids)
    named = _values(alert, names)
    about = {ties.norm(s) for s in getattr(alert, "subjects", None) or ()}
    return frozenset() if any(ties.APP_PREFIX + n in about for n in named) else named


def _compared(alert: Any, word: str, names: tuple[str, ...]) -> frozenset[str]:
    return _application(alert, names) if word == "application" else _values(alert, names)


def same_as_before(alert: Any, earlier: Iterable[Any]) -> str:
    """'same device and address as before': what the alert names that an earlier one named just so."""
    earlier = list(earlier)
    words = [word for word, names in SAME_AS_BEFORE if _compared(alert, word, names)
             and any(_compared(e, word, names) == _compared(alert, word, names) for e in earlier)]
    return f"same {_listed(words)} as before" if words else ""


def repeated_line(center: Any, alert: Alert, read: Reader | None = None) -> str:
    """'repeated: 3rd time since 02.12. · earlier ones dismissed, last 05.12. · same device as before', or ''."""
    earlier = _reader(center, read).same(alert)
    if not earlier:
        return ""
    parts = [f"repeated: {ordinal(len(earlier) + 1)} time since {day(earlier[0].when)}"]
    still = [a for a in earlier if a.status in OPEN]
    dismissed = [a for a in earlier if a.status == DISMISSED]
    one = len(earlier) == 1
    if still:
        parts.append(f"{len(still)} still open")
    elif dismissed:
        last = day(max(a.dismissed_at or a.last_seen for a in dismissed))
        if len(dismissed) < len(earlier):
            parts.append(f"{len(dismissed)} dismissed, last {last}")
        else:
            parts.append(f"earlier one dismissed {last}" if one else f"earlier ones dismissed, last {last}")
    else:
        parts.append("earlier one logged only" if one else "earlier ones logged only")
    same = same_as_before(alert, earlier)
    if same:
        parts.append(same)
    return SEP.join(parts)


# ------------------------------------------------------------------ one row, one decision
def covered(center: Any, alert: Alert, read: Reader | None = None) -> list[Alert]:
    """What a decision on the alert also decides: its earlier steps and its earlier alerts of the same rule that are
    still open - and, again, theirs. Oldest first."""
    read = _reader(center, read)
    found: dict[int, Alert] = {}
    todo = [alert]
    while todo:
        current = todo.pop()
        for a in earlier_steps(center, current, read) + read.same(current):
            if a.status in OPEN and a.id != alert.id and a.id not in found:
                found[a.id] = a
                todo.append(a)
    return sorted(found.values(), key=lambda a: (a.when, a.id))


@dataclass
class Row:
    """A row of the reminders: its alert (the latest step), what it stands for, and the lines under its title."""
    lead: Alert
    members: list[Alert]                       # the lead first, then the open alerts it stands for
    notes: list[str] = field(default_factory=list)

    @property
    def severity(self):
        return max(a.severity for a in self.members)

    @property
    def score(self) -> int:
        return max(a.score for a in self.members)

    @property
    def unseen(self) -> bool:
        return any(not a.seen for a in self.members)

    @property
    def when(self) -> datetime:
        return max(a.when for a in self.members)


def rows(center: Any, active: Iterable[Alert] | None = None, notes: bool = True) -> list[Row]:
    """The reminders, one row per decision: the active alerts no other active alert stands for. Most urgent first -
    by the severity and score shown, then the latest. ``notes``: with the lines under each title (at most two)."""
    read = Reader(center)
    active = list(center.active() if active is None else active)
    by_id = {a.id: a for a in active}
    cover = {a.id: [by_id.get(c.id, c) for c in covered(center, a, read)] for a in active}
    inside = {c.id for a in active for c in cover[a.id]}
    leads = [a for a in active if a.id not in inside]
    taken = {a.id for a in leads} | {c.id for a in leads for c in cover[a.id]}
    # (alerts that stand for each other - a step logged a moment before the one it follows on from: the newest leads)
    for a in sorted(active, key=lambda a: (a.when, a.id), reverse=True):
        if a.id not in taken:
            leads.append(a)
            taken |= {a.id} | {c.id for c in cover[a.id]}
    out = []
    for lead in leads:
        row = Row(lead, [lead] + cover[lead.id])
        if notes:
            row.notes = [n for n in (follows_line(center, lead, read), repeated_line(center, lead, read)) if n][:2]
        out.append(row)
    out.sort(key=lambda r: (-int(r.severity), -r.score, -r.when.timestamp()))
    return out


def counts(center: Any) -> tuple[int, int]:
    """What the reminders list: their rows, and how many of them hold something new (the tray's numbers)."""
    found = rows(center, notes=False)
    return len(found), sum(1 for r in found if r.unseen)


# ------------------------------------------------------------------ the story in the details
def how_it_left(alert: Any) -> str:
    """How a step left the reminders - or that it has not."""
    notes = alert.fields or {}
    if alert.status in OPEN:
        return "still open"
    if alert.status == DISMISSED:
        when = getattr(alert, "dismissed_at", None)
        at = f" {timefmt.stamp(when)}" if when else ""
        return f"closed by RADAR{at}" if notes.get("Closed") or notes.get("Reassessed") else f"you dismissed it{at}"
    if notes.get("Merged into"):
        return f'merged into "{short_title(notes["Merged into"])}"'
    return "logged only"


def steps_around(center: Any, alert: Alert, read: Reader | None = None) -> list[ties.Step]:
    """The story the alert is part of - also when it is an earlier step: what led to it and to every alert that
    follows on from it, oldest first; at most ties.MAX_STEPS, the alert among them."""
    read = _reader(center, read)
    seen, ends, todo = {alert.key: alert}, [], [alert]
    while todo and len(seen) < 4 * ties.MAX_STEPS:
        current = todo.pop(0)
        followers = center.followers_of(current.key)
        if not followers:
            ends.append(current)
        for tie in followers:
            if tie.alert_key not in seen:
                later = read.by_key(tie.alert_key)
                if later is not None:
                    seen[later.key] = later
                    todo.append(later)
    merged: dict[str, ties.Step] = {}
    for end in [alert] + ends:
        for step in read.story(end):
            have = merged.get(step.alert.key)
            if have is None:
                merged[step.alert.key] = ties.Step(alert if step.alert.id == alert.id else step.alert, list(step.ties))
            else:
                known = {(t.alert_key, t.earlier_key) for t in have.ties}
                have.ties += [t for t in step.ties if (t.alert_key, t.earlier_key) not in known]
    ordered = sorted(merged.values(), key=lambda s: (s.alert.when, s.alert.id))
    if len(ordered) > ties.MAX_STEPS:
        here = next(i for i, s in enumerate(ordered) if s.alert.id == alert.id)
        start = max(0, min(here - ties.MAX_STEPS // 2, len(ordered) - ties.MAX_STEPS))
        ordered = ordered[start:start + ties.MAX_STEPS]
    return ordered


def responses_since(center: Any, steps: list[ties.Step]) -> list[Alert]:
    """What was done about the story's accounts after its last step (sessions revoked, a password reset ...): the
    responses as the alerts themselves count them (radar.correlation) - one about a thing (a device removed) by that
    thing in the story, the others by the account."""
    last = max(s.alert.when for s in steps)
    who = set().union(*(ties.accounts(s.alert) for s in steps))
    things = {(r.same, str(s.alert.fields[r.same])) for r in correlation.RESPONSES if r.same
              for s in steps if (s.alert.fields or {}).get(r.same)}

    def about(a: Alert) -> bool:
        rule = correlation.RESPONSE_SIGNALS.get(a.signal)
        if rule is not None and rule.same:
            return (rule.same, str(a.fields.get(rule.same) or "")) in things
        return bool(ties.accounts(a) & who)

    found = [a for a in center.since(last) if a.signal in correlation.RESPONSE_RELATED and a.when > last and about(a)]
    return sorted(found, key=lambda a: (a.when, a.id))


def since_line(responses: list[Alert]) -> str:
    if not responses:
        return NONE_SINCE
    named = [f"{a.title}, {timefmt.stamp(a.when)}" for a in responses[:MAX_RESPONSES]]
    more = len(responses) - MAX_RESPONSES
    return "Since then: " + "; ".join(named) + (f" (+{more} more)" if more > 0 else "")


@dataclass
class Shown:
    """A step as the details show it: its alert, whether it is the alert shown, and the line under it - how it
    follows on from the steps above it and how it left the reminders (not for the alert shown: its header says)."""
    alert: Alert
    current: bool
    note: str


@dataclass
class Told:
    """The block on top of an alert's details. Empty for an alert that is no step of a story and never came before."""
    heading: str = ""
    steps: list[Shown] = field(default_factory=list)
    since: str = ""
    repeated: str = ""
    earlier: list[Alert] = field(default_factory=list)   # the earlier alerts of its rule it leads to (newest last)
    more_earlier: int = 0                                 # ... and how many more there are

    @property
    def empty(self) -> bool:
        return not self.steps and not self.repeated

    def key(self) -> tuple:
        """Everything the block shows: when this changes, the block is out of date."""
        return (self.heading, tuple((s.alert.id, s.alert.title, timefmt.stamp(s.alert.when), s.current, s.note)
                                    for s in self.steps),
                self.since, self.repeated, tuple(a.id for a in self.earlier), self.more_earlier)


def _tie_note(step: ties.Step, above: str | None, titles: dict[str, str]) -> str:
    """How a step follows on: the sentence of its tie to the step above it, then those of its ties to other steps
    that say something else (naming the step)."""
    said: list[str] = []
    for tie in sorted(step.ties, key=lambda t: t.earlier_key != above):
        if tie.text in said or any(s.startswith(tie.text + " (with") for s in said):
            continue
        said.append(tie.text if tie.earlier_key == above or tie.earlier_key not in titles
                    else f'{tie.text} (with "{short_title(titles[tie.earlier_key])}")')
    return "; ".join(said)


def tell(center: Any, alert: Alert) -> Told:
    """The story the alert is part of, what was done since, and how often the same came before."""
    told = Told()
    if not alert.id:
        return told   # (a live finding that is not stored)
    read = Reader(center)
    steps = steps_around(center, alert, read)
    if len(steps) > 1:
        titles = {s.alert.key: s.alert.title for s in steps}
        told.heading = CAME_ABOUT if steps[-1].alert.id == alert.id else FOLLOWED
        for i, step in enumerate(steps):
            current = step.alert.id == alert.id
            above = steps[i - 1].alert.key if i else None
            parts = [_tie_note(step, above, titles), "" if current else how_it_left(step.alert)]
            told.steps.append(Shown(step.alert, current, SEP.join(p for p in parts if p)))
        told.since = since_line(responses_since(center, steps))
    earlier = read.same(alert)
    if earlier:
        line = repeated_line(center, alert, read)
        told.repeated = line[:1].upper() + line[1:]
        told.earlier = earlier[-MAX_EARLIER:]
        told.more_earlier = len(earlier) - len(told.earlier)
    return told
