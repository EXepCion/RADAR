"""AlertCenter: turns findings into persistent reminders with de-duplication, snooze and dismiss."""
from __future__ import annotations

from . import timefmt
import heapq
import json
import logging
import math
import threading
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from . import chains, correlation, linkify, ties
from . import quiet as quiet_rules
from .plugin_api import Finding, ProofKey, Severity
from .store import SCORES_TO_FIT, TIES_SINCE, TOLD_SINCE, Store

log = logging.getLogger(__name__)

MAX_EVIDENCE = 500
SYSTEM_PLUGIN = "core"
# How much higher its rule must rate an alert that is High already (or one merged into another) for it to count as worse
# without a higher level. Scores creep up by 1, 3 or 5 a scan while a campaign grows (a slow spray +1 for each account,
# an MFA-excluded account +3 for each wrong password, a new shared address, a sign-in wave or a known attacker address +5
# for each account): that must not announce the alert scan after scan. A new kind of evidence adds 10 or more (got past
# the password +40, a break-in +30, locked out +30, a prompt reported +25, a risky flag +10). As the stored score follows
# each finding up (ingest: keep_new), a creep never adds up to the step: a campaign that grew by 20 in steps of 5 does
# not come back, one that rose by 10 or more in one scan does. The same for a new tie (radar.ties) that raises an alert
# that shows High already: one rule for "worse" (_worse).
WORSE_BY = 10

ACTIVE, SNOOZED, DISMISSED, MUTED = "active", "snoozed", "dismissed", "muted"

# Where RADAR writes an alert's status (and snooze) that it read a moment before, it writes it only if the status is
# still what it read: a dismissal, snooze or reactivation by the user in between (the window's thread does not wait
# for a scan) is never undone. Parameters: the status read, the status to write.
STATUS_IF_UNCHANGED = "status=CASE WHEN status=? THEN ? ELSE status END"
SNOOZE_IF_UNCHANGED = "snooze_until=CASE WHEN status=? THEN ? ELSE snooze_until END"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")  # fixed width: sortable as text


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _moment(value: Any) -> datetime | None:
    """A time a plug-in gave - a finding's, or one it wrote in an evidence row (its "_created") - as an aware datetime
    (one without a zone: UTC, as the store keeps it), whatever it wrote: a datetime, ISO text; None for what is no time
    ("yesterday", a number, nothing)."""
    if not isinstance(value, datetime):
        try:
            value = datetime.fromisoformat(value) if isinstance(value, str) and value else None
        except ValueError:
            value = None
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


_EARLIEST, _LATEST = datetime.min.replace(tzinfo=timezone.utc), datetime.max.replace(tzinfo=timezone.utc)


def _shift(when: datetime, by: timedelta) -> datetime:
    """``when`` + ``by`` - at the ends of the calendar (a plug-in's time in year 1 or 9999) the end itself."""
    try:
        return when + by
    except OverflowError:
        return _LATEST if by > timedelta(0) else _EARLIEST


@dataclass
class Alert:
    id: int
    key: str
    plugin_id: str
    rule_id: str
    severity: Severity
    title: str
    summary: str
    recommendation: str
    fields: dict[str, str]
    evidence: list[dict[str, str]]
    links: list[tuple[str, str]]
    occurred_at: datetime | None
    first_seen: datetime
    last_seen: datetime
    status: str
    snooze_until: datetime | None = None
    score: int = 0
    factors: list[tuple[int, str]] = field(default_factory=list)
    seen: bool = True  # False until the user selected/opened it (shown bold as "new")
    subjects: list[str] = field(default_factory=list)
    signal: str = ""
    # The level the rule gave the alert. ``severity`` is what is shown: lower when a response to the alert is on
    # record (sessions revoked ...). Escalation is judged against this one, so a lowered alert does not "escalate"
    # back with every scan.
    base_severity: Severity | None = None
    dismissed_at: datetime | None = None  # when the user dismissed it (None while it is a reminder)
    # when it last changed in a way the user sees (_as_seen) - ``last_seen`` is when a scan last found it, also as it was
    # (None: as last_seen)
    changed_at: datetime | None = None

    @classmethod
    def from_row(cls, r) -> "Alert":
        base = Severity(r["severity"])
        score, factors = int(r["score"] or 0), [tuple(x) for x in json.loads(r["factors"] or "[]")]
        changed = r["changed_at"] if "changed_at" in r.keys() else None
        return cls(
            id=r["id"], key=r["key"], plugin_id=r["plugin_id"], rule_id=r["rule_id"],
            severity=_shown(base, score, factors), base_severity=base,
            title=r["title"], summary=r["summary"],
            recommendation=r["recommendation"], fields=json.loads(r["fields"]),
            evidence=json.loads(r["evidence"]), links=[tuple(x) for x in json.loads(r["links"])],
            occurred_at=_parse(r["occurred_at"]), first_seen=_parse(r["first_seen"]),
            last_seen=_parse(r["last_seen"]), status=r["status"], snooze_until=_parse(r["snooze_until"]),
            score=score, factors=factors,
            seen=bool(r["seen_at"]),
            subjects=json.loads(r["subjects"] or "[]"), signal=r["signal"] or "",
            dismissed_at=_parse(r["dismissed_at"]) if "dismissed_at" in r.keys() else None,
            changed_at=_parse(changed or r["last_seen"]),
        )

    @classmethod
    def from_finding(cls, plugin_id: str, f: Finding, status: str = "live") -> "Alert":
        """A transient alert (not stored) to show a live finding in the details window."""
        now = utcnow()
        return cls(id=0, key=f.key, plugin_id=plugin_id, rule_id=f.rule_id, severity=Severity.parse(f.severity),
                   title=f.title, summary=f.summary, recommendation=f.recommendation, fields=dict(f.fields),
                   evidence=list(f.evidence), links=list(f.links), occurred_at=f.occurred_at, first_seen=now,
                   last_seen=now, status=status, score=_score(f), factors=list(f.factors), subjects=list(f.subjects),
                   changed_at=now)

    @property
    def when(self) -> datetime:
        return self.occurred_at or self.first_seen

    @property
    def base_score(self) -> int:
        """The score without what responses on record took off (with what a tie added: see ties.own_score for the
        rule's own)."""
        return self.score - sum(int(p) for p, t in self.factors if str(t).startswith(correlation.RESPONSE_PREFIX))

    @property
    def quiet_level(self) -> Severity:
        """The level "Don't remind again" switches its rule off up to (radar.quiet.add) - the one the store judges a
        switch-off entry at (_judged_at): with what it follows on from, without what a response took off or a
        correlation added. One level for making an entry and judging it."""
        return _judged_at(self.base_severity if self.base_severity is not None else self.severity, self.score,
                          self.factors)

    @property
    def is_system(self) -> bool:
        return self.plugin_id == SYSTEM_PLUGIN


_SEVERITY_SCORE = {Severity.INFO: 10, Severity.LOW: 35, Severity.MEDIUM: 55, Severity.HIGH: 80}


def _severity_for(score: int) -> Severity:
    return Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO


def _shown(base: Severity, score: int, factors: Iterable[tuple[int, str]]) -> Severity:
    """The severity an alert shows. ``base``: the level its rule gave it. An alert that follows on from an earlier
    step (radar.ties) shows what its raised score says, if that is more. A response on record lowers it to at most that
    level - unless the activity went on after the response: then it may be worse."""
    factors = [(int(p), str(t)) for p, t in factors]
    answered = [p for p, t in factors if t.startswith(correlation.RESPONSE_PREFIX)]
    continuing = any(correlation.CONTINUED_MARK in t for _p, t in factors)
    level = base
    if any(t.startswith(ties.TIE_PREFIX) for _p, t in factors):
        level = max(base, _severity_for(score - sum(answered)))
    return (max(level, _severity_for(score)) if continuing      # the response did not end it: may be worse
            else min(level, _severity_for(score)) if answered   # answered: at most the level it had
            else level)


def _worse(was: Severity, was_score: int, level: Severity, score: int, merged: bool = False) -> bool:
    """Is an alert rated ``level`` at ``score`` worse than it was (``was`` at ``was_score``)? A higher level - or, where
    it was High already (no level is higher), and for one merged into another at any level, a score at least WORSE_BY
    higher. (Below High a higher score is no more than a higher level.) The store's one rule, wherever an alert comes
    back for being worse: its rule rates it worse (ingest), a new tie raises it (_apply_ties)."""
    return level > was or ((was >= Severity.HIGH or merged) and score >= was_score + WORSE_BY)


def _finite(value: Any) -> float | None:
    """A plug-in's number as a finite number - None for what is none (text that is no number, NaN, infinite)."""
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _level(value: Any, score: float | None = None) -> Severity:
    """A plug-in's severity as a Severity - one that is none: the level its score stands for, else Low."""
    try:
        return Severity.parse(value)
    except Exception:  # noqa: BLE001  (no level - also a plug-in's object that cannot be written as text)
        return _severity_for(int(score)) if score is not None else Severity.LOW


def _score(f: Finding) -> int:
    """Findings without an explicit score get a representative one for their severity. A score is 0 to 100: one a
    plugin sends past that is kept within it - what the store keeps is cut at 100 anyway (ties.rate), and the same
    finding read again must not look higher than what the alert holds. One that is no number (NaN, text) counts as none."""
    number = None if f.score is None else _finite(f.score)
    return max(0, min(100, int(number))) if number is not None else _SEVERITY_SCORE[_level(f.severity)]


EVIDENCE_ID_FIELDS = ("_key", "Sign-in ID", "Audit ID", "Request ID", "ID")


def _evidence_sig(row: dict) -> str:
    """Identity of an evidence row: its log entry id if it has one (so a re-rendered row - e.g. a shorter
    Result text after an update - replaces the old copy instead of being listed twice), else its content."""
    for name in EVIDENCE_ID_FIELDS:
        if row.get(name):
            return f"{name}={row[name]}"
    return json.dumps(row, sort_keys=True, default=str)


REOPENED_FIELD = "Came back for"
#: in an evidence row, hidden: which decision the entry belongs to, where one decision is logged by several entries
#: (a role given: the directory's entry, PIM's "requested" and "completed"). The rule that makes the row names it -
#: it knows which entries are one decision; the store only counts a decision once (_unheld).
DECISION_FIELD = "_decision"
NOT_ENDED = "did NOT end it"  # in the "Response" field: a response after which the alert's sign-ins went on
# A hidden field (linkify.HIDDEN_PREFIX): the responses (their alert keys) of which the alert was told that they did
# not end it - each is told once (_apply_responses)
TOLD_FIELD = "_Told it did not end it"
# A hidden field, next to "Merged into" (which names that alert by its title, for the reader): the key of the alert it
# was merged into - it stays merged while that one is shown (AlertCenter._settle), whether or not a scan reads it again.
# One merged by 1.0.15 got it once, after the update, where its title names one alert of its plug-in (AlertCenter).
MERGED_KEY_FIELD = "_Merged into (key)"
# ... in SQL: an index on it (AlertCenter) holds the merged alerts only, and finds those merged into one
MERGED_HOST = f"json_extract(fields, '$.\"{MERGED_KEY_FIELD}\"')"
_MERGED = f"status='muted' AND {MERGED_HOST} IS NOT NULL"  # (what that index holds: a query on it says so)
# A hidden field: the keys of the alerts it was merged into and came out of (a JSON list, as text: no key can break it)
# - its rule rated it worse, or the user put it back (reactivate). It is not merged into any of them again; merged into
# another one, the field goes. (Earlier builds of this version kept one key, or the keys one a line: read as well.)
OUT_OF_FIELD = "_Came out of (key)"
# A hidden field: when the user put the alert back among the reminders (reactivate) while a switch-off entry (radar.quiet)
# covered it - as ISO text. It is shown by the user's decision, a later one than that entry's: no entry made before then
# covers it (_entries_for) - an entry made after it does (the user decided again). It carries no note of being switched
# off, and for the merges it is shown, as any alert no entry covers.
PUT_BACK_FIELD = "_Put back while switched off"
# What the store keeps for itself in an alert's fields - the keys of other alerts (the one it is merged into, those it
# came out of, the responses it was told of) and when the user put it back although switched off: no reader sees them,
# Search does not find an alert by them
STORE_KEY_FIELDS = (MERGED_KEY_FIELD, OUT_OF_FIELD, TOLD_FIELD, PUT_BACK_FIELD)
# kv, namespace "core": the switch-off entries (radar.quiet, as Quiet.to_dict) the last scan was handed - looked at for
# what is merged into the alerts they cover (AlertCenter._newly_switched_off), and what a reassessment keeps to
SWITCHED_OFF_SEEN = "switched_off_seen"
# kv, namespace "core": when this version first opened the store (the update from 1.0.15, or a new database) - a switch-off
# entry made before then is one of before the update: the first scan takes it as seen (_newly_switched_off), and it
# brings back nothing hidden before the update (HIDDEN_AT_UPDATE). One without a time it was made counts as made before.
SWITCHED_OFF_UPDATED = "switched_off_updated"
# kv, namespace "core": the alerts merged by 1.0.15 (by their host's title only) got their host's key, where it is known
MERGED_HOSTS_KNOWN = "merged_hosts_known"
# kv, namespace "core": the keys of the alerts others were merged into that nobody was shown at the update - below the
# notification level or context (muted, merged into none), or switched off by an entry made before the update. What is
# merged into them was hidden before the update and stays so (no burst of old alerts): only an entry made after the
# update that switches such an alert off, or the alert judged anew below the level after it, brings it back. An alert
# leaves the list once a scan finds it shown (what is merged into it from then on is as any other merge), or for good
# once that brought back what is merged into it.
HIDDEN_AT_UPDATE = "hidden_at_update"
# kv, namespace "core": the alerts of HIDDEN_AT_UPDATE switched off by an entry made before the update are not known
# until the entries are: added by the first scan (or reassessment) that is handed them
HIDDEN_AT_UPDATE_PENDING = "hidden_at_update_pending"
# kv, namespace "core": where alerts merged by 1.0.15 are left whose alert is not known (MERGED_HOSTS_KNOWN: a title none
# or several carry), the keys of the alerts of their plug-ins nobody was shown at the update (muted, merged into none it is
# known to be in). A finding that names one of those later in the place of an alert hidden at the update keeps it hidden
# (_learn_hosts) - what came after the update does not count. An alert leaves the list once a scan finds it shown.
MUTED_AT_UPDATE = "muted_at_update"
# What an alert keeps of its fields when a newer verdict is taken over (a later finding as high or higher, a
# reassessment): every other field is the new finding's - a line of the old verdict the new one no longer carries
# would contradict it. Kept are what the alert store writes into the alert itself, which no finding carries (a
# response on record, a correlation, the note of a rule switched off, why it came back, was merged, reassessed or
# closed - and on a response's own entry the alerts it answers) ...
KEPT_FIELDS = ("Response", "Correlated with", "Related signals", "Related alerts", quiet_rules.NOTE_FIELD,
               REOPENED_FIELD, "Merged into", MERGED_KEY_FIELD, OUT_OF_FIELD, "Reassessed", "Closed",
               # ... and the known attacker addresses among the alert's evidence: the evidence is collected over the
               # scans, and they say what it holds - a later scan that saw only the sign-ins of its own window names
               # none. (A finding that names some names its own.)
               chains.ATTACKER_ADDRESS_FIELD, TOLD_FIELD, PUT_BACK_FIELD)


#: what the store writes when an alert leaves the reminders - another alert took its place (_settle), an attack chain
#: of an earlier version no longer held ("Reassessed"), RADAR closed an alert (close_stale, retire_chains). An alert
#: that is a reminder again (active, or snoozed) carries none of them: they are no longer true - and one that says
#: "Merged into" is no step of a story (ties.is_step).
ENDED_NOTES = ("Merged into", MERGED_KEY_FIELD, "Reassessed", "Closed")
#: the note on an attack-chain alert of an earlier version that was still open when RADAR started (retire_chains)
CHAINS_RETIRED = ("RADAR no longer raises attack-chain alerts; what follows on from what is now shown on the alert "
                  "itself")
_WHEN = "COALESCE(occurred_at, first_seen)"  # an alert's time (Alert.when) in SQL


def _open_again(fields: dict[str, str]) -> dict[str, str]:
    """The fields of an alert that is a reminder (again): without the notes of a state it has left (ENDED_NOTES)."""
    return {k: v for k, v in fields.items() if k not in ENDED_NOTES}


def _out_of(fields: dict[str, Any]) -> set[str]:
    """The keys of the alerts it came out of (OUT_OF_FIELD): a JSON list - or, as earlier builds kept them, one key
    alone or the keys one a line."""
    value = fields.get(OUT_OF_FIELD)
    if isinstance(value, str) and value.startswith("["):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    if isinstance(value, (list, tuple)):
        return {str(k) for k in value if k}
    return {k for k in str(value or "").split("\n") if k}


def _with_out_of(fields: dict[str, Any], *keys: str) -> dict[str, Any]:
    """The fields with these keys added to those of the alerts it came out of (as they are, where none is new)."""
    held = _out_of(fields)
    new = {k for k in keys if k} - held
    return {**fields, OUT_OF_FIELD: json.dumps(sorted(held | new))} if new else fields


@dataclass(frozen=True)
class _Back:
    """In the last look of a scan (_settle's ``recheck``): the signal an alert was taken out of - it goes back into it
    as into one a finding put in its place."""
    key: str


def _taken_over(old: dict[str, str], new: dict[str, str]) -> dict[str, str]:
    """The fields of an alert that takes over a newer verdict: the new finding's, in its order, then what the alert
    keeps of its own (KEPT_FIELDS) that the new finding does not carry."""
    return {**new, **{k: v for k, v in old.items() if k in KEPT_FIELDS and k not in new}}


def _merges(findings: list[Finding]) -> dict[str, Finding]:
    """What the findings take the place of (Finding.supersedes): the key of each alert -> the finding it is merged into.
    Where several take the place of one, the same one whatever the order they came in: one that nothing among them takes
    the place of, then by key. Of findings that take each other's place (A of B, B of A - or round more of them) one
    stays: the first in that order."""
    gone = {k for f in findings for k in f.supersedes if k != f.key}
    out: dict[str, Finding] = {}
    on: dict[str, str] = {}  # key -> one further along its way in ``out`` (shortened as it is walked)

    def lands(key: str) -> str:
        """Where an alert ends up: merged into one that is merged into ... - the key of the last. (``out`` never goes
        round: what would close a round is left out. Each way walked is shortened to its end: a long chain of
        findings is walked once, not once for each of them.)"""
        walked = []
        while key in on:
            walked.append(key)
            key = on[key]
        for k in walked:
            on[k] = key
        return key

    for f in sorted(findings, key=lambda f: (f.key in gone, f.key, f.title)):
        for key in f.supersedes:
            if key != f.key and key not in out and lands(f.key) != key:
                out[key] = f
                on[key] = f.key
    return out


def _decision_of(row: dict) -> str:
    """The decision a row names (DECISION_FIELD), as text - whatever a plug-in wrote there; '' for none. Text as it
    is; anything else as the store gives it back - JSON, which keeps a tuple as a list and a key as text -, sorted: it
    reads the same before and after the store kept the row. (``row``: one the store keeps - _row: what JSON cannot
    keep, a key of another kind or a value that holds itself, is text there already.)"""
    value = row.get(DECISION_FIELD)
    if isinstance(value, str):
        return value
    mark = json.dumps(json.loads(json.dumps(value, default=str)), sort_keys=True)
    return "" if mark in ("null", "[]", "{}") else mark


def _unheld(old: list[dict], new: list[dict]) -> list[dict]:
    """The rows of ``new`` that ``old`` does not hold, by their log entry's id (see _evidence_sig). A row stored
    before rows carried that id is the same row without it: an update does not make what was seen look new.

    A row that names its decision (DECISION_FIELD) is a further one only if the alert holds no row of that decision:
    a second entry about a decision the user has seen brings nothing back, and of several new rows about one
    decision the first stands for it. (A row the alert holds is taken as the rule names it now: one stored before
    rows named their decision, and read again with it.)"""
    held = {_evidence_sig(r) for r in old}

    def holds(r: dict) -> bool:
        return _evidence_sig(r) in held or json.dumps(
            {k: v for k, v in r.items() if k not in EVIDENCE_ID_FIELDS and not k.startswith("_")}, sort_keys=True,
            default=str) in held

    again = {_evidence_sig(r): r for r in new}
    # (a row held by its content - stored without its entry's id - is its decision's too: its next entry is no new one)
    decided = ({_decision_of(again.get(_evidence_sig(r), r)) for r in old}
               | {_decision_of(r) for r in new if holds(r)}) - {""}
    out = []
    for r in new:
        if holds(r):
            continue
        if _decision_of(r):
            if _decision_of(r) in decided:
                continue
            decided.add(_decision_of(r))
        out.append(r)
    return out


def _count(n: int, one: str, many: str = "") -> str:
    """``n`` and the noun for that many: "1 attempt", "2 attempts" (``many``: where it is not ``one`` + s)."""
    return f"{n} {one if n == 1 else many or one + 's'}"


def _refused(n: int) -> str:
    """The attempts after a response, all refused: "1 attempt since, refused", "3 attempts since, all refused"."""
    return f"{_count(n, 'attempt')} since, {'refused' if n == 1 else 'all refused'}"


def _came_back_for(fresh: list[dict], was: str) -> str:
    """What an alert that comes back for entries it did not hold (_unheld) came back for (REOPENED_FIELD); '' for none.
    ``was``: its status until then, dismissed or snoozed."""
    if not fresh:
        return ""
    return (f"{_count(len(fresh), 'entry', 'entries')} it did not hold when it was "
            f"{'dismissed' if was == DISMISSED else 'snoozed'}: "
            + "; ".join(" ".join(str(r[k]) for k in ("Time", "Activity", "Targets") if r.get(k)) for r in fresh[:3])
            + (" ..." if len(fresh) > 3 else ""))


def _merge_evidence(old: list[dict], new: list[dict], drop: set[str] | frozenset[str] = frozenset()) -> list[dict]:
    """New rows first, then old rows not in ``new`` (and not in ``drop``), newest first, capped."""
    seen: set[str] = set(drop)
    merged: list[dict] = []
    for row in list(new) + list(old):
        sig = _evidence_sig(row)
        if sig not in seen:
            seen.add(sig)
            merged.append(row)
    merged.sort(key=lambda r: str(r.get("Time") or ""), reverse=True)
    return merged[:MAX_EVIDENCE]


def _keys(value: Any) -> list[str]:
    """The alerts a finding takes the place of (Finding.supersedes) by their keys, as text: one key alone too (a user's
    plug-in may give a number for a list); what is no key is left out."""
    if isinstance(value, (str, int, float)):
        return [str(value)]
    try:
        return [str(k) for k in value or () if isinstance(k, (str, int, float))]
    except TypeError:
        return []


def _row(row: dict) -> dict:
    """An evidence row as the store keeps it, whatever a plug-in wrote: its names as text, its time as text, and a
    value JSON cannot hold as text."""
    row = {_text(k): v for k, v in row.items()}
    if not isinstance(row.get("Time", ""), str):
        row["Time"] = _text(row["Time"])
    try:
        json.dumps(row, sort_keys=True, default=str, allow_nan=False)  # (as _evidence_sig reads it)
    except Exception:  # noqa: BLE001  (a name JSON cannot keep within a value - or sort -, a value that holds itself,
        row = {k: v if isinstance(v, str) else _text(v) for k, v in row.items()}  # NaN, one that cannot be written as
    return row                                                                    # text: no JSON the store can read)


def _text(value: Any) -> str:
    """A plug-in's value as text: text as it is, nothing as '', anything else as Python writes it."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return str(value)
    except Exception:  # noqa: BLE001  (a plug-in's object whose __str__ fails)
        return ""


def _plain(value: Any) -> bool:
    """Can the store keep the value in an alert's fields as it is (JSON its own database functions read)?"""
    return value is None or isinstance(value, (str, int)) or (isinstance(value, float) and math.isfinite(value))


def _pairs(value: Any) -> list[tuple[Any, Any]]:
    """What a plug-in gave as a list of pairs (factors, links): the pairs among it."""
    try:
        items = list(value or ())
    except TypeError:
        return []
    out = []
    for x in items:
        if isinstance(x, (list, tuple)) and len(x) == 2:
            out.append((x[0], x[1]))
    return out


def _proof(k: Any) -> ProofKey | None:
    """A key a plug-in gave (ProofKey) as the store keeps it; None for one that is no key."""
    try:
        at = k.at if isinstance(k.at, datetime) else None
        return ProofKey(_text(k.kind), _text(k.value), at, bool(k.own), _text(k.source))
    except AttributeError:
        return None


def _tidy(f: Finding) -> Finding:
    """The finding as the store keeps it - never an error, whatever a plug-in wrote: its key and what it takes the place
    of as text, its evidence rows as _row makes them (what is no row is left out); its texts as text (no title: its
    key), a field value JSON cannot keep (a time, NaN ...) as text; a score that is no number as none, a severity that
    is none from its score; of its factors, links and keys what is one."""
    try:
        rows = list(f.evidence or ())
    except TypeError:
        rows = []
    f.key, f.supersedes = str(f.key), _keys(f.supersedes)
    f.evidence = [_row(r) for r in rows if isinstance(r, dict)]
    score = None if f.score is None else _finite(f.score)
    f.score = None if score is None else int(score)
    f.severity = _level(f.severity, score)
    f.title = _text(f.title) or f.key
    f.summary, f.recommendation, f.rule_id, f.signal = (_text(f.summary), _text(f.recommendation), _text(f.rule_id),
                                                        _text(f.signal))
    try:
        fields = dict(f.fields or {})
    except (TypeError, ValueError):
        fields = {}
    f.fields = {_text(k): v if _plain(v) else _text(v) for k, v in fields.items()}
    f.factors = [(int(n), _text(t)) for n, t in ((_finite(p), t) for p, t in _pairs(f.factors)) if n is not None]
    f.links = [(_text(a), _text(b)) for a, b in _pairs(f.links)]
    subjects = [f.subjects] if isinstance(f.subjects, str) else f.subjects
    try:
        f.subjects = [s for s in subjects or () if isinstance(s, str)]
    except TypeError:
        f.subjects = []
    try:
        f.keys = [k for k in map(_proof, f.keys or ()) if k is not None]
    except TypeError:
        f.keys = []
    f.occurred_at, f.new_entries_reopen = _moment(f.occurred_at), bool(f.new_entries_reopen)
    return f


def _about(alert: Alert) -> set[str]:
    """Who an alert is about, for "repeated": its accounts (UPNs) and the applications it names by their id
    (linkify.APP_ID_FIELD) - never an application by its name: another one may carry it, and an alert that names no
    id (stored before 1.0.15) is not known to be about the same one."""
    return ({s for s in ties.accounts(alert) if not s.startswith(ties.APP_PREFIX)}
            | {f"{ties.APP_PREFIX}#{i}" for i in linkify.app_ids(alert.fields or {})})


def _as_stored(row: Any) -> tuple:
    """What AlertCenter.replace_assessment's ``as_read`` compares, read from the row as stored: when a scan last stored
    a finding for it (only ingest writes last_seen), and its rating and title."""
    return row["last_seen"], row["severity"], row["score"], row["title"]


def _seen_differs(a: Any, b: Any) -> bool:
    """Does the user see the alert otherwise in row ``b`` than in row ``a`` (rows as stored, or mappings of the same
    columns): its level, score and reason lines, its texts, the fields a reader sees (not what the store keeps for
    itself: STORE_KEY_FIELDS), its evidence rows (as a set), its links and time, its status, whether it is a signal?
    That is what "changed" means (changed_at) - a scan that finds an alert again as it was changes none of it."""
    if any(a[c] != b[c] for c in ("severity", "score", "title", "summary", "recommendation", "status", "signal")):
        return True
    if any(json.loads(a[c] or "[]") != json.loads(b[c] or "[]") for c in ("factors", "links")):
        return True
    if _moment(a["occurred_at"]) != _moment(b["occurred_at"]):
        return True

    def read(r: Any) -> dict:
        return {k: v for k, v in json.loads(r["fields"] or "{}").items() if k not in STORE_KEY_FIELDS}

    if read(a) != read(b):
        return True
    if a["evidence"] == b["evidence"]:  # (as written: the same rows in the same order)
        return False

    def rows(r: Any) -> Counter:
        return Counter(json.dumps(x, sort_keys=True, default=str) for x in json.loads(r["evidence"] or "[]"))

    return rows(a) != rows(b)


def _merged_by_key(row: Any) -> bool:
    """Is the alert (its row: status, fields) merged into another that the store knows by its key?"""
    fields = json.loads(row["fields"] or "{}")
    return row["status"] == MUTED and bool(fields.get("Merged into")) and bool(fields.get(MERGED_KEY_FIELD))


def _on_rounds(store: Store) -> set[str]:
    """The keys of the alerts merged round to themselves by their hosts' keys (a merges into b, b into a - or round
    more of them): an earlier version's titles may say so. Each alert is walked once."""
    up: dict[str, str] = {}
    for r in store.query(f"SELECT key, status, fields FROM alerts INDEXED BY ix_alerts_merged_into WHERE {_MERGED}"):
        if _merged_by_key(r):
            up[r["key"]] = str(json.loads(r["fields"])[MERGED_KEY_FIELD])
    walked: dict[str, str] = {}  # key -> the alert whose walk reached it first
    found: set[str] = set()
    for start in up:
        way, node = [], start
        while node in up and node not in walked:
            walked[node] = start
            way.append(node)
            node = up[node]
        if walked.get(node) == start:  # (this walk came back to an alert of its own: one on its way)
            found.update(way[way.index(node):])
    return found


def _kept(store: Store, name: str, kind: type | tuple[type, ...] | None = None) -> Any:
    """What the store keeps of its own under ``name`` (kv, namespace "core") - as this module writes it (of ``kind``,
    where given): one of another shape (an earlier build's, edited by hand, no JSON) counts as none: None."""
    try:
        value = store.kv_get("core", name)
    except (TypeError, ValueError):
        return None
    return value if kind is None or isinstance(value, kind) else None


def _kept_time(store: Store, name: str) -> datetime | None:
    """A time the store keeps of its own (_kept: ISO text, with its zone) - None for one that is none."""
    try:
        value = datetime.fromisoformat(_kept(store, name, str) or "")
    except ValueError:
        return None
    return value if value.tzinfo is not None else None


def _order_kept(new: list, old: list) -> list:
    """``new`` - or ``old`` where that holds the same in another order: what a reader sees does not change for its order
    alone (a list an earlier version wrote in the order it read the alerts in, read again at the update)."""
    return old if len(new) == len(old) and Counter(map(repr, new)) == Counter(map(repr, old)) else new


def _judged_at(base: Severity, score: int, factors: Iterable[tuple[int, str]]) -> Severity:
    """The level a switch-off entry (radar.quiet) is judged at: the one the alert shows with its ties (radar.ties) - by
    its rule's lines and its ties, not by what a response or a correlation made of it (worked out afresh once a scan's
    findings are stored: the same scan twice is one judgement). The same wherever an entry is judged: a finding read
    (ingest), a new tie (_apply_ties), the alert as stored (_switched_off) - and where one is made: "Don't remind again"
    on an alert switches its rule off up to this level of it (Alert.quiet_level)."""
    factors = [(int(p), str(t)) for p, t in factors]
    added = [(p, t) for p, t in factors if t.startswith((correlation.RESPONSE_PREFIX, *correlation.REASON_PREFIXES))]
    return _shown(base, int(score) - sum(p for p, _t in added), [x for x in factors if x not in added])


def _made_after(q: Any, at: datetime) -> bool:
    """Was the switch-off entry made after ``at``? By the time it was made, which stays when the entry is edited later
    (its end moved, held to an application's id - quiet.pin). One that says no time it was made (radar.quiet takes its
    end for it) counts as made before."""
    since, until = _moment(getattr(q, "since", None)), _moment(getattr(q, "until", None))
    return since is not None and (until is None or since < until) and since > at


def _entries_for(quiet: list[Any] | None, fields: dict[str, Any]) -> list[Any] | None:
    """The switch-off entries that can cover an alert (its ``fields``): all of them - but for one the user put back
    while an entry covered it (PUT_BACK_FIELD), only those made after that. (None: the entries are not known.)"""
    at = _moment(fields.get(PUT_BACK_FIELD))
    if quiet is None or at is None:
        return quiet
    return [q for q in quiet if _made_after(q, at)]


def _switched_off(row: Any, quiet: list[Any] | None, now: datetime) -> bool:
    """Does a switch-off entry (radar.quiet) cover the alert as stored: its rule, whom it is about, the level it is judged
    at (_judged_at: its rule's, or what its ties raised it to)? (The alert, not what one finding of it was rated: the
    answer does not change with the reading.) ``quiet`` None: the entries are not known yet (no scan of this version
    was handed them) - the alert's note says it. One the user put back while an entry covered it is covered only by an
    entry made after that (_entries_for). ``row``: its rule_id, severity, score, factors, fields, subjects, signal."""
    fields = json.loads(row["fields"] or "{}")
    if row["signal"]:
        return False
    quiet = _entries_for(quiet, fields)
    if quiet is None:
        return quiet_rules.NOTE_FIELD in fields
    level = _judged_at(Severity(row["severity"]), row["score"] or 0, json.loads(row["factors"] or "[]"))
    return quiet_rules.match(quiet, row["rule_id"], json.loads(row["subjects"] or "[]"), level, now,
                             fields) is not None


class AlertCenter:
    def __init__(self, store: Store):
        self._store = store
        self._lock = threading.RLock()
        if _kept(store, SCORES_TO_FIT):  # once, for a database of an earlier version (see ties.refit)
            with store.transaction():
                for row in store.query("SELECT id, score, factors FROM alerts WHERE score<=0 OR score>=100"):
                    fitted = ties.refit(row["score"], json.loads(row["factors"] or "[]"))
                    if fitted is not None:
                        store.execute("UPDATE alerts SET factors=? WHERE id=?",
                                      (json.dumps([list(x) for x in fitted]), row["id"]))
                store.kv_delete("core", SCORES_TO_FIT)
        # what is merged into an alert is found by the key of that alert (_merged_into): only the merged alerts are in it
        store.execute(f"CREATE INDEX IF NOT EXISTS ix_alerts_merged_into ON alerts({MERGED_HOST}) WHERE {_MERGED}")
        if not _kept(store, MERGED_HOSTS_KNOWN):  # once, after the update from 1.0.15 (or a new database):
            with store.transaction():
                # an alert merged by 1.0.15 gets the key of the alert of its plug-in that carries the title it names - if
                # exactly one other does (one pass over the alerts; one whose title names none or several keeps none)
                titles: dict[tuple[str, str], list[str]] = {}  # (three tell whether one other carries it)
                for row in store.query("SELECT key, plugin_id, title FROM alerts"):
                    keys = titles.setdefault((row["plugin_id"], row["title"]), [])
                    if len(keys) < 3:
                        keys.append(row["key"])
                merged = store.query("SELECT key, plugin_id, fields FROM alerts WHERE status=? AND fields LIKE ?",
                                     (MUTED, '%"Merged into"%'))
                unknown: set[str] = set()  # (the plug-ins of those left without it)
                for row in merged:
                    fields = json.loads(row["fields"] or "{}")
                    hosts = [k for k in titles.get((row["plugin_id"], str(fields.get("Merged into") or "")), ())
                             if k != row["key"]]
                    if not fields.get("Merged into") or fields.get(MERGED_KEY_FIELD):
                        continue
                    if len(hosts) == 1:
                        store.execute("UPDATE alerts SET fields=? WHERE key=?",
                                      (json.dumps({**fields, MERGED_KEY_FIELD: hosts[0]}), row["key"]))
                    else:
                        unknown.add(row["plugin_id"])
                if unknown:  # (what a later finding may name them in the place of: hidden at the update or not)
                    marks = ",".join("?" * len(unknown))
                    store.kv_set("core", MUTED_AT_UPDATE, sorted(
                        r["key"] for r in store.query(f"SELECT key, status, fields FROM alerts WHERE status=? AND "
                                                      f"plugin_id IN ({marks})", (MUTED, *sorted(unknown)))
                        if not _merged_by_key(r)))
                # what is merged into an alert nobody is shown now - muted, and merged into none it is known to be in -
                # was hidden before the update and stays so (HIDDEN_AT_UPDATE); so does what is merged into one switched
                # off by an entry made before now, once a scan is handed the entries (HIDDEN_AT_UPDATE_PENDING)
                hidden = [r["key"] for r in store.query(
                    f"SELECT key, status, fields FROM alerts WHERE key IN (SELECT {MERGED_HOST} FROM alerts INDEXED BY "
                    f"ix_alerts_merged_into WHERE {_MERGED})") if r["status"] == MUTED and not _merged_by_key(r)]
                # ... and what is merged round to itself (each one into the next, the last into the first): nobody saw
                # any of it either (_settle leaves such a round as it is)
                store.kv_set("core", HIDDEN_AT_UPDATE, sorted({*hidden, *_on_rounds(store)}))
                if merged:
                    store.kv_set("core", HIDDEN_AT_UPDATE_PENDING, True)
                # what an open alert came back for, as 1.0.15 wrote it, may not be why it is on screen: it kept it when
                # the alert came back again for another reason (rated worse). Which one it is cannot be told - an open
                # alert's card begins with it (ui.details), so it goes; one in the history keeps it, as it is
                for row in store.query("SELECT id, fields FROM alerts WHERE status IN (?,?) AND fields LIKE ?",
                                       (ACTIVE, SNOOZED, f"%{json.dumps(REOPENED_FIELD)}%")):
                    fields = json.loads(row["fields"] or "{}")
                    if fields.pop(REOPENED_FIELD, None) is not None:
                        store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(fields), row["id"]))
                # the entries made before now that the first scan of this version is handed count as seen; one made
                # after it is looked at (_newly_switched_off). (What the last scan was handed is not known yet: a
                # reassessment before the first scan judges by the notes the alerts carry - _entries_kept.)
                store.kv_delete("core", SWITCHED_OFF_SEEN)
                store.kv_set("core", SWITCHED_OFF_UPDATED, _iso(utcnow()))
                store.kv_set("core", MERGED_HOSTS_KNOWN, True)
        # What is kept of the store in memory - each changed only once the store has it -, read again whenever the store
        # undoes what was written (_forget): also a transaction of a caller's that this one's writes were part of (a
        # delivery whose save fails - App.deliver)
        self._hidden: set[str] | None = None  # HIDDEN_AT_UPDATE, as read (_hidden_at_update)
        self._muted: set[str] | None | bool = False  # MUTED_AT_UPDATE, as read (False: not read yet)
        self._updated_at: datetime | None | bool = False  # SWITCHED_OFF_UPDATED, as read (False: not read yet)
        store.on_rollback(self._forget)

    def _forget(self) -> None:
        """The store undid what was written (Store.on_rollback): what is kept of it in memory is read again."""
        self._hidden, self._muted, self._updated_at = None, False, False

    @contextmanager
    def _together(self):
        """What a scan, a reassessment or a settle outside a scan writes is written together (Store.transaction) - or,
        when something fails partway (a full disk for a moment), none of it: a switch-off entry never counts as looked
        at (SWITCHED_OFF_SEEN) without what it brings back. (What is kept of the store in memory is read again then:
        _forget.)"""
        with self._store.transaction():
            yield

    # ------------------------------------------------------------ the update: what was hidden before it
    def _updated(self) -> datetime | None:
        """When this version first opened the store (SWITCHED_OFF_UPDATED); None where that is not known."""
        if self._updated_at is False:
            self._updated_at = _kept_time(self._store, SWITCHED_OFF_UPDATED)
        return self._updated_at  # type: ignore[return-value]

    def _after_update(self, q: Any) -> bool:
        """Was the switch-off entry made after the update (SWITCHED_OFF_UPDATED)? By the time it was made, which stays
        when the entry is edited later (its end moved, held to an application's id - quiet.pin). One that says no time
        it was made (radar.quiet takes its end for it) counts as made before."""
        since, until = getattr(q, "since", None), getattr(q, "until", None)
        if not isinstance(since, datetime) or (isinstance(until, datetime) and since >= until):
            return False
        updated = self._updated()
        return updated is None or _parse(_iso(since)) >= updated

    def _hidden_at_update(self) -> set[str]:
        """HIDDEN_AT_UPDATE, as a set (read once)."""
        if self._hidden is None:
            self._hidden = {k for k in _kept(self._store, HIDDEN_AT_UPDATE, list) or () if isinstance(k, str)}
        return self._hidden

    def _set_hidden(self, add: Iterable[str] = (), drop: Iterable[str] = ()) -> None:
        hidden = self._hidden_at_update()
        new = (hidden | set(add)) - set(drop)
        if new != hidden:
            self._store.kv_set("core", HIDDEN_AT_UPDATE, sorted(new))
            self._hidden = new

    def _muted_at_update(self) -> set[str] | None:
        """MUTED_AT_UPDATE, as a set (read once); None where the update kept none (no alert was left without the key
        of the one it is in - a new database -, or one of another shape)."""
        if self._muted is False:
            kept = _kept(self._store, MUTED_AT_UPDATE, list)
            self._muted = None if kept is None else {k for k in kept if isinstance(k, str)}
        return self._muted  # type: ignore[return-value]

    def _shown_since(self, keys: Iterable[str]) -> None:
        """These were found shown: they leave MUTED_AT_UPDATE."""
        muted = self._muted_at_update()
        if muted and (gone := muted & set(keys)):
            self._store.kv_set("core", MUTED_AT_UPDATE, sorted(muted - gone))
            self._muted = muted - gone

    def _hidden_by_entries(self, quiet: list[Any] | None, now: datetime) -> None:
        """Once the switch-off entries are known after the update (HIDDEN_AT_UPDATE_PENDING): the alerts others are
        merged into that an entry made before the update switches off join HIDDEN_AT_UPDATE."""
        if quiet is None or not _kept(self._store, HIDDEN_AT_UPDATE_PENDING):
            return
        before = [q for q in quiet if not self._after_update(q)]
        if before:
            hosts = self._store.query(
                f"SELECT key, rule_id, severity, score, factors, fields, subjects, signal FROM alerts WHERE key IN "
                f"(SELECT {MERGED_HOST} FROM alerts INDEXED BY ix_alerts_merged_into WHERE {_MERGED})")
            self._set_hidden(add=[r["key"] for r in hosts if _switched_off(r, before, now)])
        self._store.kv_delete("core", HIDDEN_AT_UPDATE_PENDING)

    def _learn_hosts(self, merges: dict[str, Any], quiet: list[Any] | None, now: datetime,
                     muted_before: set[str] | frozenset[str] = frozenset()) -> None:
        """An alert 1.0.15 merged into another by that one's title alone - a title that changed since (a campaign's
        names its count of accounts), so the update could not tell which alert it is in: a finding that takes its place
        names its alert. Named while that one is shown (as the scan leaves it: looked at once the scan's merges are
        settled), it is merged into it by its key from now on - stays while that one is shown, keeps it in the history.
        Nobody saw it before the update: named in the place of an alert hidden at the update and not shown since -
        muted then (MUTED_AT_UPDATE; where the update kept none, muted before this scan: ``muted_before``, merged into
        none), or switched off by an entry made before the update (``quiet``: the entries, None while not known) -, it
        gets that one's key and stays hidden as what was merged into an alert hidden at the update (HIDDEN_AT_UPDATE).
        Named in the place of one that is not shown for what came after the update (made since, this very scan made it
        context, an entry made since switches it off), it stays as it was - merged by the title, out of sight: what came
        after the update says nothing of what the user saw before it, and the alerts merged into that one since are not
        held by it (a later finding that names it while that alert is shown gives it the key)."""
        keys = sorted(k for k, f in merges.items() if isinstance(f, Finding) and f.key != k)
        before = [q for q in quiet if not self._after_update(q)] if quiet is not None else None
        updated, muted = self._updated(), self._muted_at_update()
        if muted is None:
            muted = muted_before
        hidden: list[str] = []
        for i in range(0, len(keys), 500):
            part = keys[i:i + 500]
            for r in self._store.query(f"SELECT id, key, fields FROM alerts WHERE status=? AND key IN "
                                       f"({','.join('?' * len(part))})", (MUTED, *part)):
                fields = json.loads(r["fields"] or "{}")
                if not fields.get("Merged into") or fields.get(MERGED_KEY_FIELD):
                    continue
                into = merges[r["key"]].key
                host = self._store.query_one("SELECT key, rule_id, severity, score, factors, status, fields, subjects, "
                                             "signal, first_seen FROM alerts WHERE key=?", (into,))
                if host is None or self._leads_to(into, r["key"]):
                    continue  # (one merged into it, through others or not: the merge before the scan stands - _settle)
                made_since = updated is not None and _parse(host["first_seen"]) >= updated
                if self._shown_as_stored(into, quiet, now):
                    hidden_then = False
                elif not made_since and (into in muted or (before is not None and _switched_off(host, before, now))):
                    hidden_then = True
                else:
                    continue
                self._store.execute("UPDATE alerts SET fields=? WHERE id=?",
                                    (json.dumps({**fields, MERGED_KEY_FIELD: into}), r["id"]))
                if hidden_then:
                    hidden.append(into)
        self._set_hidden(add=hidden)

    def _shown_as_stored(self, key: str, quiet: list[Any] | None, now: datetime) -> bool:
        """Is the alert shown as it is stored: not switched off (``quiet``; None: by its note), in the reminders, snoozed
        or dismissed - or merged into one that is? Each alert on the way is read once."""
        seen: set[str] = set()
        while key and key not in seen:
            seen.add(key)
            r = self._store.query_one("SELECT key, rule_id, severity, score, factors, status, fields, subjects, signal "
                                      "FROM alerts WHERE key=?", (key,))
            if r is None or _switched_off(r, quiet, now):
                return False
            if r["status"] != MUTED:
                return True
            if not _merged_by_key(r):
                return False
            key = str(json.loads(r["fields"] or "{}").get(MERGED_KEY_FIELD) or "")
        return False

    def _leads_to(self, key: str, target: str) -> bool:
        """Does the way along the merges by key from ``key`` reach ``target`` (an alert merged into it, through others
        or not)? Each alert is read once: a round on the way ends it."""
        seen: set[str] = set()
        while key and key not in seen:
            if key == target:
                return True
            seen.add(key)
            r = self._store.query_one("SELECT status, fields FROM alerts WHERE key=?", (key,))
            fields = json.loads(r["fields"] or "{}") if r is not None and r["status"] == MUTED else {}
            key = str(fields.get(MERGED_KEY_FIELD) or "") if fields.get("Merged into") else ""
        return False

    def _entries_kept(self) -> list[Any] | None:
        """The switch-off entries the last scan was handed (SWITCHED_OFF_SEEN); None before a scan of this version was."""
        kept = _kept(self._store, SWITCHED_OFF_SEEN, list)
        if kept is None:
            return None
        return [q for d in kept if isinstance(d, dict) and (q := quiet_rules.Quiet.from_dict(d))]

    # ------------------------------------------------------------ ingest
    def ingest(self, plugin_id: str, findings: Iterable[Finding],
               min_severity: Severity = Severity.LOW, now: datetime | None = None,
               quiet: Iterable[Any] | None = None) -> list[Alert]:
        """Persist findings. Returns alerts that just became active and should pop up. ``quiet``: what the user
        switched off (radar.quiet) - a finding it covers is kept and logged, but does not come up. (None: none handed
        - a note of RADAR's own: nothing is switched off for it, and what the scans were handed stays as it was.)

        A finding's keys are added to what its alert holds; then what each alert follows on from (radar.ties) is
        looked for among the alerts around it, both ways, and its rating follows from its ties.

        What the findings take the place of is merged once all of them are stored, and what was merged into an alert
        the scan changed is looked at again (_settle): in whatever order a scan reports them, the same alerts end merged
        into the same one - and an alert the scan merges is neither brought back nor announced by it."""
        now = now or utcnow()
        quiet = None if quiet is None else list(quiet)
        findings = [_tidy(f) for f in findings]  # (a key is text, as the store keeps it: a plug-in may give a number)
        merges = _merges(findings)
        findings = self._earlier_first(findings)
        popped: list[int] = []
        touched: list[int] = []
        # what this scan announces (key -> id, what it came back for) - one a finding takes the place of only if it is
        # not merged after all (_settle)
        told: dict[str, tuple[int, str]] = {}
        before: dict[str, str] = {}    # key -> its status before this scan ('' for one this scan stores first)
        # key -> how its rule had rated it before this scan (its level, its own score), whether it was merged and into
        # which alert ('' where that is not known); None for one this scan stores first. A second finding of the same
        # key in one scan is judged against it as the first one is - not against what the first one made of it: the
        # order does not matter.
        prior: dict[str, tuple[Severity, int, bool, str] | None] = {}
        showed: dict[str, tuple[Severity, int, str]] = {}  # key -> what one with a tie showed before this scan
        held: dict[str, list[dict]] = {}       # key -> the evidence it held before this scan (as ``prior``)
        came_back: dict[str, list[dict]] = {}  # key -> the entries it did not hold that the scan's findings of it bring
        worse: set[str] = set()        # what this scan brings back rated worse
        muted_before: set[str] = set()  # what was muted before this scan, merged into none (_learn_hosts)
        looked: dict[int, Any] = {}    # id -> the row of an alert the findings read, as it was before this scan
        with self._lock, self._together():
            self._hidden_by_entries(quiet, now)  # (the first scan handed the entries after the update: as they were)
            for f in findings:
                sev = Severity.parse(f.severity)
                row = self._store.query_one("SELECT * FROM alerts WHERE key=?", (f.key,))
                if row is not None:
                    looked.setdefault(row["id"], row)
                score = _score(f)
                subjects = correlation.subjects_from(f.fields, f.subjects)
                # switched off for it (radar.quiet)? At the level it shows with the ties it has (radar.ties, _judged_at)
                # - as a new tie is judged (_apply_ties), and the alert as stored when what is merged into it is looked
                # at (_switched_off): one an earlier step raised past what the entry covers is not switched off,
                # read again or not (the same scan twice: one judgement, not the note written back and taken away). As
                # the scan stores it: the earlier steps the scan reports are stored first (_earlier_first), and one read
                # lower than its rule rated it before keeps that rating (keep_new below) - it is judged by that, tie or
                # not (a tie that adds nothing to it is no other judgement than none). By its rule's lines and its ties,
                # as a finding is: not by what a response or a correlation made of it, which this scan may change after
                # (the same scan twice: one judgement)
                old = Alert.from_row(row) if row is not None else None
                pairs = self._ties_with_earlier(f.key) if old is not None else []
                judged = sev
                if old is not None and not f.signal:
                    own = ties.own_score(old.score, old.factors)
                    if score < own:
                        lines = [(p, t) for p, t in old.factors if not str(t).startswith(
                            (ties.TIE_PREFIX, correlation.RESPONSE_PREFIX, *correlation.REASON_PREFIXES))]
                        judged = _judged_at(max(ties.level(old), sev), *ties.rate(own, lines, pairs))
                    elif pairs:
                        judged = _judged_at(sev, *ties.rate(score, f.factors, pairs))
                # (one the user put back while an entry covered it: only an entry made after that - _entries_for)
                off = None if f.signal or not quiet else quiet_rules.match(
                    _entries_for(quiet, old.fields) if old is not None else quiet, f.rule_id, subjects, judged, now,
                    f.fields)
                if off is not None and sev >= min_severity:
                    f.fields = {**f.fields, quiet_rules.NOTE_FIELD: off.note()}
                if old is None:
                    before.setdefault(f.key, "")
                    prior.setdefault(f.key, None)
                    status = ACTIVE if sev >= min_severity and not f.signal and off is None else MUTED
                    new_id = self._store.execute(
                        "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, summary, recommendation,"
                        " fields, evidence, links, occurred_at, first_seen, last_seen, status, score, factors,"
                        " subjects, signal, changed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (f.key, plugin_id, f.rule_id, int(sev), f.title, f.summary, f.recommendation,
                         json.dumps(f.fields), json.dumps(f.evidence[:MAX_EVIDENCE], default=str),
                         json.dumps([list(x) for x in f.links]), _iso(f.occurred_at), _iso(now), _iso(now), status,
                         score, json.dumps([list(x) for x in f.factors]), json.dumps(subjects), f.signal, _iso(now)),
                    )
                    if status == ACTIVE:
                        told[f.key] = (new_id, "")
                        if f.key not in merges:
                            popped.append(new_id)
                    touched.append(new_id)
                    self._keep_keys(f.key, f.keys)
                    continue
                if f.key not in before and old.status == MUTED and not _merged_by_key(row):
                    muted_before.add(f.key)
                before.setdefault(f.key, old.status)
                held.setdefault(f.key, old.evidence)
                old_sev = old.base_severity if old.base_severity is not None else old.severity
                # the level stored from now on: the higher of its rule's two readings - its own, not what a partner made
                # of a signal (radar.correlation, ties.level): that is worked out afresh once it is stored (the same
                # finding read again is then what it was the first time - no tie is made that its own level does not make)
                new_sev = max(ties.level(old), sev)
                status, snooze_until = old.status, row["snooze_until"]
                # what its rule gave it so far: its stored score without what a tie, a response or a correlation added or
                # took off (the lines of each say so - ties.own_score)
                own = ties.own_score(old.score, old.factors)
                # one merged into another (_settle) is out as a dismissed one is: it comes back when its rule rates it
                # worse than it had, not each time it is read again. One muted below the threshold comes back once it
                # reaches it.
                if f.key not in prior:
                    merged = old.status == MUTED and bool(old.fields.get("Merged into"))
                    prior[f.key] = (old_sev, own, merged, str(old.fields.get(MERGED_KEY_FIELD) or "") if merged else "")
                    if ties.tie_points(old.factors) > 0:
                        showed[f.key] = (old.severity, old.score, old.title)
                was_sev, was_own, merged_away, was_in = prior[f.key] or (old_sev, own, False, "")
                out_of = ""  # the alert it was merged into, when it comes out of it now
                # Worse (_worse): its rule rates it at a higher level than it had - or, where its rule rated it High
                # already (no level is higher: an attack raised at 70 that then got past the password is reported at
                # 100), and for one merged into another at any level, at a score at least WORSE_BY higher. Its own rating
                # either way, not what a tie, a response or a correlation made of it. Than it had before this scan: the
                # first finding of a scan may have rated it already.
                escalated = sev >= min_severity and not f.signal and _worse(was_sev, was_own, sev, score, merged_away)
                # ... unless a tie had raised it (radar.ties) and it shows exactly what it showed - level, score and
                # title: a High 100 alert whose rule reaches by itself what its tie had made of it is the alert the user
                # saw, with nothing else to see. (Anything it shows otherwise counts as before, by its own rating: what
                # it showed may hold points nobody was told of. Not one merged into another: nobody was shown it.)
                if escalated and f.key in showed and not merged_away:
                    lines = [(int(p), str(t)) for p, t in old.factors
                             if str(t).startswith((correlation.RESPONSE_PREFIX, *correlation.REASON_PREFIXES))]
                    shows, shows_for = ties.rate(score + sum(p for p, _t in lines), [*f.factors, *lines], pairs)
                    escalated = (_shown(sev, shows, shows_for), shows, f.title) != showed[f.key]
                # worse than what the user was shown before this scan (not one muted below the threshold that reaches
                # it, nor one this scan stores first: never shown) - what got worse is not merged into an alert the user
                # dismissed or snoozed (_settle)
                got_worse = escalated and (before[f.key] in (DISMISSED, SNOOZED, ACTIVE) or merged_away)
                # a decision the user has not seen yet (the same admin's next role assignment that day): what the
                # alert already holds - the same entries read again - brings nothing back. As it was before this scan,
                # as its rating is: a second finding of the key in the scan adds what it holds besides to what the first
                # brought - it takes none of it away, and the same finding twice is the same finding once
                if (f.new_entries_reopen and not f.signal and before[f.key] in (DISMISSED, SNOOZED)
                        and new_sev >= min_severity):
                    rows = {_evidence_sig(r): r for r in [*came_back.get(f.key, ()), *f.evidence]}
                    came_back[f.key] = _unheld(held[f.key], list(rows.values()))
                fresh = came_back.get(f.key, [])
                touched.append(old.id)
                back = False  # put back on screen by this finding
                if f.signal:
                    # a signal only becomes active through correlation; a finding that used to be an alert and is a
                    # signal from now on (a report ...) leaves the reminders
                    if not old.signal:
                        self._store.execute("UPDATE alerts SET signal=? WHERE id=?", (f.signal, old.id))
                        if old.status in (ACTIVE, SNOOZED):
                            status, snooze_until = MUTED, None
                elif off is None and (got_worse or (old.status == MUTED and not merged_away and sev >= min_severity)
                                      or fresh):
                    # got worse (or crossed the notification threshold, or holds a decision not seen yet): back on
                    # screen with attention - a snooze ends early, a dismissed reminder returns, an open one is shown
                    # again (it may be hidden). (One this scan merges into another leaves again below: not announced.)
                    status, snooze_until, back = ACTIVE, None, True
                    if got_worse:
                        worse.add(f.key)
                    if merged_away:  # out of the merge, rated worse: it is not merged into that alert again (_settle)
                        out_of = was_in
                    told[f.key] = (old.id, _came_back_for(fresh, before[f.key]))
                    if f.key not in merges:
                        popped.append(old.id)
                        self._store.execute("UPDATE alerts SET seen_at=NULL WHERE id=?", (old.id,))
                # the explanation of the highest score is kept: its title, summary, factors - and its fields, which
                # name what the score is about (a lower finding's "Risk score 0/100" under a score of 100 contradicts it).
                # A newer one as high or higher is the explanation from now on, with its fields only: what the old one
                # said and it no longer does would contradict it (what the store wrote itself stays: KEPT_FIELDS).
                # (Compared with the old one's own score: what a tie, a response or a correlation added or took off is no
                # rule's - it is added again from what is on record.)
                keep_new = score >= own
                # stored as context (a signal) and read as an alert of its own: an alert from now on, in every respect
                # (the signal mark goes in the update below) - what partners made of the context is no part of it
                no_signal = bool(old.signal) and not f.signal
                partner_lines = correlation.REASON_PREFIXES if no_signal else ()
                stored_score, stored_factors = old.score, old.factors
                if keep_new:
                    fields = _taken_over(old.fields, f.fields)
                    # what a tie, a response or a correlation added stays on it meanwhile - each is worked out afresh
                    # once the scan's findings are stored (_tie_around, _apply_responses, _correlate_signal): until then
                    # the alert reads as it did, with its rule's new rating (the merges are decided on it - _settle -, a
                    # signal's partners among them: an alert read again unchanged is no other partner than unread)
                    carried = [(int(p), str(t)) for p, t in old.factors
                               if str(t).startswith((correlation.RESPONSE_PREFIX, *correlation.REASON_PREFIXES))
                               and not str(t).startswith(partner_lines)]
                    stored_score, stored_factors = ties.rate(score + sum(p for p, _t in carried),
                                                             [*f.factors, *carried], pairs)
                else:
                    fields = dict(old.fields)
                    if quiet_rules.NOTE_FIELD in f.fields:
                        fields[quiet_rules.NOTE_FIELD] = f.fields[quiet_rules.NOTE_FIELD]
                    if no_signal:
                        gone = [(p, t) for p, t in old.factors if str(t).startswith(partner_lines)]
                        stored_score = max(0, old.score - sum(int(p) for p, _t in gone))
                        stored_factors = [x for x in old.factors if not str(x[1]).startswith(partner_lines)]
                if no_signal:
                    fields.pop("Correlated with", None)
                if off is None:
                    fields.pop(quiet_rules.NOTE_FIELD, None)  # no longer switched off (or worse than what was)
                if status in (ACTIVE, SNOOZED):  # a reminder (again): that it was merged, reassessed, closed is past
                    fields = _open_again(fields)
                fields = _with_out_of(fields, out_of)  # (with the ones it came out of before)
                # what it came back for (its title may still name the first decision) - not one this scan merges.
                # One that comes back for another reason (rated worse) no longer says what it came back for before.
                if back and f.key not in merges:
                    fields.pop(REOPENED_FIELD, None)
                if fresh and status == ACTIVE and f.key not in merges:
                    fields[REOPENED_FIELD] = _came_back_for(fresh, before[f.key])
                merged_subjects = sorted(set(old.subjects) | set(correlation.subjects_from({**fields, **f.fields}, f.subjects)))
                if merged_subjects != sorted(old.subjects):  # e.g. alerts created before a field was renamed
                    self._store.execute("UPDATE alerts SET subjects=? WHERE id=?", (json.dumps(merged_subjects), old.id))
                # an alert begins with its earliest event - also one read late (a later scan adds an earlier sign-in):
                # what is linked as a response to it counts from there (_apply_responses)
                occurred = (min(_parse(_iso(old.occurred_at)), _parse(_iso(f.occurred_at))) if old.occurred_at and f.occurred_at
                            else old.occurred_at or f.occurred_at)
                self._store.execute(
                    "UPDATE alerts SET severity=?, title=?, summary=?, recommendation=?, fields=?, evidence=?,"
                    f" links=?, occurred_at=?, last_seen=?, {STATUS_IF_UNCHANGED}, {SNOOZE_IF_UNCHANGED}, score=?,"
                    " factors=?, signal=CASE WHEN ? THEN '' ELSE signal END WHERE id=?",
                    (int(new_sev), f.title if keep_new else old.title, (f.summary if keep_new else old.summary) or old.summary,
                     f.recommendation or old.recommendation,
                     json.dumps(fields),
                     # a summary lists what it is made of NOW (its steps), anything else collects what it saw
                     json.dumps(f.evidence[:MAX_EVIDENCE] if plugin_id == correlation.SUMMARY_PLUGIN and f.evidence
                                else _merge_evidence(old.evidence, f.evidence), default=str),
                     json.dumps([list(x) for x in (f.links or old.links)]), _iso(occurred), _iso(now),
                     old.status, status, old.status, snooze_until, stored_score,
                     json.dumps([list(x) for x in stored_factors]), int(no_signal), old.id),
                )
                self._keep_keys(f.key, f.keys)
            changed = [f.key for f in findings] + self._newly_switched_off(quiet, now)
            # (a delivery without the entries - a note of RADAR's own - switches nothing off)
            popped.extend(self._settle_all(merges, changed, touched, min_severity, quiet, quiet or [], quiet is not None,
                                           now, before, worse, told))
            self._learn_hosts(merges, quiet, now, muted_before)  # (as the scan leaves the alerts)
            self._mark_changes(looked, now)
            # (what the user dismissed or snoozed meanwhile does not pop up)
            return [a for a in (self.get(i) for i in dict.fromkeys(popped)) if a and a.status == ACTIVE]

    def _mark_changes(self, before: dict[int, Any], now: datetime) -> None:
        """The alerts a scan or a reassessment read (``before``: id -> its row before): one the user sees otherwise now
        changed now (changed_at); one that is as it was keeps the time it last changed - also where what the scan wrote
        moved it and back (a rating worked out afresh). Found again as it was, an alert has not changed: what closes
        by itself after so many days unchanged (close_stale) counts from its last change, not from the last scan."""
        ids = list(before)
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            for r in self._store.query(f"SELECT * FROM alerts WHERE id IN ({','.join('?' * len(part))})", tuple(part)):
                was = before[r["id"]]
                at = _iso(now) if _seen_differs(was, r) else was["changed_at"]
                if r["changed_at"] != at:
                    self._store.execute("UPDATE alerts SET changed_at=? WHERE id=?", (at, r["id"]))

    def _earlier_first(self, findings: list[Finding]) -> list[Finding]:
        """The findings in the order they are stored: one whose alert follows on from another the scan reports (a tie
        on record, radar.ties) after that one - it is read with that one's rating as the scan stores it (the level its
        ties give it is what a switch-off entry is judged at), in whatever order the plug-in reported them. Else as
        reported. (A round of ties - none is made - is left as reported.)"""
        keys = list(dict.fromkeys(f.key for f in findings))
        in_scan, later_of = set(keys), {}
        for i in range(0, len(keys), 500):
            part = keys[i:i + 500]
            for r in self._store.query(f"SELECT alert_key, earlier_key FROM alert_ties WHERE alert_key IN "
                                       f"({','.join('?' * len(part))})", tuple(part)):
                if r["earlier_key"] in in_scan and r["earlier_key"] != r["alert_key"]:
                    later_of.setdefault(r["earlier_key"], []).append(r["alert_key"])
        if not later_of:
            return findings
        index = {k: i for i, k in enumerate(keys)}
        waits = dict.fromkeys(keys, 0)  # key -> earlier ones of the scan not stored yet
        for laters in later_of.values():
            for k in laters:
                waits[k] += 1
        ready = [index[k] for k in keys if not waits[k]]
        order: list[str] = []
        while ready:  # (the next that waits for none, by its place in the scan)
            key = keys[heapq.heappop(ready)]
            order.append(key)
            for k in later_of.get(key, ()):
                waits[k] -= 1
                if not waits[k]:
                    heapq.heappush(ready, index[k])
        placed = set(order)
        rank = {k: n for n, k in enumerate(order + [k for k in keys if k not in placed])}
        return sorted(findings, key=lambda f: rank[f.key])

    def _settle_all(self, merges: dict[str, Any], changed: Iterable[str], touched: Iterable[int],
                    min_severity: Severity, quiet: list[Any] | None, entries: list[Any] | None, known: bool,
                    now: datetime, before: dict[str, str] | None = None, worse: set[str] | None = None,
                    told: dict[str, tuple[int, str]] | None = None, judged: Iterable[str] = ()) -> list[int]:
        """Where the alerts end up once ``touched`` were stored (a scan's findings, a reassessment) or ``changed`` turned
        (start: a signal its partners no longer hold up): the merges (_settle), with everything that brings an alert
        back as part of the picture they are decided on - a new tie that makes an alert worse, a response on record that
        did not end it (radar.ties, _apply_responses: brought back as an alert its rule rates worse is - merged only
        into one the scan announces too, else announced and not merged into that one later), and what a signal's
        partners make of it (radar.correlation): a signal turned back into context no longer holds what is merged into
        it, and one brought up is merged where the scan says another takes its place - in this scan, not the next; what
        is merged into a signal that came out of a merge stays in it if its partners make it an alert again. What that
        settles is correlated again, until nothing more moves - then what a signal's partners kept out of it, or took
        out of it, is looked at once more, with the partners as the scan leaves them. The same scan again changes
        nothing. Returns the ids of the alerts that came back or came up.

        Six rounds at most (a round: correlated, then settled). A longer line - a signal that turns into context lets
        go of an alert that brings the next signal up, which takes in the partner of the one after ... - is left as the
        sixth round leaves it, with nothing in an alert nobody sees (each round settles what is merged by the alerts as
        it leaves them): a signal whose partner that round merged is still an alert, holding what is merged into it,
        until RADAR correlates it again - at the next start (correlate_all), or in a scan that reads an alert about one
        of its accounts; the scan after that goes on with the line.

        ``quiet``: the switch-off entries for ties (None: by the notes the alerts carry); ``entries``: those the merges
        are judged by (None: by the notes); ``known``: they are the current ones (HIDDEN_AT_UPDATE may learn from it);
        ``judged``: the alerts judged anew (a reassessment)."""
        before = {} if before is None else before
        worse = set() if worse is None else worse
        told = {} if told is None else told
        touched = list(dict.fromkeys(touched))
        moved: set[int] = set()
        pending: set[str] = set()
        recheck: dict[str, tuple[str, bool]] = {}
        settle = dict(min_severity=min_severity, quiet=entries, now=now, before=before, worse=worse, told=told,
                      judged=set(judged), known=known)
        # the merges first - a merged alert is no step of a story (ties.is_step) -, then the ties and responses; what
        # comes out of a merge (and what the scan announces of what it would merge) is decided once they are known: a
        # new tie that brings the alert it is in back keeps it there (``held``: settled again below)
        held: set[str] = set()
        popped = self._settle(merges, changed, moved=moved, pending=pending, recheck=recheck, hold=held, **settle)
        woke = [i for alert_id in touched for i in self._tie_around(alert_id, now, min_severity, quiet)]
        woke += [i for alert_id in touched for i in self._respond_around(alert_id, now)]
        woken = self._brought_back(woke, worse, told)
        popped.extend(woke)
        around, looked = [*touched, *sorted(moved)], False
        for _round in range(6):
            flipped: set[str] = set()
            popped.extend(self._correlate_around(around, flipped, now))
            steps: dict[str, Any] = merges
            if not flipped and not woken and not pending and not held:
                if looked or not recheck:
                    break
                looked, flipped = True, set(recheck)
                steps = {**merges, **{k: _Back(host) for k, (host, back) in recheck.items() if back}}
            again, woken, moved, pending, held = flipped | pending | woken | held, set(), set(), set(), set()
            released: set[int] = set()
            popped.extend(self._settle(steps, again, moved=moved, recheck=None if looked else recheck,
                                       last=steps is not merges, released=released, **settle))
            if released:  # what came out of a merge is a step of a story again: its ties with what the scan stored
                woke = [i for alert_id in touched for i in self._tie_around(alert_id, now, min_severity, quiet)]
                woken = self._brought_back(woke, worse, told)
                popped.extend(woke)
            around = sorted(moved)
            if not around and not recheck and not woken:
                break
        return popped

    def _brought_back(self, ids: Iterable[int], worse: set[str], told: dict[str, tuple[int, str]]) -> set[str]:
        """Alerts a new tie or a response on record brought back on screen: as worse as one its rule rates worse - told
        (``told``), merged only into one the scan announces too (``worse``). Returns their keys."""
        keys = set()
        for alert in (self.get(i) for i in dict.fromkeys(ids)):
            if alert is not None and alert.status == ACTIVE:
                worse.add(alert.key)
                told.setdefault(alert.key, (alert.id, ""))
                keys.add(alert.key)
        return keys

    def _settle(self, merges: dict[str, Finding], changed: Iterable[str], min_severity: Severity,
                quiet: list[Any] | None, now: datetime, before: dict[str, str] | None = None,
                worse: set[str] | frozenset[str] = frozenset(),
                told: dict[str, tuple[int, str]] | None = None, moved: set[int] | None = None,
                pending: set[str] | None = None, recheck: dict[str, tuple[str, bool]] | None = None,
                last: bool = False, judged: set[str] | frozenset[str] = frozenset(), known: bool = False,
                hold: set[str] | None = None, released: set[int] | None = None) -> list[int]:
        """Where the alerts end up that findings take the place of (_merges), and what was merged into the alerts a scan
        ``changed`` (read, named, switched off since, brought up or turned back into context by its partners) - decided
        from the alerts as the findings left them, each with all the others in view, before any is written: whatever the
        order of the findings, and whether or not a scan read an unchanged alert again. Returns the ids of those it
        brings back. ``quiet``: the switch-off entries (_switched_off); ``before``: the status of the alerts before the
        scan ('' for one stored first) - filled in for those it decides, as it found them (a scan may settle again);
        ``worse``: those the findings brought back rated worse; ``told``: those the scan announces (id, what they came
        back for) - one that a finding takes the place of only if it is not merged; ``moved``: filled in with the ids of
        those it merged or took out of a merge; ``pending``: given (a scan that correlates afterwards), a signal it takes
        out of a merge - context now, an alert again if its partners make it one - keeps what is merged into it for now,
        and its key is filled in: the scan settles it again once it is correlated; ``recheck``: filled in with those a
        signal's partners decided (key -> (the signal, taken out of it)): one not merged into a signal in the reminders
        that its partners may not hold up, and one taken out of a signal that is context now - the scan looks at them
        once more when its signals are correlated (_Back in ``merges``: back into the signal, if that is shown then) -
        ``last``: that look, in which the scan's own merges are written already: a signal is held up by any partner but
        the alerts this look merges (decided by key, one after another); ``judged``: the alerts a reassessment judged
        anew; ``known``: ``quiet`` are the current entries (an alert of HIDDEN_AT_UPDATE found shown leaves it);
        ``hold``: given, only the merges are written - what comes out of a merge, and what the scan announces that it
        would have merged, is left as it is and its key filled in (no signal: one taken out of a merge is correlated as
        context): the scan settles it again once the ties and responses it brings are written (_settle_all);
        ``released``: filled in with the ids of those it took out of a merge (steps of a story again: ties.is_step).

        - An open alert is merged into where what takes its place ends up (through what takes the place of that one, or
          what that one stays merged into) - only if that one is shown: an alert never disappears into one nobody sees.
          One that was in the reminders before the scan does not leave for one the user dismissed or snoozed. One the
          scan rated worse is merged only into one the scan announces too: else it is announced, and not merged into
          that one afterwards - as none is merged into one it came out of (OUT_OF_FIELD).
        - One merged before stays merged while the one it is in is shown. When it no longer is (switched off since,
          merged into one nobody sees, gone ...), it goes where what takes its place ends up, or comes back as it would
          have shown - or stays muted, without the note, if it would not (below the notification level, switched off
          itself, a signal): then what is merged into it comes back in turn. (Checked for a merged alert the scan read,
          and for the alerts merged into one the scan changed or names: a bounded look-up, by the index on their host's
          key - _merged_into.)
        - What was hidden before the update stays hidden (no burst of old alerts): an alert of HIDDEN_AT_UPDATE holds
          what is merged into it - also through others - as if it were shown, but for an entry made after the update
          that switches it off, or (one merged into none) its being judged anew below the level now (``judged``). Nothing
          new is merged into it while it is not shown.

        Whether an alert is shown follows from what it is and what it is merged into, not from where this scan sends
        it: an open one stays shown, merged or not; one merged before that would show itself is shown wherever it ends
        up. So each is decided once, in no order - and where a merge before the scan and what this scan says go round
        (two alerts, each in the other's place), the merge before the scan stands. Each way along the merges is walked
        without recursion, and once: what it comes to is kept for every alert on it. A round in the merges before the
        scan (an earlier version's) is cut at its first alert by key among those this scan decides, else at its first
        alert by key - which stays as it is, as one merged by a title no alert carries does (as_is): what was hidden
        before the update stays hidden, whatever the keys."""
        before = {} if before is None else before
        told = told or {}
        rows: dict[str, tuple | None] = {}

        def row(key: str) -> tuple | None:
            """The alert as the findings left it: its row, its fields, the key of the alert it is merged into ('') and
            whether it is switched off."""
            if key not in rows:
                r = self._store.query_one("SELECT id, rule_id, title, severity, score, factors, status, fields, "
                                          "subjects, signal FROM alerts WHERE key=?", (key,))
                fields = json.loads(r["fields"] or "{}") if r is not None else {}
                merged = r is not None and r["status"] == MUTED and bool(fields.get("Merged into"))
                rows[key] = None if r is None else (r, fields, str(fields.get(MERGED_KEY_FIELD) or "") if merged else "",
                                                    _switched_off(r, quiet, now))
            return rows[key]

        changed = set(changed)
        candidates = {k for k in merges if row(k) is not None} | {k for k in changed if row(k) is not None and row(k)[2]}
        is_shown: dict[str, bool] = {}  # key -> is it shown, as this scan leaves it
        ends: dict[str, str] = {}       # key -> where a way along the merges from it ends
        cut: set[str] = set()           # merged ones whose merge closes a round: taken as merged into none

        def merged_before(key: str) -> bool:
            """Is it one this scan decides that was merged into another (by that one's key, or by its title only)?"""
            r, fields, _host, _off = row(key)
            return key in candidates and r["status"] == MUTED and bool(fields.get("Merged into"))

        def shows(key: str) -> bool:
            """Would it show of its own, out of a merge: not switched off, no signal, at the notification level?"""
            r, _fields, _host, off = row(key)
            return not off and not r["signal"] and r["severity"] >= min_severity

        def as_is(key: str) -> bool:
            """Is it one merged before the scan into an alert the store cannot follow - by a title no alert carries (an
            earlier version's, one this scan decides), or round to itself (a round is cut there, whether or not this
            scan decides it)? It stays as it is - the merge before the scan stands: muted, its note kept, holding what
            is merged into it as one hidden at the update does."""
            return key in cut or (merged_before(key) and not row(key)[2])

        def own(key: str) -> bool:
            """Is it shown of its own, not through the one it is merged into? One this scan decides that is open (it
            stays so, or goes into one that is shown), one merged before that would show (it stays, goes or comes
            back) - any other as it is: in the reminders, snoozed or dismissed."""
            r = row(key)[0]
            if key in candidates and r["status"] in (ACTIVE, SNOOZED):
                return True
            if merged_before(key):  # (a signal: until it is correlated - see ``pending``)
                return not as_is(key) and (shows(key) or (pending is not None and bool(r["signal"])))
            return r["status"] != MUTED

        def up(key: str) -> str:
            """The alert it is merged into, as the store holds it ('' for none)."""
            return "" if key in cut else row(key)[2]

        def walk(memo: dict[str, bool], value_of: Any) -> Any:
            """``memo``'s look-up along the merges: an alert's value from its own and that of the one it is merged into
            (``value_of(key, value of that one)``). Each way is walked without recursion, and once."""
            def look(key: str) -> bool:
                if row(key) is None:
                    return False
                while key not in memo:
                    way, at, node = [], {}, key
                    while node and node not in memo and node not in at and row(node) is not None:
                        at[node] = len(way)
                        way.append(node)
                        node = up(node)
                    if node in at:  # a round: cut at its first alert by key this scan decides - else at its first
                        loop = way[at[node]:]
                        cut.add(min((k for k in loop if merged_before(k)), default=min(loop)))
                        continue
                    value = bool(node) and memo.get(node, False)
                    for k in reversed(way):
                        value = value_of(k, value)
                        memo[k] = value
                return memo[key]
            return look

        # Is it shown to the user: of its own (own) - or merged into one that is? Never one switched off, nor one that is
        # gone.
        shown = walk(is_shown, lambda k, through: not row(k)[3] and (own(k) or through))

        # What was hidden before the update stays so: an alert of HIDDEN_AT_UPDATE holds what is merged into it as one
        # that is shown does - but for an entry made after the update that switches it off, or (one merged into none)
        # its being judged anew below the level now
        hidden_then = self._hidden_at_update()
        after_update = [q for q in quiet or () if self._after_update(q)]
        off_after: dict[str, bool] = {}

        def switched_off_after(key: str) -> bool:
            if key not in off_after:
                off_after[key] = bool(after_update) and _switched_off(row(key)[0], after_update, now)
            return off_after[key]

        def holds(key: str, through: bool) -> bool:
            if key not in hidden_then and not as_is(key):
                return not row(key)[3] and (own(key) or through)
            below = key in judged and row(key)[0]["status"] == MUTED  # (judged anew: below the level now)
            return not switched_off_after(key) and (own(key) or through or (not up(key) and not below))

        is_holding: dict[str, bool] = {}  # key -> does it hold what is merged into it (kept)
        holding = walk(is_holding, holds)

        def kept(key: str) -> bool:
            """Does one merged before stay where it is - is the one it is in shown (or hidden since before the update)?"""
            shown(key)  # (a round through it is cut first)
            return as_is(key) or (bool(up(key)) and holding(up(key)))

        def after(key: str) -> str:
            """The next alert on a way along the merges: the one this scan says takes its place, else the one it stays
            merged into ('' for none)."""
            if key in merges:
                return merges[key].key
            if key in candidates:
                return up(key) if merged_before(key) and kept(key) else ""
            return up(key)

        def end(key: str) -> str:
            """Where a way along the merges from the alert ends: the alert it reaches that is merged into none ('' for a
            way that goes round, or into one that is gone)."""
            way, at, node = [], set(), key
            while True:
                if node in ends:
                    value = ends[node]
                    break
                if node in at or row(node) is None:
                    value = ""
                    break
                at.add(node)
                way.append(node)
                node, last = after(node), node
                if not node:
                    value = last
                    break
            ends.update(dict.fromkeys(way, value))
            return value

        def goes(key: str) -> str:
            """Where what this scan says takes the alert's place ends up ('' for nowhere - also a way back round to the
            alert itself)."""
            return end(merges[key].key) if key in merges else ""

        def left(key: str) -> str:
            """The status of one a way ends at, as this scan leaves it (it is merged into none)."""
            if merged_before(key):
                return ACTIVE if shows(key) else MUTED
            return row(key)[0]["status"]

        held_up: dict[str, bool] = {}
        taken: set[str] = set()  # (the last look: what it merges, so far)

        def held(key: str, by: str) -> bool:
            """Does the alert stay shown whatever this scan merges - ``by`` among them? A signal in the reminders is
            shown through its partners (radar.correlation): only while one of them is no alert a finding of this scan
            takes the place of - one that the alerts merged into it make an alert would be context again once they are
            (or one raised by a tie: that holds it up, too). Any other alert, yes."""
            r = row(key)[0]
            if not r["signal"] or r["status"] not in (ACTIVE, SNOOZED):
                return True
            if last:
                sig, out = self._by_key(key), taken | {by}
                return sig is not None and (any(str(t).startswith(ties.TIE_PREFIX) for _p, t in sig.factors)
                                            or any(o.key not in out for _rule, o in self._partners(sig)))
            if key not in held_up:
                sig = self._by_key(key)
                held_up[key] = sig is not None and (
                    any(str(t).startswith(ties.TIE_PREFIX) for _p, t in sig.factors)
                    or any(o.key not in merges for _rule, o in self._partners(sig)))
            return held_up[key]

        def may_go(key: str, host: str) -> bool:
            """May the alert be merged into ``host``?"""
            r, fields, _host, _off = row(key)
            if (not host or not shown(host) or left(host) == MUTED or not held(host, key)
                    or _out_of(fields) & {host, merges[key].key}):
                return False
            if key in worse:  # rated worse: told - unless the scan tells of the one it goes into, too
                return host in told
            return not (before.get(key, r["status"]) in (ACTIVE, SNOOZED) and left(host) in (DISMISSED, SNOOZED))

        def decide(key: str) -> tuple[str, str]:
            """Its status and the key of the alert it is merged into ('') - as this scan leaves it."""
            r, _fields, host, _off = row(key)
            if r["status"] in (ACTIVE, SNOOZED):
                return (MUTED, goes(key)) if may_go(key, goes(key)) else (r["status"], "")
            if merged_before(key):
                if kept(key):  # it stays where it is
                    return MUTED, host
                if not shows(key):  # kept, without the note - and not merged anew: nobody would see it either way
                    return MUTED, ""
                return (MUTED, goes(key)) if may_go(key, goes(key)) else (ACTIVE, "")
            if r["status"] == MUTED and not host and isinstance(merges.get(key), _Back):  # (kept: below the level ...)
                return (MUTED, goes(key)) if may_go(key, goes(key)) else (MUTED, "")
            return r["status"], host

        # what findings take the place of, what the scan read that is merged (is the one it is in still shown?) - and
        # what is merged into an alert nobody sees (any more), in turn into those: looked for until no more is found.
        # One found is shown at least as it was taken to be before (merged into one, it may show of its own now): what
        # was found shown stays so, and a long line is walked once - one taken as hidden that is shown after all is
        # looked into for nothing. (A round in the merges is cut at its first alert by key among those decided: one found
        # in it may move the cut - known anew then.) Once all are found, each is known anew, once.
        ask = changed | candidates
        while hidden := [k for k in sorted(ask) if row(k) is not None and not shown(k)]:
            ask = set(self._merged_into(hidden)) - candidates
            candidates |= ask
            if cut and ask:
                is_shown.clear(), cut.clear()
        is_shown.clear(), is_holding.clear(), cut.clear()
        decisions: dict[str, tuple[str, str]] = {}  # (all of them, before any is written)
        staying: set[str] = set()  # (as_is: left as they are)
        for key in sorted(candidates):
            decisions[key] = decide(key)
            if as_is(key):
                staying.add(key)
            elif last and decisions[key][1]:
                taken.add(key)
        for key, (_status, into) in decisions.items():
            before.setdefault(key, row(key)[0]["status"])
            if key in staying:
                continue
            if pending is not None and not into and merged_before(key) and row(key)[0]["signal"]:
                pending.add(key)
            r, _fields, host, _off = row(key)
            if recheck is None or into:
                continue
            if r["status"] in (ACTIVE, SNOOZED) and goes(key) and shown(goes(key)) and not held(goes(key), key):
                recheck.setdefault(key, (goes(key), False))  # its partners may not hold the signal up: looked at again
            elif merged_before(key) and host and row(host) is not None and row(host)[0]["signal"]:
                recheck[key] = (host, True)          # out of a signal that is context now: back in if it is an alert
        # (``hold``: what comes out of a merge, and what the scan announces that it would have merged, is left as it is
        #  for now - but not one that what this pass merges into it would then leave merged round: in the one it is in,
        #  and that one - or one further on - in it. It is merged into none as it is decided, so it comes out now: a round
        #  in the merges is only ever an earlier version's)
        waiting: set[str] = set()
        if hold is not None:
            waiting = {k for k, (_s, into) in decisions.items() if k not in staying and not into and (
                k in told or (row(k)[0]["status"] == MUTED and row(k)[1].get("Merged into") and not row(k)[0]["signal"]))}

            def written(key: str) -> str:
                """The alert it is merged into once this pass is written (those waiting: as they are)."""
                if key in decisions and key not in staying and key not in waiting:
                    return decisions[key][1]
                return row(key)[2] if row(key) is not None else ""

            for key in sorted(waiting & {into for _s, into in decisions.values() if into}):
                node, walked = written(key), {key}
                while node and node not in walked:
                    walked.add(node)
                    node = written(node)
                if node == key:
                    waiting.discard(key)
        back = []
        for key, (status, into) in decisions.items():
            r, fields, host, _off = row(key)
            if key in staying:
                continue
            if into and into != host:  # merged (or into another one than before): the note names the one it is in
                fields = {k: v for k, v in fields.items() if k != OUT_OF_FIELD}
                fields.update({"Merged into": row(into)[0]["title"] or into, MERGED_KEY_FIELD: into})
                if self._store.execute("UPDATE alerts SET status=?, snooze_until=NULL, fields=?, changed_at=? WHERE id=? "
                                       "AND status=?", (MUTED, json.dumps(fields), _iso(now), r["id"], r["status"])) \
                        and moved is not None:
                    moved.add(r["id"])
            elif key in waiting:
                hold.add(key)  # (once the ties and responses are written: they may show the one it is in after all)
            elif not into and key in told:  # not merged after all: announced as it would have been
                alert_id, came_back_for = told[key]
                fields = {k: v for k, v in _open_again(fields).items() if k != REOPENED_FIELD}
                if came_back_for:  # (and says what it came back for, as it would have)
                    fields[REOPENED_FIELD] = came_back_for
                if key in worse and goes(key) and shown(goes(key)):  # told it got worse: not merged into that one later
                    fields = _with_out_of(fields, goes(key))
                # (only while it is as the scan left it when it decided: a dismissal meanwhile stands)
                self._store.execute(
                    "UPDATE alerts SET status=?, snooze_until=NULL, seen_at=NULL, fields=?, changed_at=? WHERE id=? AND "
                    "status=?", (ACTIVE, json.dumps(fields), _iso(now), alert_id, ACTIVE))
                back.append(alert_id)
            elif not into and r["status"] == MUTED and fields.get("Merged into"):  # what it was in is not shown
                fields = _open_again(fields)
                if status == ACTIVE:  # (back because the one it was in is not shown: not for an entry)
                    fields.pop(REOPENED_FIELD, None)
                if self._store.execute(
                        "UPDATE alerts SET status=?, seen_at=CASE WHEN ?=? THEN NULL ELSE seen_at END, fields=?, "
                        "changed_at=? WHERE id=? AND status=?",
                        (status, status, ACTIVE, json.dumps(fields), _iso(now), r["id"], MUTED)):
                    if moved is not None:
                        moved.add(r["id"])
                    if released is not None:
                        released.add(r["id"])
                if status == ACTIVE:
                    back.append(r["id"])
        if known and hidden_then:
            # an alert hidden at the update that is shown now leaves HIDDEN_AT_UPDATE - what is merged into it from now
            # on is as any other merge -, as does one that an entry made after the update, or its being judged anew
            # below the level, brought back what is merged into it
            looked_at = hidden_then & (set(is_shown) | set(is_holding))
            self._set_hidden(drop=[k for k in looked_at if shown(k) or switched_off_after(k)
                                   or (k in judged and row(k)[0]["status"] == MUTED)])
        if known and self._muted_at_update():  # (one muted at the update that is shown now: not hidden since)
            looked_at = self._muted_at_update() & (set(is_shown) | set(is_holding) | changed)
            self._shown_since([k for k in looked_at if shown(k)])
        return back

    def _merged_into(self, hosts: list[str]) -> list[str]:
        """The keys of the alerts merged into these (by the index on their host's key: the others are not read)."""
        out: list[str] = []
        for i in range(0, len(hosts), 500):
            part = hosts[i:i + 500]
            out += [r["key"] for r in self._store.query(
                f"SELECT key FROM alerts INDEXED BY ix_alerts_merged_into WHERE {_MERGED} "
                f"AND {MERGED_HOST} IN ({','.join('?' * len(part))})", tuple(part))]
        return out

    def _newly_switched_off(self, quiet: list[Any] | None, now: datetime) -> list[str]:
        """The alerts others are merged into that a switch-off entry new since the last scan covers. The entries a scan
        is handed are kept (SWITCHED_OFF_SEEN): each is looked at by the first scan it is handed to - also one removed
        and put back, or edited -, and an alert a later scan reads, that scan looks at. (What that brings back: _settle -
        what was hidden before the update stays so, HIDDEN_AT_UPDATE. Written together with it - _together -: an entry
        never counts as looked at while what it brings back is not written.) None: none handed - what was kept stays."""
        if quiet is None:
            return []
        seen = _kept(self._store, SWITCHED_OFF_SEEN, list)  # (of another shape: none seen - each is looked at)
        entries = [q.to_dict() for q in quiet]
        if entries != seen:
            self._store.kv_set("core", SWITCHED_OFF_SEEN, entries)
        new = [q for q, d in zip(quiet, entries) if seen is None or d not in seen]
        if not new:
            return []
        hosts = self._store.query(f"SELECT key, rule_id, severity, score, factors, fields, subjects, signal FROM alerts "
                                  f"WHERE key IN (SELECT {MERGED_HOST} FROM alerts INDEXED BY ix_alerts_merged_into "
                                  f"WHERE {_MERGED})")
        return [r["key"] for r in hosts if _switched_off(r, new, now)]

    # -------------------------------------------------------------- ties
    def _keep_keys(self, alert_key: str, keys: Iterable[ProofKey]) -> None:
        """What the finding saw that can tie it to another (radar.ties): added to what the alert holds. A key it holds
        already stays as it was first written - nothing is replaced or taken away."""
        rows = [(alert_key, str(k.kind).strip().lower(), ties.norm(k.value), _iso(k.at) or "", int(bool(k.own)),
                 str(k.source or "")) for k in keys or () if ties.norm(k.value) and str(k.kind or "").strip()]
        self._store.execute_many("INSERT OR IGNORE INTO alert_keys(alert_key, kind, value, at, own, source) "
                                 "VALUES(?,?,?,?,?,?)", rows)

    def keys_of(self, alert_key: str) -> list[ProofKey]:
        """Every key the alert's findings carried."""
        rows = self._store.query("SELECT * FROM alert_keys WHERE alert_key=? ORDER BY at, kind, value", (alert_key,))
        return [ProofKey(r["kind"], r["value"], _parse(r["at"]), bool(r["own"]), r["source"]) for r in rows]

    @staticmethod
    def _stored_tie(r) -> ties.StoredTie:
        return ties.StoredTie(r["alert_key"], r["earlier_key"], r["kind"], r["value"], r["text"], _parse(r["made_at"]))

    def ties_of(self, alert_key: str) -> list[ties.StoredTie]:
        """What the alert follows on from: its ties to earlier alerts, as they were written."""
        return [self._stored_tie(r) for r in self._store.query(
            "SELECT * FROM alert_ties WHERE alert_key=? ORDER BY made_at, earlier_key", (alert_key,))]

    def followers_of(self, alert_key: str) -> list[ties.StoredTie]:
        """What follows on from the alert: the ties of later alerts that name it."""
        return [self._stored_tie(r) for r in self._store.query(
            "SELECT * FROM alert_ties WHERE earlier_key=? ORDER BY made_at, alert_key", (alert_key,))]

    def story(self, alert: Alert) -> list[ties.Step]:
        """The steps that led to the alert, oldest first: the alert itself and - again and again - what its earlier
        steps follow on from. At most ties.MAX_STEPS; a tie back to a step already in it is not followed. Each step
        comes with the ties by which it follows on from earlier steps in it (none for the first)."""
        found: dict[str, Alert] = {alert.key: alert}
        joins: dict[str, list[ties.StoredTie]] = {}
        waiting = [alert.key]
        while waiting:
            current = waiting.pop(0)
            for tie in self.ties_of(current):
                joins.setdefault(current, []).append(tie)
                if tie.earlier_key in found or len(found) >= ties.MAX_STEPS:
                    continue
                earlier = self._by_key(tie.earlier_key)
                if earlier is not None:
                    found[earlier.key] = earlier
                    waiting.append(earlier.key)
        return [ties.Step(a, [t for t in joins.get(a.key, []) if t.earlier_key in found])
                for a in sorted(found.values(), key=lambda a: (a.when, a.id))]

    def earlier_same(self, alert: Alert, days: int = 30) -> list[Alert]:
        """Earlier alerts of the same rule about the same account or application (_about: they share an account they
        name, or an application by its id) in the ``days`` before it, oldest first - what "repeated" counts. Not what
        was merged into another alert, no responses or notices of RADAR's own (ties.is_step)."""
        mine = _about(alert)
        if not alert.rule_id or not mine:
            return []
        sql = f"SELECT * FROM alerts WHERE rule_id=? AND id<>? AND {_WHEN}>=? AND {_WHEN}<?"
        params: list[Any] = [alert.rule_id, alert.id, _iso(_shift(alert.when, -timedelta(days=days))), _iso(alert.when)]
        if any(not s.startswith(ties.APP_PREFIX) for s in mine):
            # only the rule's alerts that can be about it are read (a rule logs many about others): those whose
            # subjects hold one of its accounts, or whose fields one of its applications' ids - the check below decides
            # (LIKE ignores the case of A-Z; the subjects are stored as JSON, lower case)
            where = [("fields", s[len(ties.APP_PREFIX) + 1:]) if s.startswith(ties.APP_PREFIX + "#") else ("subjects", s)
                     for s in sorted(mine)]
            sql += " AND (" + " OR ".join(f"{column} LIKE ?" for column, _ in where) + ")"
            params += [f"%{json.dumps(value)[1:-1]}%" for _, value in where]
        rows = self._store.query(sql, tuple(params))
        found = [a for a in map(Alert.from_row, rows) if ties.is_step(a) and _about(a) & mine]
        return sorted(found, key=lambda a: (a.when, a.id))

    def _by_key(self, key: str) -> Alert | None:
        row = self._store.query_one("SELECT * FROM alerts WHERE key=?", (key,))
        return Alert.from_row(row) if row else None

    def _alerts_near(self, subjects: list[str], exclude_id: int, lo: str, hi: str) -> list[Alert]:
        """The alerts about any of these accounts whose time lies between ``lo`` and ``hi``."""
        if not subjects:
            return []
        cond = " OR ".join("subjects LIKE ?" for _ in subjects)
        rows = self._store.query(f"SELECT * FROM alerts WHERE id<>? AND {_WHEN} BETWEEN ? AND ? AND ({cond})",
                                 (exclude_id, lo, hi, *[f"%{json.dumps(s)}%" for s in subjects]))  # (as stored)
        return [Alert.from_row(r) for r in rows]

    def _tied(self, a: str, b: str) -> bool:
        """Is there a tie between the two alerts, either way?"""
        return self._store.query_one("SELECT 1 AS x FROM alert_ties WHERE (alert_key=? AND earlier_key=?) OR "
                                     "(alert_key=? AND earlier_key=?) LIMIT 1", (a, b, b, a)) is not None

    def _as_known(self, keys: list[ProofKey]) -> list[ProofKey]:
        """The keys as every alert together knows them: a registered device that any alert recorded as the
        organisation's own (a proven enrolment) is its own on the others too - the audit log's "device registered"
        cannot know that - and so ties nothing."""
        out = []
        for key in keys:
            if key.kind == "device" and key.source == ties.REGISTERED and not key.own and self._store.query_one(
                    "SELECT 1 FROM alert_keys WHERE kind='device' AND value=? AND source=? AND own=1",
                    (key.value, ties.REGISTERED)):
                key = replace(key, own=True)
            out.append(key)
        return out

    def _make_ties(self, alert: Alert, now: datetime) -> list[tuple[str, str]]:
        """Look for ties between the alert and the alerts of the days around it - both ways: the log of an earlier
        step may come after the later one - and write each new one on the later alert. Two alerts are tied once, one
        way. Returns (later key, earlier key) of each new tie."""
        if not ties.is_step(alert):
            return []
        mine = self._as_known(self.keys_of(alert.key))
        lo, hi = _iso(_shift(alert.when, -ties.LOOK_AROUND)), _iso(_shift(alert.when, ties.LOOK_AROUND))
        near: dict[str, Alert] = {}
        for kind, value in dict.fromkeys((k.kind, k.value) for k in mine if k.kind in ties.SHARED_KINDS):
            rows = self._store.query(
                "SELECT DISTINCT a.* FROM alert_keys k JOIN alerts a ON a.key=k.alert_key WHERE k.kind=? AND k.value=? "
                "AND a.id<>? AND COALESCE(a.occurred_at, a.first_seen) BETWEEN ? AND ?", (kind, value, alert.id, lo, hi))
            for r in rows:
                near.setdefault(r["key"], Alert.from_row(r))
        # (by the names the alerts are stored under; whether it is the same application is told by its id: ties.find)
        for other in self._alerts_near(sorted(set(alert.subjects)), alert.id, lo, hi):
            near.setdefault(other.key, other)
        made = []
        for other in sorted(near.values(), key=lambda a: (a.when, a.id)):
            if not ties.is_step(other) or self._tied(alert.key, other.key):
                continue
            theirs = self._as_known(self.keys_of(other.key))
            forward, backward = ties.find(alert, other, mine, theirs), ties.find(other, alert, theirs, mine)
            if forward and (backward is None or alert.when > other.when):  # (both: the one that is later in time)
                later, earlier, tie = alert, other, forward
            elif backward:
                later, earlier, tie = other, alert, backward
            else:
                continue
            self._store.execute("INSERT OR IGNORE INTO alert_ties(alert_key, earlier_key, kind, value, text, made_at) "
                                "VALUES(?,?,?,?,?,?)", (later.key, earlier.key, tie.kind, tie.value, tie.text, _iso(now)))
            made.append((later.key, earlier.key))
        return made

    def _ties_with_earlier(self, alert_key: str) -> list[tuple[ties.StoredTie, Alert]]:
        out = []
        for tie in self.ties_of(alert_key):
            earlier = self._by_key(tie.earlier_key)
            if earlier is not None:
                out.append((tie, earlier))
        return out

    def _apply_ties(self, alert_id: int, fresh: set[str] = frozenset(), min_severity: Severity = Severity.LOW,
                    quiet: Iterable[Any] = (), now: datetime | None = None) -> bool:
        """Rate the alert from its stored ties (ties.rate: from its own score, so never twice). ``fresh``: the earlier
        alerts it was tied to just now - when they make it worse by the store's one rule (_worse: the level it shows
        with them higher than the level it showed without them, or it showed High already and they add at least
        WORSE_BY), it is back among the reminders with attention, as an alert its rule rates worse comes back (unless
        its rule is switched off for it up to that severity). Points that move within a level below that are written
        (the score, the tie line), and bring nothing back. Returns whether it came back."""
        row = self._store.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
        if row is None:
            return False
        alert = Alert.from_row(row)
        pairs = self._ties_with_earlier(alert.key)
        score, factors = ties.rate(alert.score, alert.factors, pairs)
        woke = False
        if fresh and ties.is_step(alert):
            before, before_factors = ties.rate(alert.score, alert.factors,
                                               [(t, e) for t, e in pairs if t.earlier_key not in fresh])
            shown = _shown(alert.base_severity, score, factors)
            worse = _worse(_shown(alert.base_severity, before, before_factors), before, shown, score)
            entries = _entries_for(list(quiet or ()), alert.fields)  # (put back by the user: see _entries_for)
            level = _judged_at(alert.base_severity, score, factors)  # (switched off: judged as everywhere)
            # ... but an entry of 1.0.15 or before was made at the level the alert showed (radar.quiet: Quiet.shown),
            # and 1.0.15 judged a new tie at it: what such an entry kept quiet does not come back for the update - an
            # alert that shows no more than it stays as it is (a response on record had lowered it)
            off = (any(quiet_rules.match([q], alert.rule_id, alert.subjects, min(level, shown) if q.shown else level,
                                         now or utcnow(), alert.fields) is not None for q in entries)
                   if entries else quiet_rules.NOTE_FIELD in alert.fields)
            # an alert RADAR made before this database had ties is tied and rated, never brought back: the first scans
            # after the update would otherwise return alerts that were dismissed long ago (store.TIES_SINCE). What
            # RADAR reads after the update counts as new, however long ago it happened (a backlog after days off)
            since = _kept_time(self._store, TIES_SINCE)
            old = since is not None and alert.first_seen < since
            woke = worse and shown >= min_severity and not off and not old
        fields = alert.fields
        if woke:  # a reminder again: why it had left the reminders is past, and it is not switched off
            fields = {k: v for k, v in _open_again(fields).items() if k not in (quiet_rules.NOTE_FIELD, REOPENED_FIELD)}
        if score == alert.score and factors == [tuple(x) for x in alert.factors] and not woke:
            return False
        back = (int(woke), alert.status)  # (only from the status it was read in: see STATUS_IF_UNCHANGED)
        self._store.execute(
            "UPDATE alerts SET score=?, factors=?, fields=CASE WHEN ? AND status=? THEN ? ELSE fields END, "
            "snooze_until=CASE WHEN ? AND status=? THEN NULL ELSE snooze_until END, "
            "seen_at=CASE WHEN ? AND status=? THEN NULL ELSE seen_at END, "
            "status=CASE WHEN ? AND status=? THEN ? ELSE status END, changed_at=? WHERE id=?",
            (score, json.dumps([list(x) for x in factors]), *back, json.dumps(fields), *back, *back, *back, ACTIVE,
             _iso(now or utcnow()), alert_id))
        return woke

    def _tie_around(self, alert_id: int, now: datetime, min_severity: Severity = Severity.LOW,
                    quiet: Iterable[Any] = ()) -> list[int]:
        """After an alert was stored: the ties it makes (either way), then the rating of every alert they touch - the
        alert, what follows on from it (its own score may have changed), what got a new tie. Returns the alerts that
        came back because a new tie made them worse."""
        alert = self.get(alert_id)
        if alert is None:
            return []
        touched: dict[str, set[str]] = {alert.key: set()}
        for tie in self.followers_of(alert.key):
            touched.setdefault(tie.alert_key, set())
        # a new tie and the rating it brings are written together: a tie written without it would no longer be new
        # the next time - the alert it made worse would be rated, but not brought back
        with self._store.transaction():
            for later, earlier in self._make_ties(alert, now):
                touched.setdefault(later, set()).add(earlier)
            woke = []
            for key, fresh in touched.items():
                row = self._store.query_one("SELECT id FROM alerts WHERE key=?", (key,))
                if row is not None and self._apply_ties(row["id"], fresh, min_severity, quiet, now):
                    woke.append(row["id"])
        return woke

    def retire_chains(self, now: datetime | None = None) -> int:
        """Attack-chain alerts of earlier versions that are still open or snoozed are dismissed, with a note
        (CHAINS_RETIRED): RADAR raises none any more. The others stay in the history as they are. Returns how many."""
        now = now or utcnow()
        done = 0
        with self._lock:
            for row in self._store.query("SELECT id, status, fields FROM alerts WHERE plugin_id=? AND status IN (?,?)",
                                         (chains.CHAIN_PLUGIN, ACTIVE, SNOOZED)):
                fields = {**json.loads(row["fields"] or "{}"), "Closed": CHAINS_RETIRED}
                done += self._store.execute(
                    "UPDATE alerts SET status=?, dismissed_at=?, snooze_until=NULL, fields=?, changed_at=? WHERE id=? "
                    "AND status=?", (DISMISSED, _iso(now), json.dumps(fields), _iso(now), row["id"], row["status"]))
        return done

    def name_zones(self) -> int:
        """Alerts stored before RADAR named the time zone: every clock time in their texts gets its zone (they were
        written in this PC's local time; see timefmt.zoned_text). Returns how many alerts changed."""
        changed = 0
        with self._lock:
            for row in self._store.query("SELECT id, summary, recommendation, fields, factors, evidence FROM alerts"):
                fields = {k: timefmt.zoned_text(v) if isinstance(v, str) else v for k, v in json.loads(row["fields"]).items()}
                factors = [[p, timefmt.zoned_text(t)] for p, t in json.loads(row["factors"] or "[]")]
                evidence = [{**r, "Time": timefmt.zoned_text(r["Time"])} if isinstance(r.get("Time"), str) else r
                            for r in json.loads(row["evidence"] or "[]")]
                new = (timefmt.zoned_text(row["summary"]), timefmt.zoned_text(row["recommendation"]), json.dumps(fields),
                       json.dumps(factors), json.dumps(evidence))
                old = (row["summary"], row["recommendation"], json.dumps(json.loads(row["fields"])),
                       json.dumps([list(x) for x in json.loads(row["factors"] or "[]")]), json.dumps(json.loads(row["evidence"] or "[]")))
                if new != old:
                    self._store.execute("UPDATE alerts SET summary=?, recommendation=?, fields=?, factors=?, evidence=? WHERE id=?",
                                        (*new, row["id"]))
                    changed += 1
        return changed

    def to_signal(self, rule_id: str, signal: str, min_severity: Severity = Severity.LOW,
                  quiet: Iterable[Any] | None = None, back: list[Alert] | None = None) -> int:
        """Alerts of a rule whose findings are context signals from now on (e.g. a report that moved to RADAR >
        Reports) leave the reminders. Returns how many did. What is merged into them is settled as a scan settles it
        (no alert is left in one nobody sees - ``quiet``, ``back``: as correlate_all)."""
        with self._lock:
            left = [r["key"] for r in self._store.query(
                "SELECT key FROM alerts WHERE rule_id=? AND signal='' AND status IN (?,?)", (rule_id, ACTIVE, SNOOZED))]
            done = self._store.execute(
                "UPDATE alerts SET status=CASE WHEN status IN (?,?) THEN ? ELSE status END, snooze_until=NULL, signal=?, "
                "changed_at=? WHERE rule_id=? AND signal=''", (ACTIVE, SNOOZED, MUTED, signal, _iso(utcnow()), rule_id))
            if left:
                self._came_back(self._settle_outside(left, min_severity, quiet), back)
            return done

    def companions(self, ids: Iterable[int]) -> list[Alert]:
        """Open alerts that go with the ones about to be dismissed: the steps of a chain among them, and a chain all
        of whose open steps are among them. (To offer: one decision should not leave half of it open.)"""
        chosen = [a for a in (self.get(int(i)) for i in ids) if a]
        picked = {a.id for a in chosen}
        opened = [Alert.from_row(r) for r in self._store.query("SELECT * FROM alerts WHERE status IN (?,?)", (ACTIVE, SNOOZED))]
        by_key = {a.key: a for a in opened}
        out: dict[int, Alert] = {}
        for a in chosen:
            if a.plugin_id == correlation.SUMMARY_PLUGIN:
                for row in a.evidence:
                    step = by_key.get(row.get("_key") or "")
                    if step is not None and step.id not in picked:
                        out[step.id] = step
        keys = {a.key for a in chosen}
        for chain in opened:
            if chain.plugin_id != correlation.SUMMARY_PLUGIN or chain.id in picked:
                continue
            steps = [row.get("_key") for row in chain.evidence if row.get("_key")]
            if steps and keys & set(steps) and all(k in keys or k not in by_key for k in steps):
                out[chain.id] = chain
        return list(out.values())

    def close_stale(self, days: int, now: datetime | None = None) -> int:
        """Low alerts the user has seen and that have not changed for ``days`` days close by themselves: they go to
        the history as dismissed, with a note. Unchanged since it last changed (changed_at) - a scan that found it again
        as it was did not change it. (One shown higher - it follows on from an earlier step, a response did not end it
        - is no Low one; one that a response did not end did change.) Returns how many."""
        now = now or utcnow()
        closed = 0
        with self._lock:
            rows = self._store.query(
                "SELECT * FROM alerts WHERE status=? AND severity<=? AND seen_at IS NOT NULL "
                "AND COALESCE(changed_at, last_seen)<? AND plugin_id<>?",
                (ACTIVE, int(Severity.LOW), _iso(now - timedelta(days=days)), SYSTEM_PLUGIN))
            for row in rows:
                alert = Alert.from_row(row)
                if alert.severity > Severity.LOW or any(correlation.CONTINUED_MARK in str(t) for _p, t in alert.factors):
                    continue
                fields = json.loads(row["fields"])
                fields["Closed"] = f"by RADAR on {now.astimezone():%d.%m.%Y}: Low, seen, and unchanged for {_count(days, 'day')}"
                closed += self._store.execute(
                    "UPDATE alerts SET status=?, dismissed_at=?, fields=?, changed_at=? WHERE id=? AND status=?",
                    (DISMISSED, _iso(now), json.dumps(fields), _iso(now), row["id"], ACTIVE))
        return closed

    # ----------------------------------------------------------- responses
    def _respond_around(self, alert_id: int, now: datetime | None = None) -> list[int]:
        """A response signal (or one that takes a response back): link it to the alerts about that account. Any other
        alert: link the responses to it. Returns the alerts that came back because the response did not end them.
        (``now``: the time of the scan - what changed, changed then.)"""
        alert = self.get(alert_id)
        if alert is None:
            return []
        if alert.signal in correlation.RESPONSE_RELATED:
            rule = correlation.RESPONSE_SIGNALS.get(alert.signal)
            same = self._alerts_naming(rule.same, str(alert.fields.get(rule.same) or ""), alert.id) if rule and rule.same else []
            others = {o.id: o for o in [*self._alerts_about(alert.subjects, alert.id), *same]}
            return [o.id for o in others.values() if not o.signal and self._apply_responses(o.id, now=now)[1]]
        if not alert.signal:
            return [alert_id] if self._apply_responses(alert_id, now=now)[1] else []
        return []

    def relink_responses(self) -> int:
        """Link every stored alert with the responses on record (once at start: alerts from before this existed).
        Quietly: nothing comes back on screen from this."""
        with self._lock:
            ids = [r["id"] for r in self._store.query("SELECT id FROM alerts WHERE signal=''")]
            return sum(1 for i in ids if self._apply_responses(i, wake=False)[0])

    @staticmethod
    def _since(alert: Alert, when: datetime, account: str = "") -> tuple[int, int]:
        """Events of the alert after the response at ``when``: (successful sign-ins, refused attempts). What lies within
        RESPONSE_SLACK_MINUTES after it does not count as after it: the two logs do not agree to the minute.
        ``account``: only that account's (an alert about several accounts, a response about one of them - what the
        others did says nothing about it)."""
        after = _shift(when, timedelta(minutes=correlation.RESPONSE_SLACK_MINUTES))
        ok = refused = 0
        for row in alert.evidence:
            at = _moment(row.get("_created"))  # (a time a plug-in wrote that is none: the row says nothing of when)
            if at is None or at <= after or (account and str(row.get("User", "")).strip().lower() != account):
                continue
            if str(row.get("Result", "")).strip().lower().startswith("success"):
                ok += 1
            else:
                refused += 1
        return ok, refused

    def _apply_responses(self, alert_id: int, wake: bool = True, now: datetime | None = None) -> tuple[bool, bool]:
        """Responses on record about the alert's account that came at or after the moment the alert began: each is
        listed with the alert ("Response"), and the response's own entry names the alert. A response lowers the risk
        score - unless successful sign-ins of the alert came after it: then it did not end this, counts for nothing,
        and the score goes UP (whoever is behind it can still get in). Refused attempts after a response change nothing.

        What was done before the alert's first event is no answer to it - it is what came before, often its cause (a
        password reset, and the person signs in minutes later; an account disabled, and then a sign-in "while
        disabled") - and the sign-ins of the alert all come after it: linked, it would read as "did not end this".

        An alert about several accounts is answered by what was done about all of them - or, when it names the accounts
        to secure (correlation.SECURE_FIELD: a slow spray's that got past the password), about each of those: the
        points count once, when every one of them has that response and it ended this for each (only that account's
        sign-ins after its own response say it did not); until then it is listed with who is done and who is still open.

        Worked out afresh every time (the rule's own score and factors come back with each scan): an alert that carries
        a response that no longer counts loses it, with its points.
        Returns (a response is linked, the alert came back on screen - or was marked new - because the response did not
        end it). (``now``: the time of the scan - what changed, changed then.)"""
        at = _iso(now or utcnow())
        row = self._store.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
        if row is None or row["signal"] or row["plugin_id"] == SYSTEM_PLUGIN:
            return False, False
        alert = Alert.from_row(row)
        began = alert.when
        about = self._alerts_about(alert.subjects, alert.id)
        for rule in correlation.RESPONSES:  # responses about the same thing (a device), whoever it belongs to
            value = str(alert.fields.get(rule.same) or "") if rule.same else ""
            if value:
                known = {o.id for o in about}
                about += [o for o in self._alerts_naming(rule.same, value, alert.id)
                          if o.signal == rule.signal and o.id not in known]
        latest: dict[str, Alert] = {}  # one per kind of response: the most recent
        accounts = {s for s in alert.subjects if "@" in s}
        # An alert that names the accounts a response must cover (a slow spray: those that got past the password): per
        # kind of response, the most recent for each of them - what was done about its other accounts does not count
        secure = correlation.accounts_to_secure(alert.fields)
        each: dict[str, dict[str, Alert]] = {}
        for other in about:
            rule = correlation.RESPONSE_SIGNALS.get(other.signal)
            if rule is None or not rule.answers(alert.rule_id, alert.title):
                continue  # this response does nothing about this kind of alert
            if rule.same:
                if not alert.fields.get(rule.same) or str(other.fields.get(rule.same) or "") != str(alert.fields[rule.same]):
                    continue  # about another device (or the alert names none)
            elif secure is None and len(accounts) > 1 and not accounts <= set(other.subjects):
                continue  # an alert about several accounts is not answered by what was done about one of them
            if not (began <= other.when <= _shift(alert.when, timedelta(days=rule.days))):
                continue
            if secure is not None and not rule.same:
                for account in sorted(secure & set(other.subjects)):
                    if rule.undone_by and any(x.signal == rule.undone_by and x.when > other.when and account in x.subjects
                                              for x in about):
                        continue  # taken back since (that account was enabled again)
                    done = each.setdefault(other.signal, {})
                    if account not in done or other.when > done[account].when:
                        done[account] = other
                continue
            if rule.undone_by and any(x.signal == rule.undone_by and x.when > other.when for x in about):
                continue  # taken back since (the account was enabled again)
            if other.signal not in latest or other.when > latest[other.signal].when:
                latest[other.signal] = other
        mine = [(p, t) for p, t in alert.factors if str(t).startswith(correlation.RESPONSE_PREFIX)]
        own = [(p, t) for p, t in alert.factors if not str(t).startswith(correlation.RESPONSE_PREFIX)]
        base_score = alert.score - sum(p for p, _t in mine)
        added, lines, continued = [], [], 0
        failing: dict[str, Alert] = {}  # the responses that did not end it (by their alert key, and the account)
        for kind, other in sorted(latest.items(), key=lambda kv: kv[1].when):
            rule = correlation.RESPONSE_SIGNALS[kind]
            when, by = f"{timefmt.stamp_year(other.when)}", other.fields.get("Initiated by") or "unknown"
            ok, refused = self._since(alert, other.when)
            if ok:
                continued += ok
                failing[other.key] = other
                added.append((0, f"{correlation.RESPONSE_PREFIX}{rule.label.lower()} {when} by {by} - but it did not end this: "
                                 f"{_count(ok, 'successful sign-in')} of this alert came after it"))
                lines.append(f"{rule.label} {when} by {by} - {NOT_ENDED} ({_count(ok, 'successful sign-in')} since)")
            else:
                since = f" ({_refused(refused)})" if refused else ""
                added.append((rule.points, correlation.RESPONSE_PREFIX + rule.text.format(when=when, by=by) + since))
                lines.append(f"{rule.label} {when} by {by}{since}")
            self._name_alert(other, alert.title, at)
        for kind, done in sorted(each.items(), key=lambda kv: max(o.when for o in kv[1].values())):
            # Its points once, and only when every account to secure has it and it ended this for each; the others
            # are listed with who is done and who is still open
            rule = correlation.RESPONSE_SIGNALS[kind]
            standing, failed = [], []
            for account, other in sorted(done.items()):
                when, by = f"{timefmt.stamp_year(other.when)}", other.fields.get("Initiated by") or "unknown"
                ok, refused = self._since(alert, other.when, account)
                if ok:
                    continued += ok
                    failed.append(account)
                    failing[f"{other.key} ({account})"] = other
                    added.append((0, f"{correlation.RESPONSE_PREFIX}{rule.label.lower()} for {account} ({when} by {by}) - "
                                     f"but it did not end this: {_count(ok, 'successful sign-in')} of that account came after it"))
                    lines.append(f"{rule.label} {when} by {by} ({account}) - {NOT_ENDED} ({_count(ok, 'successful sign-in')} since)")
                else:
                    since = f"; {_refused(refused)}" if refused else ""
                    standing.append(f"{account} ({when} by {by}{since})")
                    lines.append(f"{rule.label} {when} by {by} ({account}{since})")
                self._name_alert(other, alert.title, at)
            still = sorted(secure - set(done))
            if standing and not still and not failed:
                added.append((rule.points, f"{correlation.RESPONSE_PREFIX}{rule.label.lower()} for {', '.join(standing)} - "
                                           f"{rule.effect}"))
            elif standing:
                added.append((0, f"{correlation.RESPONSE_PREFIX}{rule.label.lower()} for {', '.join(standing)} - "
                                 + (f"not yet for {', '.join(still)}; it counts once every account to secure has it"
                                    if still else "it counts for nothing while it did not end this for every account")))
            if still:
                lines.append(f"{rule.label} not yet: {', '.join(still)}")
        # A response that names this alert but no longer counts for it (taken back, from before the alert began, or
        # no longer the latest of its kind) stops naming it - unless another alert of the same name lists it still
        linked = {o.id for o in latest.values()} | {o.id for done in each.values() for o in done.values()}
        for other in about:
            rule = correlation.RESPONSE_SIGNALS.get(other.signal)
            notes = str(other.fields.get("Related alerts") or "").split("\n")
            if rule is None or other.id in linked or alert.title not in notes:
                continue
            listed = f"{rule.label} {timefmt.stamp_year(other.when)} by {other.fields.get('Initiated by') or 'unknown'}"
            if any(o.title == alert.title and not o.signal and listed in str(o.fields.get("Response") or "") for o in about):
                continue
            theirs = dict(other.fields)
            if any(n != alert.title for n in notes if n):
                theirs["Related alerts"] = "\n".join(n for n in notes if n and n != alert.title)
            else:
                theirs.pop("Related alerts", None)
            self._store.execute("UPDATE alerts SET fields=?, changed_at=? WHERE id=?", (json.dumps(theirs), at, other.id))
        if continued:
            added.append((correlation.CONTINUED_POINTS,
                          f"{correlation.RESPONSE_PREFIX}the activity {correlation.CONTINUED_MARK} - whoever is behind it "
                          f"can still sign in (the password is known, or there is another way in)"))
        fields = dict(alert.fields)
        if lines:
            fields["Response"] = "\n".join(lines)
        else:
            fields.pop("Response", None)
        # (what it follows on from - radar.ties - is rated with the responses in view; where the lines would take the
        #  score past 100 or below 0 they give way, so the points shown still add up to it)
        score, factors = ties.rate(base_score + sum(p for p, _t in added), own + added,
                                   self._ties_with_earlier(alert.key))
        # That a response did not end it is told once for each response, the first time a scan links it (not at start:
        # relink_responses links quietly what is on record and not linked yet - such as a response a scan of 1.0.15
        # stored before it stopped, which did not write a delivery whole as this version does; the scan that reads the
        # response again tells it): a dismissed or snoozed alert comes back, an open one is marked new and shown again.
        # What an earlier version had linked it told then.
        told = {x for x in str(alert.fields.get(TOLD_FIELD) or "").split("\n") if x}
        untold = {k: o for k, o in failing.items() if k not in told}
        since = _kept_time(self._store, TOLD_SINCE)
        new = [o for o in untold.values() if not (since is not None and o.first_seen < since)]
        woke = bool(new) and wake and alert.status in (ACTIVE, DISMISSED, SNOOZED)
        if wake and untold:
            fields[TOLD_FIELD] = "\n".join(sorted(told | set(untold)))
        if woke:  # back among the reminders: that RADAR closed it is past (and what it came back for before)
            fields = {k: v for k, v in _open_again(fields).items() if k != REOPENED_FIELD}
        if score != alert.score or factors != list(alert.factors) or fields != alert.fields or woke:
            back = (int(woke), alert.status)  # (only from the status it was read in: see STATUS_IF_UNCHANGED)
            self._store.execute(
                "UPDATE alerts SET score=?, factors=?, fields=?, snooze_until=CASE WHEN ? AND status=? THEN NULL ELSE "
                "snooze_until END, seen_at=CASE WHEN ? AND status=? THEN NULL ELSE seen_at END, "
                "status=CASE WHEN ? AND status=? THEN ? ELSE status END, changed_at=? WHERE id=?",
                (score, json.dumps([list(x) for x in factors]), json.dumps(fields), *back, *back, *back, ACTIVE, at,
                 alert_id))
        return bool(added), woke

    def _name_alert(self, response: Alert, title: str, at: str) -> None:
        """The response's own entry names the alert it is linked to (under "Related alerts", once - in the order of
        their titles: the same whichever order a scan linked them in). ``at``: when (changed_at)."""
        theirs = dict(response.fields)
        named = [x for x in str(theirs.get("Related alerts") or "").split("\n") if x]
        if title not in named:
            theirs["Related alerts"] = "\n".join(sorted({*named, title}))
            response.fields = theirs  # (one response for several accounts of the alert: named once)
            self._store.execute("UPDATE alerts SET fields=?, changed_at=? WHERE id=?",
                                (json.dumps(theirs), at, response.id))

    # -------------------------------------------------------- correlation
    def correlate_all(self, min_severity: Severity = Severity.LOW, quiet: Iterable[Any] | None = None,
                      back: list[Alert] | None = None) -> list[Alert]:
        """Re-check every stored signal (after upgrades / rule changes). Returns newly activated signals. What is merged
        into a signal it turns back into context - or brings up - is settled as a scan settles it (_settle_all; ``quiet``:
        what the user switched off now - None: what the last scan was handed -, an entry made since the last scan looked
        at as a scan looks at it): an alert is never left in one nobody sees. (What comes back is marked new: the
        reminders show it - ``back``: given, what came back is added to it, to be announced.)"""
        with self._lock:
            rows = self._store.query("SELECT id, key, status FROM alerts WHERE signal<>''")
            activated, flipped = [], []
            for r in rows:
                if self._correlate_signal(r["id"]):
                    activated.append(r["id"])
                now = self._store.query_one("SELECT status FROM alerts WHERE id=?", (r["id"],))
                if now is not None and now["status"] != r["status"]:
                    flipped.append(r["key"])
            # (and, whatever left it so, an alert merged into a muted one that is merged into none - context, below the
            #  level - is looked at: but for what was hidden before the update, nothing is merged into such an alert)
            skip = self._hidden_at_update() | set(flipped)
            flipped += [r["key"] for r in self._store.query(
                f"SELECT key, status, fields FROM alerts WHERE status=? AND key IN (SELECT {MERGED_HOST} FROM alerts "
                f"INDEXED BY ix_alerts_merged_into WHERE {_MERGED})", (MUTED,))
                if not _merged_by_key(r) and r["key"] not in skip]
            self._came_back(self._settle_outside(flipped, min_severity, quiet), back)
            return [a for a in (self.get(i) for i in activated) if a and a.status == ACTIVE]

    def _came_back(self, ids: Iterable[int], back: list[Alert] | None) -> None:
        """Add the alerts of these ids that are in the reminders to ``back`` (when given)."""
        if back is not None:
            back += [a for a in (self.get(i) for i in dict.fromkeys(ids)) if a and a.status == ACTIVE]

    def _settle_outside(self, changed: list[str], min_severity: Severity, quiet: Iterable[Any] | None,
                        touched: Iterable[int] = ()) -> list[int]:
        """What is merged into alerts that stopped (or started) being shown outside a scan - at start, or the user put
        them back -, settled as a scan settles it; with ``quiet`` also what a switch-off entry made since the last scan
        covers (_newly_switched_off: it is looked at here, as by a scan - and counts as looked at only with what it brings
        back: _together). ``touched``: the ids of alerts that are steps of a story and partners again (put back): their
        ties, the responses on record and the signals about their accounts are worked out as for an alert a scan stored
        (_settle_all)."""
        known = quiet is not None
        entries = list(quiet) if quiet is not None else self._entries_kept()
        at = utcnow()
        with self._together():
            self._hidden_by_entries(entries if known else None, at)
            changed = list(changed) + (self._newly_switched_off(entries, at) if known else [])
            if not changed:
                return []
            return self._settle_all({}, changed, list(touched), min_severity, entries, entries, known, at)

    def _alerts_naming(self, field: str, value: str, exclude_id: int) -> list[Alert]:
        """The alerts whose field of that name has exactly this value."""
        if not (field and value):
            return []
        rows = self._store.query("SELECT * FROM alerts WHERE id<>? AND fields LIKE ?", (exclude_id, f"%{json.dumps(value)}%"))
        return [a for a in (Alert.from_row(r) for r in rows) if str(a.fields.get(field) or "") == value]

    def _alerts_about(self, subjects: list[str], exclude_id: int, signals: bool = False) -> list[Alert]:
        """The alerts about any of these accounts (``signals``: only the signals among them)."""
        if not subjects:
            return []
        cond = " OR ".join("subjects LIKE ?" for _ in subjects)
        rows = self._store.query(f"SELECT * FROM alerts WHERE {'signal<>? AND ' if signals else ''}id<>? AND ({cond})",
                                 (*([""] if signals else []), exclude_id,
                                  *[f"%{json.dumps(s)}%" for s in subjects]))  # (as the subjects are stored)
        return [Alert.from_row(r) for r in rows]

    def _correlate_around(self, ids: Iterable[int], flipped: set[str] | None = None,
                          now: datetime | None = None) -> list[int]:
        """Correlate the signals among these alerts and every signal about the same people - each once (the accounts
        of many alerts are looked up together). Returns the signals that just became active. ``flipped``: filled in
        with the keys of the signals it brought up or turned back into context. (``now``: the time of the scan.)"""
        alerts = [a for a in (self.get(i) for i in dict.fromkeys(ids)) if a is not None]
        signals = {a.id: a for a in alerts if a.signal}
        subjects = sorted({s for a in alerts for s in a.subjects})
        for i in range(0, len(subjects), 100):
            for a in self._alerts_about(subjects[i:i + 100], 0, signals=True):
                signals.setdefault(a.id, a)
        out = []
        for sig_id, sig in sorted(signals.items(), key=lambda s: (s[1].when, s[1].key)):  # (not the order of storing)
            if self._correlate_signal(sig_id, now):
                out.append(sig_id)
            if flipped is not None:
                left = self._store.query_one("SELECT status FROM alerts WHERE id=?", (sig_id,))
                if left is not None and left["status"] != sig.status:
                    flipped.add(sig.key)
        return out

    def _partners(self, sig: Alert) -> list[tuple[correlation.Correlation, Alert]]:
        """The alerts that make the signal an alert (radar.correlation), each with the rule by which it does - in the
        order of their time, then key (not the order a scan stored them in)."""
        hits: list[tuple[correlation.Correlation, Alert]] = []
        rated = ties.own_score(sig.score, sig.factors)   # what its rule gave it: not what a tie made of it
        # an alert it follows on from (radar.ties) raises it already: as its partner it would count twice
        earlier = {t.earlier_key for t in self.ties_of(sig.key)}
        about: list[Alert] | None = None
        for rule in correlation.CORRELATIONS:
            if rule.signal != sig.signal or rated < rule.min_signal_score:
                continue
            if about is None:
                about = sorted(self._alerts_about(sig.subjects, sig.id), key=lambda a: (a.when, a.key))
            for other in about:
                if other.key in earlier:
                    continue
                if rule.partner == correlation.ANY_ALERT:
                    ok = (not other.signal and other.severity >= Severity.MEDIUM and other.plugin_id != SYSTEM_PLUGIN
                          and other.rule_id not in correlation.NOT_A_PARTNER_RULES and other.status != MUTED
                          and other.rule_id not in rule.exclude_partner_rules
                          # a chain the signal is itself a step of says nothing new about it
                          and not any(row.get("_key") == sig.key for row in other.evidence))
                else:
                    ok = other.signal == rule.partner
                delta = (other.when - sig.when).total_seconds() / 86400
                if ok and -rule.days_before <= delta <= rule.days_after:
                    hits.append((rule, other))
        return hits

    def _correlate_signal(self, signal_id: int, now: datetime | None = None) -> bool:
        """Escalate a signal when a partner exists - worked out afresh every time, so a signal whose partner no
        longer counts (it was judged anew, or the rules changed) goes back to being context. Returns True if it
        just became active. (``signal_id``: a stored signal - correlate_all and _correlate_around hand those only.
        ``now``: the time of the scan - what changed, changed then.)"""
        at = _iso(now or utcnow())
        sig = self.get(signal_id)
        own = [tuple(x) for x in sig.factors if not str(x[1]).startswith(correlation.REASON_PREFIXES)]
        was_correlated = len(own) != len(sig.factors)
        own_score = max(0, sig.score - sum(int(p) for p, t in sig.factors if str(t).startswith(correlation.REASON_PREFIXES)))
        hits = self._partners(sig)
        if not hits:
            if not was_correlated:
                return False
            fields = dict(sig.fields)
            fields.pop("Correlated with", None)
            # (one that follows on from an earlier step - radar.ties - stays what that made of it)
            own_score, own = ties.rate(own_score, own, self._ties_with_earlier(sig.key))
            tied = any(str(t).startswith(ties.TIE_PREFIX) for _p, t in own)
            leaves = sig.status in (ACTIVE, SNOOZED) and not tied
            self._store.execute(
                f"UPDATE alerts SET score=?, severity=?, factors=?, fields=?, {STATUS_IF_UNCHANGED}, snooze_until=CASE "
                "WHEN ? AND status=? THEN NULL ELSE snooze_until END, changed_at=? WHERE id=?",
                (own_score, int(_severity_for(own_score - ties.tie_points(own))), json.dumps([list(x) for x in own]),
                 json.dumps(fields), sig.status, MUTED if leaves else sig.status,
                 int(leaves and sig.status == SNOOZED), sig.status, at, sig.id))
            return False
        factors = list(own)
        reasons = [r for _, r in factors]
        partners: list[str] = []
        for rule, other in hits:
            days = max(0, round((other.when - sig.when).total_seconds() / 86400))
            reason = rule.reason.format(partner=other.title, days=days)
            if reason not in reasons:
                factors.append((rule.points, reason))
                reasons.append(reason)
            if other.title not in partners:
                partners.append(other.title)
            if not other.signal:  # tell the partner alert about the signal, too
                fields = dict(other.fields)
                note = f"{sig.title} ({sig.when.astimezone():%d.%m.%Y})"
                if note not in fields.get("Related signals", ""):
                    fields["Related signals"] = "\n".join(x for x in (fields.get("Related signals"), note) if x)
                    self._store.execute("UPDATE alerts SET fields=?, changed_at=? WHERE id=?",
                                        (json.dumps(fields), at, other.id))
        # (what it follows on from - radar.ties - is rated with the partners' points in view: the lines give way before
        #  the score passes 100, so the points shown still add up to it)
        score, factors = ties.rate(own_score + sum(p for p, _ in factors[len(own):]), factors,
                                   self._ties_with_earlier(sig.key))
        score = min(100, score)
        # (in the order of the partners' time - _partners -, but as they are where only that order is new: the same
        #  partners and lines read again are not written anew)
        factors = _order_kept(factors, [tuple(x) for x in sig.factors])
        partners = _order_kept(partners, [x for x in str(sig.fields.get("Correlated with") or "").split("\n") if x])
        fields = dict(sig.fields)
        fields["Correlated with"] = "\n".join(partners)
        # (one merged into another is out as a dismissed one is: a partner does not bring it back)
        activate = sig.status == MUTED and score >= 25 and not sig.fields.get("Merged into")
        if activate or sig.status in (ACTIVE, SNOOZED):
            fields = _open_again(fields)
        level = _severity_for(score - ties.tie_points(factors))
        if (score == sig.score and factors == [tuple(x) for x in sig.factors] and fields == sig.fields and not activate
                and level == sig.base_severity):  # (read again, it is stored at its own level: raised again here)
            return False
        self._store.execute(
            f"UPDATE alerts SET score=?, severity=?, factors=?, fields=?, {STATUS_IF_UNCHANGED}, seen_at=CASE WHEN ? "
            "AND status=? THEN NULL ELSE seen_at END, changed_at=? WHERE id=?",
            (score, int(level), json.dumps([list(x) for x in factors]),
             json.dumps(fields), sig.status, ACTIVE if activate else sig.status, int(activate), sig.status, at, sig.id))
        return activate

    def replace_assessment(self, f: Finding, min_severity: Severity = Severity.LOW,
                           as_read: dict[str, tuple] | None = None, quiet: Iterable[Any] | None = None,
                           back: list[Alert] | None = None,
                           only_worse: bool = False) -> tuple[Alert, Alert] | None:
        """Overwrite score/severity/explanation of an open alert with a newer assessment of the same events.

        Unlike :meth:`ingest` this may LOWER the rating (used after tuning: the rescore command). Returns (before,
        after) or None.

        ``only_worse`` (the run of the rules after an update, which nobody asked for): an assessment that rates the
        alert lower than its rule rated it leaves it as the scans left it - returned as (before, before) -, as a scan's
        finding that reads it lower does (ingest). What the PC holds of the sign-ins grows old (the history after its
        days, a known attacker address a week after its proof): judged again later, an alert is judged with less than
        the scans had. One that makes an alert on screen worse (_worse) is marked new and added to ``back``: told, as a
        scan tells it.
        An alert that drops below ``min_severity`` is muted (it stays in the history, no reminder). What it follows on
        from (radar.ties) still raises it: its new own score is rated with its ties.

        ``as_read``: the open alerts as they were stored when the assessment began to read (open_as_stored). An alert
        that was not open then, or for which a scan has stored a finding since that changed its rating or title, is
        left as the scan left it (None): the scan judged later events.

        Settled as a scan settles it (_settle_all), with ``quiet``: what the user switched off now (None: the entries
        the last scan was handed - before any, the notes the alerts carry). ``back``: filled in with the alerts that
        came back on screen - what was merged into it, when it is judged below the level now, an alert a tie or a
        response made worse, a signal its partners brought up: to be announced as a scan's are. Written together, as a
        scan is (_together): the new rating, and what it settles."""
        with self._lock, self._together():
            f = _tidy(f)
            row = self._store.query_one("SELECT * FROM alerts WHERE key=? AND status IN (?,?)", (f.key, ACTIVE, SNOOZED))
            if row is None:
                return None
            if as_read is not None:
                then, now = as_read.get(f.key), _as_stored(row)
                if then is None or (now[0] != then[0] and now[1:] != then[1:]):
                    return None
            before = Alert.from_row(row)
            if only_worse and _score(f) < ties.own_score(before.score, before.factors):
                return before, before
            sev = Severity.parse(f.severity)
            score, factors = ties.rate(_score(f), f.factors, self._ties_with_earlier(f.key))
            status = before.status if _shown(sev, score, factors) >= min_severity else MUTED
            fields = _taken_over(before.fields, f.fields)  # (the new explanation's, and what the store wrote itself)
            if status != MUTED:  # (still a reminder: an earlier version may have left it a note of a state it had left)
                fields = _open_again(fields)
            evidence = before.evidence
            if f.evidence:
                # An old row inside the time span the new evidence covers, but left out, was excluded on purpose
                # (e.g. the user's own MFA prompt). Older rows, rows without a timestamp and non-interactive rows
                # (purged from the local history after a few hours) are kept.
                # (times as times, whatever a plug-in wrote: one that is no time spans nothing)
                new_sigs = {_evidence_sig(r) for r in f.evidence}
                times = [t for t in (_moment(r.get("_created")) for r in f.evidence) if t is not None]
                lo, hi = (min(times), max(times)) if times else (None, None)
                drop = {_evidence_sig(r) for r in before.evidence
                        if lo is not None and (t := _moment(r.get("_created"))) is not None and lo <= t <= hi
                        and r.get("Type") != "Non-interactive" and _evidence_sig(r) not in new_sigs}
                evidence = _merge_evidence(before.evidence, f.evidence, drop)
                if before.plugin_id == correlation.SUMMARY_PLUGIN:
                    evidence = f.evidence[:MAX_EVIDENCE]  # a summary lists what it is made of now
            self._store.execute(
                f"UPDATE alerts SET severity=?, score=?, factors=?, title=?, summary=?, recommendation=?, fields=?, "
                f"{STATUS_IF_UNCHANGED}, evidence=?, snooze_until=CASE WHEN ?='muted' AND status=? THEN NULL ELSE "
                "snooze_until END WHERE id=?",
                (int(sev), score, json.dumps([list(x) for x in factors]), f.title, f.summary or before.summary,
                 f.recommendation or before.recommendation, json.dumps(fields), before.status, status,
                 json.dumps(evidence, default=str), status, before.status, before.id))
            self._keep_keys(f.key, f.keys)
            at = utcnow()
            known = quiet is not None
            entries = list(quiet) if quiet is not None else self._entries_kept()
            self._hidden_by_entries(entries if known else None, at)
            merges = _merges([f])
            # (handed the entries: one made since the last scan is looked at as a scan looks at it - what is merged into
            #  an alert it switches off comes back - and they count as seen, as a scan's do)
            changed = [f.key] + (self._newly_switched_off(entries, at) if known else [])
            came = self._settle_all(merges, changed, [before.id], min_severity, entries, entries, known, at,
                                    judged=[f.key])
            self._learn_hosts(merges, entries if known else None, at)  # (as the reassessment leaves the alerts)
            self._mark_changes({row["id"]: row}, at)  # (judged anew as it was: not changed)
            if back is not None:
                back.extend(a for a in (self.get(i) for i in dict.fromkeys(came)) if a and a.status == ACTIVE)
            after = self.get(before.id)
            if only_worse and after is not None and after.status == ACTIVE and before.status == ACTIVE \
                    and _worse(before.severity, before.score, after.severity, after.score):
                self._store.execute("UPDATE alerts SET seen_at=NULL WHERE id=? AND status=?", (after.id, ACTIVE))
                after = self.get(before.id)
                if back is not None and after is not None and after.id not in {a.id for a in back}:
                    back.append(after)
            return before, after

    def open_as_stored(self) -> dict[str, tuple]:
        """Every open (active or snoozed) alert as it is stored now: key -> _as_stored (replace_assessment's
        ``as_read``)."""
        rows = self._store.query("SELECT key, last_seen, severity, score, title FROM alerts WHERE status IN (?,?)",
                                 (ACTIVE, SNOOZED))
        return {r["key"]: _as_stored(r) for r in rows}

    def any_open(self, keys: Iterable[str]) -> bool:
        """Is one of these alerts still a reminder?"""
        keys = list(keys)
        if not keys:
            return False
        row = self._store.query_one(
            f"SELECT COUNT(*) AS n FROM alerts WHERE key IN ({','.join('?' * len(keys))}) AND status IN (?,?)",
            (*keys, ACTIVE, SNOOZED))
        return bool(row and row["n"])

    # -------------------------------------------------------- system notes
    def raise_system(self, key: str, title: str, summary: str, recommendation: str = "",
                     links: list[tuple[str, str]] | None = None, severity: Severity = Severity.MEDIUM,
                     update: bool = True) -> Alert | None:
        """App-health reminder (sign-in needed, access denied ...). Pops once until resolved. ``update`` False: one
        that is there already stays as it was said (a text that changes with every scan does not replace it)."""
        if not update and self._store.query_one("SELECT id FROM alerts WHERE key=?", (f"{SYSTEM_PLUGIN}:{key}",)):
            return None
        finding = Finding(key=f"{SYSTEM_PLUGIN}:{key}", title=title, severity=severity, summary=summary,
                          recommendation=recommendation, links=links or [], rule_id="health",
                          occurred_at=utcnow())
        popped = self.ingest(SYSTEM_PLUGIN, [finding], min_severity=Severity.INFO)
        return popped[0] if popped else None

    def resolve_system(self, key: str) -> bool:
        """Remove a system reminder once the problem is gone (so it can pop again if it recurs)."""
        return self._store.execute("DELETE FROM alerts WHERE key=?", (f"{SYSTEM_PLUGIN}:{key}",)) > 0

    # ------------------------------------------------------------ queries
    def get(self, alert_id: int) -> Alert | None:
        row = self._store.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return Alert.from_row(row) if row else None

    def active(self) -> list[Alert]:
        rows = self._store.query("SELECT * FROM alerts WHERE status=? ORDER BY severity DESC, score DESC, last_seen DESC",
                                 (ACTIVE,))
        return [Alert.from_row(r) for r in rows]

    def count_unseen(self) -> int:
        row = self._store.query_one("SELECT COUNT(*) AS n FROM alerts WHERE status=? AND seen_at IS NULL", (ACTIVE,))
        return int(row["n"]) if row else 0

    def mark_seen(self, ids: Iterable[int]) -> None:
        now = _iso(utcnow())
        for i in ids:
            self._store.execute("UPDATE alerts SET seen_at=? WHERE id=? AND seen_at IS NULL", (now, int(i)))

    def count_active(self) -> int:
        row = self._store.query_one("SELECT COUNT(*) AS n FROM alerts WHERE status=?", (ACTIVE,))
        return int(row["n"]) if row else 0

    def latest_about(self, subject: str, rule_ids: Iterable[str], user_id: str = "") -> Alert | None:
        """Most recent alert (any status) of these rules about a UPN (or with the user's object id in its key) -
        e.g. a dismissed attack reminder."""
        rule_ids = list(rule_ids)
        if not (subject or user_id) or not rule_ids:
            return None
        row = self._store.query_one(
            f"SELECT * FROM alerts WHERE rule_id IN ({','.join('?' * len(rule_ids))}) AND (subjects LIKE ? OR key LIKE ?) "
            f"ORDER BY last_seen DESC LIMIT 1",
            (*rule_ids, f"%{json.dumps((subject or '-').lower())}%", f"%|{user_id}|%" if user_id else "-"))
        return Alert.from_row(row) if row else None

    def latest_of_rule(self, rule_id: str) -> Alert | None:
        """The most recent stored finding of a rule, whatever its state (e.g. the last weekly report)."""
        row = self._store.query_one("SELECT * FROM alerts WHERE rule_id=? ORDER BY last_seen DESC LIMIT 1", (rule_id,))
        return Alert.from_row(row) if row else None

    def find_by_title(self, title: str) -> Alert | None:
        """Most recent alert with this title (exact, else the title as a prefix - titles may get a suffix)."""
        title = (title or "").strip()
        if not title:
            return None
        row = (self._store.query_one("SELECT * FROM alerts WHERE title=? ORDER BY last_seen DESC LIMIT 1", (title,))
               or self._store.query_one("SELECT * FROM alerts WHERE title LIKE ? ESCAPE '\\' ORDER BY last_seen DESC "
                                        "LIMIT 1", (title.replace("\\", "\\\\").replace("%", "\\%")
                                                    .replace("_", "\\_") + "%",)))
        return Alert.from_row(row) if row else None

    def since(self, when: datetime) -> list[Alert]:
        """All alerts (any status) updated or occurred since ``when``."""
        rows = self._store.query("SELECT * FROM alerts WHERE last_seen>=? OR occurred_at>=?", (_iso(when), _iso(when)))
        return [Alert.from_row(r) for r in rows]

    def recent(self, limit: int = 200) -> list[Alert]:
        rows = self._store.query("SELECT * FROM alerts ORDER BY last_seen DESC LIMIT ?", (limit,))
        return [Alert.from_row(r) for r in rows]

    # ------------------------------------------------------------ actions
    def dismiss(self, ids: Iterable[int]) -> None:
        now = _iso(utcnow())
        for i in ids:
            self._store.execute("UPDATE alerts SET changed_at=CASE WHEN status=? THEN changed_at ELSE ? END, status=?, "
                                "dismissed_at=?, snooze_until=NULL WHERE id=?", (DISMISSED, now, DISMISSED, now, int(i)))

    def dismiss_shown(self, shown: Iterable[Alert]) -> list[int]:
        """Dismiss these alerts as a window showed them - only while each is still that: in the same state, with the
        rating its rule gave it and the score it had (what an ingest changes when a scan makes it worse; it then pops
        up). One statement each: the window never waits for a scan. Returns the ids dismissed."""
        now = _iso(utcnow())
        done = []
        for a in shown:
            base = a.base_severity if a.base_severity is not None else a.severity
            if self._store.execute("UPDATE alerts SET status=?, dismissed_at=?, snooze_until=NULL, changed_at=? "
                                   "WHERE id=? AND status=? AND severity=? AND score=?",
                                   (DISMISSED, now, now, a.id, a.status, int(base), a.score)):
                done.append(a.id)
        return done

    def reactivate(self, ids: Iterable[int], min_severity: Severity = Severity.LOW, quiet: Iterable[Any] | None = None,
                   back: list[Alert] | None = None) -> int:
        """Put dismissed, snoozed or logged-only alerts back among the reminders, marked as new (unseen) - without
        the note of why they had left them (ENDED_NOTES), nor what RADAR brought them back for before: they are back
        because the user put them back. One merged into another is not merged into that one again (OUT_OF_FIELD). One
        a switch-off entry covers is shown by the user's decision: no entry made before it was put back covers it
        (PUT_BACK_FIELD), and it carries no note of being switched off - an entry made later does, as any.
        Returns how many changed. (System notes are left alone: they come and go with their cause.)

        What follows from it is settled at once, written together with it (_together), as for an alert a scan stored
        (_settle_outside): a step of a story and a partner again, an alert put back is tied to the alerts around it
        (both ways), the responses on record are linked to it, and the signals about its accounts are correlated anew -
        on screen at once, not at the next scan or start. What that brings back or up as a scan would - another alert a
        new tie makes worse, a signal it is a partner of now - is added to ``back`` (when given), to be announced as a
        scan's is; an alert put back is not: the user is looking at it. ``min_severity``, ``quiet``: the notification
        level and what the user switched off now (None: what the last scan was handed) - read from the settings by the
        caller, before: nothing in here asks the settings or the network."""
        with self._lock, self._together():
            put: list[int] = []
            at = utcnow()
            entries = list(quiet) if quiet is not None else self._entries_kept()  # (None: by the note it carries)
            for i in ids:
                row = self._store.query_one("SELECT * FROM alerts WHERE id=?", (int(i),))
                if row is None:
                    continue
                fields = json.loads(row["fields"] or "{}")
                cleaned = {k: v for k, v in _open_again(fields).items()
                           if k not in (REOPENED_FIELD, quiet_rules.NOTE_FIELD)}
                if fields.get("Merged into") and fields.get(MERGED_KEY_FIELD):
                    cleaned = _with_out_of(cleaned, str(fields[MERGED_KEY_FIELD]))
                if _switched_off(row, entries, at):  # put back although an entry covers it: from now on none made before
                    cleaned[PUT_BACK_FIELD] = _iso(at)
                # (the fields only if they are still as they were read: another program on the same database - the
                #  rescore command - may write in between)
                if self._store.execute(
                        "UPDATE alerts SET status=?, dismissed_at=NULL, snooze_until=NULL, seen_at=NULL, changed_at=?, "
                        "fields=CASE WHEN fields=? THEN ? ELSE fields END WHERE id=? AND status IN (?,?,?) AND plugin_id<>?",
                        (ACTIVE, _iso(at), row["fields"], json.dumps(cleaned) if cleaned != fields else row["fields"],
                         int(i), DISMISSED, SNOOZED, MUTED, SYSTEM_PLUGIN)):
                    put.append(int(i))
            if put:
                keys = [a.key for a in (self.get(i) for i in put) if a is not None]
                came = self._settle_outside(keys, min_severity, quiet, touched=put)
                self._came_back([i for i in came if i not in put], back)
            return len(put)

    def dismiss_all(self) -> None:
        now = _iso(utcnow())
        self._store.execute("UPDATE alerts SET status=?, dismissed_at=?, snooze_until=NULL, changed_at=? WHERE status=?",
                            (DISMISSED, now, now, ACTIVE))

    def snooze(self, ids: Iterable[int], minutes: int, now: datetime | None = None) -> None:
        now = now or utcnow()
        until = _iso(now + timedelta(minutes=minutes))
        for i in ids:
            self._store.execute("UPDATE alerts SET status=?, snooze_until=?, changed_at=? WHERE id=?",
                                (SNOOZED, until, _iso(now), int(i)))

    def wake_due_snoozes(self, now: datetime | None = None) -> int:
        """Re-activate snoozed alerts whose time has come. Returns how many woke up."""
        now = _iso(now or utcnow())
        return self._store.execute("UPDATE alerts SET status=?, snooze_until=NULL, changed_at=? WHERE status=? AND "
                                   "snooze_until<=?", (ACTIVE, now, SNOOZED, now))

    def purge(self, older_than_days: int, now: datetime | None = None) -> int:
        """Delete dismissed and logged-only alerts last seen before then - and with them their keys and ties. Not what an
        open alert (a reminder, or snoozed) stands on: the steps of its story (radar.ties), a signal's partner
        (radar.correlation), the responses on record about its accounts - they stay as long as it is open. Nor an alert
        others are merged into: it stays as long as they do (none is left merged into one that is gone)."""
        cutoff = _iso((now or utcnow()) - timedelta(days=older_than_days))
        with self._lock:
            # the steps of the open alerts' stories, all the way back
            kept = {r["key"] for r in self._store.query(
                "WITH RECURSIVE steps(key) AS (SELECT t.earlier_key FROM alert_ties t JOIN alerts a ON a.key=t.alert_key "
                "WHERE a.status IN (?,?) UNION SELECT t.earlier_key FROM alert_ties t JOIN steps s ON t.alert_key=s.key) "
                "SELECT key FROM steps", (ACTIVE, SNOOZED))}
            opened = [Alert.from_row(r) for r in self._store.query("SELECT * FROM alerts WHERE status IN (?,?)",
                                                                   (ACTIVE, SNOOZED))]
            who, titles = {s for a in opened for s in a.subjects}, {a.title for a in opened}
            partners = {t for a in opened if a.signal for t in str(a.fields.get("Correlated with") or "").split("\n") if t}
            gone: dict[str, int] = {}
            for r in self._store.query("SELECT id, key, title, subjects, fields, signal FROM alerts WHERE status IN (?,?) "
                                       "AND last_seen<?", (DISMISSED, MUTED, cutoff)):
                about = set(json.loads(r["subjects"] or "[]")) & who
                if r["key"] in kept or (r["title"] in partners and about) or (
                        r["signal"] in correlation.RESPONSE_RELATED  # a response: about its accounts, or naming it
                        and (about or set(str(json.loads(r["fields"]).get("Related alerts") or "").split("\n")) & titles)):
                    continue
                gone[r["key"]] = r["id"]
            # what a merged alert that stays is merged into stays - and so on, up its line (each alert is walked once)
            host = {r["key"]: str(r["host"]) for r in self._store.query(
                f"SELECT key, {MERGED_HOST} AS host FROM alerts INDEXED BY ix_alerts_merged_into WHERE {_MERGED}")}
            walked: set[str] = set()
            for key in host:
                while key in host and key not in gone and key not in walked:
                    walked.add(key)
                    key = host[key]
                    gone.pop(key, None)
            removed = self._store.execute_many("DELETE FROM alerts WHERE id=?", [(i,) for i in gone.values()])
            self._store.execute("DELETE FROM alert_keys WHERE alert_key NOT IN (SELECT key FROM alerts)")
            self._store.execute("DELETE FROM alert_ties WHERE alert_key NOT IN (SELECT key FROM alerts) "
                                "OR earlier_key NOT IN (SELECT key FROM alerts)")
            return removed
