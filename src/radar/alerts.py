"""AlertCenter: turns findings into persistent reminders with de-duplication, snooze and dismiss."""
from __future__ import annotations

from . import timefmt
import json
import logging
import threading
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

    @classmethod
    def from_row(cls, r) -> "Alert":
        base = Severity(r["severity"])
        score, factors = int(r["score"] or 0), [tuple(x) for x in json.loads(r["factors"] or "[]")]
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
        )

    @classmethod
    def from_finding(cls, plugin_id: str, f: Finding, status: str = "live") -> "Alert":
        """A transient alert (not stored) to show a live finding in the details window."""
        now = utcnow()
        return cls(id=0, key=f.key, plugin_id=plugin_id, rule_id=f.rule_id, severity=Severity.parse(f.severity),
                   title=f.title, summary=f.summary, recommendation=f.recommendation, fields=dict(f.fields),
                   evidence=list(f.evidence), links=list(f.links), occurred_at=f.occurred_at, first_seen=now,
                   last_seen=now, status=status, score=_score(f), factors=list(f.factors), subjects=list(f.subjects))

    @property
    def when(self) -> datetime:
        return self.occurred_at or self.first_seen

    @property
    def base_score(self) -> int:
        """The score without what responses on record took off (with what a tie added: see ties.own_score for the
        rule's own)."""
        return self.score - sum(int(p) for p, t in self.factors if str(t).startswith(correlation.RESPONSE_PREFIX))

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


def _score(f: Finding) -> int:
    """Findings without an explicit score get a representative one for their severity."""
    return int(f.score) if f.score is not None else _SEVERITY_SCORE[Severity.parse(f.severity)]


EVIDENCE_ID_FIELDS = ("_key", "Sign-in ID", "Audit ID", "Request ID", "ID")


def _evidence_sig(row: dict) -> str:
    """Identity of an evidence row: its log entry id if it has one (so a re-rendered row - e.g. a shorter
    Result text after an update - replaces the old copy instead of being listed twice), else its content."""
    for name in EVIDENCE_ID_FIELDS:
        if row.get(name):
            return f"{name}={row[name]}"
    return json.dumps(row, sort_keys=True)


REOPENED_FIELD = "Came back for"
NOT_ENDED = "did NOT end it"  # in the "Response" field: a response after which the alert's sign-ins went on
# A hidden field (linkify.HIDDEN_PREFIX): the responses (their alert keys) of which the alert was told that they did
# not end it - each is told once (_apply_responses)
TOLD_FIELD = "_Told it did not end it"
# What an alert keeps of its fields when a newer verdict is taken over (a later finding as high or higher, a
# reassessment): every other field is the new finding's - a line of the old verdict the new one no longer carries
# would contradict it. Kept are what the alert store writes into the alert itself, which no finding carries (a
# response on record, a correlation, the note of a rule switched off, why it came back, was merged, reassessed or
# closed - and on a response's own entry the alerts it answers) ...
KEPT_FIELDS = ("Response", "Correlated with", "Related signals", "Related alerts", quiet_rules.NOTE_FIELD,
               REOPENED_FIELD, "Merged into", "Reassessed", "Closed",
               # ... and the known attacker addresses among the alert's evidence: the evidence is collected over the
               # scans, and they say what it holds - a later scan that saw only the sign-ins of its own window names
               # none. (A finding that names some names its own.)
               chains.ATTACKER_ADDRESS_FIELD, TOLD_FIELD)


#: what the store writes when an alert leaves the reminders - another alert took its place (_supersede), an attack chain
#: of an earlier version no longer held ("Reassessed"), RADAR closed an alert (close_stale, retire_chains). An alert
#: that is a reminder again (active, or snoozed) carries none of them: they are no longer true - and one that says
#: "Merged into" is no step of a story (ties.is_step).
ENDED_NOTES = ("Merged into", "Reassessed", "Closed")
#: the note on an attack-chain alert of an earlier version that was still open when RADAR started (retire_chains)
CHAINS_RETIRED = ("RADAR no longer raises attack-chain alerts; what follows on from what is now shown on the alert "
                  "itself")
_WHEN = "COALESCE(occurred_at, first_seen)"  # an alert's time (Alert.when) in SQL


def _open_again(fields: dict[str, str]) -> dict[str, str]:
    """The fields of an alert that is a reminder (again): without the notes of a state it has left (ENDED_NOTES)."""
    return {k: v for k, v in fields.items() if k not in ENDED_NOTES}


def _taken_over(old: dict[str, str], new: dict[str, str]) -> dict[str, str]:
    """The fields of an alert that takes over a newer verdict: the new finding's, in its order, then what the alert
    keeps of its own (KEPT_FIELDS) that the new finding does not carry."""
    return {**new, **{k: v for k, v in old.items() if k in KEPT_FIELDS and k not in new}}


def _unheld(old: list[dict], new: list[dict]) -> list[dict]:
    """The rows of ``new`` that ``old`` does not hold, by their log entry's id (see _evidence_sig). A row stored
    before rows carried that id is the same row without it: an update does not make what was seen look new."""
    held = {_evidence_sig(r) for r in old}
    return [r for r in new if _evidence_sig(r) not in held
            and json.dumps({k: v for k, v in r.items() if k not in EVIDENCE_ID_FIELDS and not k.startswith("_")},
                           sort_keys=True) not in held]


def _merge_evidence(old: list[dict], new: list[dict], drop: set[str] | frozenset[str] = frozenset()) -> list[dict]:
    """New rows first, then old rows not in ``new`` (and not in ``drop``), newest first, capped."""
    seen: set[str] = set(drop)
    merged: list[dict] = []
    for row in list(new) + list(old):
        sig = _evidence_sig(row)
        if sig not in seen:
            seen.add(sig)
            merged.append(row)
    merged.sort(key=lambda r: r.get("Time", ""), reverse=True)
    return merged[:MAX_EVIDENCE]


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


class AlertCenter:
    def __init__(self, store: Store):
        self._store = store
        self._lock = threading.RLock()
        if store.kv_get("core", SCORES_TO_FIT):  # once, for a database of an earlier version (see ties.refit)
            with store.transaction():
                for row in store.query("SELECT id, score, factors FROM alerts WHERE score<=0 OR score>=100"):
                    fitted = ties.refit(row["score"], json.loads(row["factors"] or "[]"))
                    if fitted is not None:
                        store.execute("UPDATE alerts SET factors=? WHERE id=?",
                                      (json.dumps([list(x) for x in fitted]), row["id"]))
                store.kv_delete("core", SCORES_TO_FIT)

    # ------------------------------------------------------------ ingest
    def ingest(self, plugin_id: str, findings: Iterable[Finding],
               min_severity: Severity = Severity.LOW, now: datetime | None = None,
               quiet: Iterable[Any] = ()) -> list[Alert]:
        """Persist findings. Returns alerts that just became active and should pop up. ``quiet``: what the user
        switched off (radar.quiet) - a finding it covers is kept and logged, but does not come up.

        A finding's keys are added to what its alert holds; then what each alert follows on from (radar.ties) is
        looked for among the alerts around it, both ways, and its rating follows from its ties."""
        now = now or utcnow()
        quiet = list(quiet or ())
        popped: list[int] = []
        touched: list[int] = []
        with self._lock:
            for f in findings:
                sev = Severity.parse(f.severity)
                row = self._store.query_one("SELECT * FROM alerts WHERE key=?", (f.key,))
                score = _score(f)
                subjects = correlation.subjects_from(f.fields, f.subjects)
                off = None if f.signal or not quiet else quiet_rules.match(quiet, f.rule_id, subjects, sev, now,
                                                                           f.fields)
                if off is not None and sev >= min_severity:
                    f.fields = {**f.fields, quiet_rules.NOTE_FIELD: off.note()}
                if row is None:
                    status = ACTIVE if sev >= min_severity and not f.signal and off is None else MUTED
                    new_id = self._store.execute(
                        "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, summary, recommendation,"
                        " fields, evidence, links, occurred_at, first_seen, last_seen, status, score, factors,"
                        " subjects, signal) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (f.key, plugin_id, f.rule_id, int(sev), f.title, f.summary, f.recommendation,
                         json.dumps(f.fields), json.dumps(f.evidence[:MAX_EVIDENCE]),
                         json.dumps([list(x) for x in f.links]), _iso(f.occurred_at), _iso(now), _iso(now), status,
                         score, json.dumps([list(x) for x in f.factors]), json.dumps(subjects), f.signal),
                    )
                    if status == ACTIVE:
                        popped.append(new_id)
                    touched.append(new_id)
                    self._keep_keys(f.key, f.keys)
                    self._supersede(f, new_id)
                    continue
                old = Alert.from_row(row)
                old_sev = old.base_severity if old.base_severity is not None else old.severity
                new_sev = max(old_sev, sev)
                status, snooze_until = old.status, row["snooze_until"]
                escalated = sev > old_sev and sev >= min_severity and not f.signal
                # a decision the user has not seen yet (the same admin's next role assignment that day): what the
                # alert already holds - the same entries read again - brings nothing back
                fresh = (_unheld(old.evidence, f.evidence) if f.new_entries_reopen and not f.signal
                         and old.status in (DISMISSED, SNOOZED) and new_sev >= min_severity else [])
                touched.append(old.id)
                if f.signal:
                    # a signal only becomes active through correlation; a finding that used to be an alert and is a
                    # signal from now on (a report ...) leaves the reminders
                    if not old.signal:
                        self._store.execute("UPDATE alerts SET signal=? WHERE id=?", (f.signal, old.id))
                        if old.status in (ACTIVE, SNOOZED):
                            status, snooze_until = MUTED, None
                elif off is None and ((old.status in (DISMISSED, SNOOZED, ACTIVE) and escalated)
                                      or (old.status == MUTED and sev >= min_severity) or fresh):
                    # got worse (or crossed the notification threshold, or holds a decision not seen yet): back on
                    # screen with attention - a snooze ends early, a dismissed reminder returns, an open one is shown
                    # again (it may be hidden)
                    status, snooze_until = ACTIVE, None
                    popped.append(old.id)
                    self._store.execute("UPDATE alerts SET seen_at=NULL WHERE id=?", (old.id,))
                # the explanation of the highest score is kept: its title, summary, factors - and its fields, which
                # name what the score is about (a lower finding's "Risk score 0/100" under a score of 100 contradicts it).
                # A newer one as high or higher is the explanation from now on, with its fields only: what the old one
                # said and it no longer does would contradict it (what the store wrote itself stays: KEPT_FIELDS).
                # (Compared with the old one's own score: what a tie, a response or a correlation added or took off is no
                # rule's - it is added again from what is on record.)
                keep_new = score >= ties.own_score(old.score, old.factors)
                if keep_new:
                    fields = _taken_over(old.fields, f.fields)
                else:
                    fields = dict(old.fields)
                    if quiet_rules.NOTE_FIELD in f.fields:
                        fields[quiet_rules.NOTE_FIELD] = f.fields[quiet_rules.NOTE_FIELD]
                if off is None:
                    fields.pop(quiet_rules.NOTE_FIELD, None)  # no longer switched off (or worse than what was)
                if status in (ACTIVE, SNOOZED):  # a reminder (again): that it was merged, reassessed, closed is past
                    fields = _open_again(fields)
                if fresh and status == ACTIVE:  # what it came back for (its title may still name the first decision)
                    fields[REOPENED_FIELD] = (f"{len(fresh)} entr{'y' if len(fresh) == 1 else 'ies'} it did not hold when "
                                              f"it was {'dismissed' if old.status == DISMISSED else 'snoozed'}: "
                                              + "; ".join(" ".join(str(r[k]) for k in ("Time", "Activity", "Targets")
                                                                   if r.get(k)) for r in fresh[:3])
                                              + (" ..." if len(fresh) > 3 else ""))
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
                    " factors=? WHERE id=?",
                    (int(new_sev), f.title if keep_new else old.title, (f.summary if keep_new else old.summary) or old.summary,
                     f.recommendation or old.recommendation,
                     json.dumps(fields),
                     # a summary lists what it is made of NOW (its steps), anything else collects what it saw
                     json.dumps(f.evidence[:MAX_EVIDENCE] if plugin_id == correlation.SUMMARY_PLUGIN and f.evidence
                                else _merge_evidence(old.evidence, f.evidence)),
                     json.dumps([list(x) for x in (f.links or old.links)]), _iso(occurred), _iso(now),
                     old.status, status, old.status, snooze_until, score if keep_new else old.score,
                     json.dumps([list(x) for x in (f.factors if keep_new else old.factors)]), old.id),
                )
                self._keep_keys(f.key, f.keys)
                self._supersede(f, old.id)
            for alert_id in dict.fromkeys(touched):
                popped.extend(self._tie_around(alert_id, now, min_severity, quiet))
            for alert_id in touched:
                popped.extend(self._correlate_around(alert_id))
            for alert_id in touched:
                popped.extend(self._respond_around(alert_id))  # back on screen: a response did not end it
            # (what the user dismissed or snoozed meanwhile does not pop up)
            return [a for a in (self.get(i) for i in dict.fromkeys(popped)) if a and a.status == ACTIVE]

    def _supersede(self, f: Finding, by_id: int) -> None:
        """The open alerts a finding takes the place of leave the reminders (they stay in the history)."""
        for key in f.supersedes:
            row = self._store.query_one("SELECT * FROM alerts WHERE key=? AND id<>? AND status IN (?,?)",
                                        (key, by_id, ACTIVE, SNOOZED))
            if row is None:
                continue
            fields = json.loads(row["fields"])
            fields["Merged into"] = f.title
            self._store.execute("UPDATE alerts SET status=?, snooze_until=NULL, fields=? WHERE id=? AND status IN (?,?)",
                                (MUTED, json.dumps(fields), row["id"], ACTIVE, SNOOZED))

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
        params: list[Any] = [alert.rule_id, alert.id, _iso(alert.when - timedelta(days=days)), _iso(alert.when)]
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
        lo, hi = _iso(alert.when - ties.LOOK_AROUND), _iso(alert.when + ties.LOOK_AROUND)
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
        alerts it was tied to just now - when they raise it, it got worse: back among the reminders with attention, as
        an alert whose rule rates it higher comes back (unless its rule is switched off for it up to that severity).
        Returns whether it came back."""
        row = self._store.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
        if row is None:
            return False
        alert = Alert.from_row(row)
        pairs = self._ties_with_earlier(alert.key)
        score, factors = ties.rate(alert.score, alert.factors, pairs)
        woke = False
        if fresh and ties.is_step(alert):
            before, _factors = ties.rate(alert.score, alert.factors,
                                         [(t, e) for t, e in pairs if t.earlier_key not in fresh])
            shown = _shown(alert.base_severity, score, factors)
            entries = list(quiet or ())
            off = (quiet_rules.match(entries, alert.rule_id, alert.subjects, shown, now or utcnow(), alert.fields)
                   is not None if entries else quiet_rules.NOTE_FIELD in alert.fields)
            # an alert RADAR made before this database had ties is tied and rated, never brought back: the first scans
            # after the update would otherwise return alerts that were dismissed long ago (store.TIES_SINCE). What
            # RADAR reads after the update counts as new, however long ago it happened (a backlog after days off)
            since = self._store.kv_get("core", TIES_SINCE)
            old = since is not None and alert.first_seen < datetime.fromisoformat(since)
            woke = score > before and shown >= min_severity and not off and not old
        fields = alert.fields
        if woke:  # a reminder again: why it had left the reminders is past, and it is not switched off
            fields = {k: v for k, v in _open_again(fields).items() if k != quiet_rules.NOTE_FIELD}
        if score == alert.score and factors == [tuple(x) for x in alert.factors] and not woke:
            return False
        back = (int(woke), alert.status)  # (only from the status it was read in: see STATUS_IF_UNCHANGED)
        self._store.execute(
            "UPDATE alerts SET score=?, factors=?, fields=CASE WHEN ? AND status=? THEN ? ELSE fields END, "
            "snooze_until=CASE WHEN ? AND status=? THEN NULL ELSE snooze_until END, "
            "seen_at=CASE WHEN ? AND status=? THEN NULL ELSE seen_at END, "
            "status=CASE WHEN ? AND status=? THEN ? ELSE status END WHERE id=?",
            (score, json.dumps([list(x) for x in factors]), *back, json.dumps(fields), *back, *back, *back, ACTIVE,
             alert_id))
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
                    "UPDATE alerts SET status=?, dismissed_at=?, snooze_until=NULL, fields=? WHERE id=? AND status=?",
                    (DISMISSED, _iso(now), json.dumps(fields), row["id"], row["status"]))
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

    def to_signal(self, rule_id: str, signal: str) -> int:
        """Alerts of a rule whose findings are context signals from now on (e.g. a report that moved to RADAR >
        Reports) leave the reminders. Returns how many did."""
        with self._lock:
            return self._store.execute(
                "UPDATE alerts SET status=CASE WHEN status IN (?,?) THEN ? ELSE status END, snooze_until=NULL, signal=? "
                "WHERE rule_id=? AND signal=''", (ACTIVE, SNOOZED, MUTED, signal, rule_id))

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
        the history as dismissed, with a note. (One shown higher - it follows on from an earlier step, a response did
        not end it - is no Low one; one that a response did not end did change.) Returns how many."""
        now = now or utcnow()
        closed = 0
        with self._lock:
            rows = self._store.query(
                "SELECT * FROM alerts WHERE status=? AND severity<=? AND seen_at IS NOT NULL AND last_seen<? "
                "AND plugin_id<>?", (ACTIVE, int(Severity.LOW), _iso(now - timedelta(days=days)), SYSTEM_PLUGIN))
            for row in rows:
                alert = Alert.from_row(row)
                if alert.severity > Severity.LOW or any(correlation.CONTINUED_MARK in str(t) for _p, t in alert.factors):
                    continue
                fields = json.loads(row["fields"])
                fields["Closed"] = f"by RADAR on {now.astimezone():%d.%m.%Y}: Low, seen, and unchanged for {days} days"
                closed += self._store.execute("UPDATE alerts SET status=?, dismissed_at=?, fields=? WHERE id=? AND status=?",
                                              (DISMISSED, _iso(now), json.dumps(fields), row["id"], ACTIVE))
        return closed

    # ----------------------------------------------------------- responses
    def _respond_around(self, alert_id: int) -> list[int]:
        """A response signal (or one that takes a response back): link it to the alerts about that account. Any other
        alert: link the responses to it. Returns the alerts that came back because the response did not end them."""
        alert = self.get(alert_id)
        if alert is None:
            return []
        if alert.signal in correlation.RESPONSE_RELATED:
            rule = correlation.RESPONSE_SIGNALS.get(alert.signal)
            same = self._alerts_naming(rule.same, str(alert.fields.get(rule.same) or ""), alert.id) if rule and rule.same else []
            others = {o.id: o for o in [*self._alerts_about(alert.subjects, alert.id), *same]}
            return [o.id for o in others.values() if not o.signal and self._apply_responses(o.id)[1]]
        if not alert.signal:
            return [alert_id] if self._apply_responses(alert_id)[1] else []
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
        after = when + timedelta(minutes=correlation.RESPONSE_SLACK_MINUTES)
        ok = refused = 0
        for row in alert.evidence:
            at = _parse(row.get("_created"))
            if at is None or at <= after or (account and str(row.get("User", "")).strip().lower() != account):
                continue
            if str(row.get("Result", "")).strip().lower().startswith("success"):
                ok += 1
            else:
                refused += 1
        return ok, refused

    def _apply_responses(self, alert_id: int, wake: bool = True) -> tuple[bool, bool]:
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
        end it)."""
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
            if not (began <= other.when <= alert.when + timedelta(days=rule.days)):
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
                                 f"{ok} successful sign-in(s) of this alert came after it"))
                lines.append(f"{rule.label} {when} by {by} - {NOT_ENDED} ({ok} successful sign-in(s) since)")
            else:
                since = f" ({refused} attempt(s) since, all refused)" if refused else ""
                added.append((rule.points, correlation.RESPONSE_PREFIX + rule.text.format(when=when, by=by) + since))
                lines.append(f"{rule.label} {when} by {by}{since}")
            self._name_alert(other, alert.title)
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
                                     f"but it did not end this: {ok} successful sign-in(s) of that account came after it"))
                    lines.append(f"{rule.label} {when} by {by} ({account}) - {NOT_ENDED} ({ok} successful sign-in(s) since)")
                else:
                    since = f"; {refused} attempt(s) since, all refused" if refused else ""
                    standing.append(f"{account} ({when} by {by}{since})")
                    lines.append(f"{rule.label} {when} by {by} ({account}{since})")
                self._name_alert(other, alert.title)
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
            self._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(theirs), other.id))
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
        # relink_responses - a scan stopped before it linked the response reads it again): a dismissed or snoozed
        # alert comes back, an open one is marked new and shown again. What an earlier version had linked it told then.
        told = {x for x in str(alert.fields.get(TOLD_FIELD) or "").split("\n") if x}
        untold = {k: o for k, o in failing.items() if k not in told}
        since = self._store.kv_get("core", TOLD_SINCE) or ""
        new = [o for o in untold.values() if not (since and o.first_seen < datetime.fromisoformat(since))]
        woke = bool(new) and wake and alert.status in (ACTIVE, DISMISSED, SNOOZED)
        if wake and untold:
            fields[TOLD_FIELD] = "\n".join(sorted(told | set(untold)))
        if woke:  # back among the reminders: that RADAR closed it is past
            fields = _open_again(fields)
        if score != alert.score or factors != list(alert.factors) or fields != alert.fields or woke:
            back = (int(woke), alert.status)  # (only from the status it was read in: see STATUS_IF_UNCHANGED)
            self._store.execute(
                "UPDATE alerts SET score=?, factors=?, fields=?, snooze_until=CASE WHEN ? AND status=? THEN NULL ELSE "
                "snooze_until END, seen_at=CASE WHEN ? AND status=? THEN NULL ELSE seen_at END, "
                "status=CASE WHEN ? AND status=? THEN ? ELSE status END WHERE id=?",
                (score, json.dumps([list(x) for x in factors]), json.dumps(fields), *back, *back, *back, ACTIVE, alert_id))
        return bool(added), woke

    def _name_alert(self, response: Alert, title: str) -> None:
        """The response's own entry names the alert it is linked to (under "Related alerts", once)."""
        theirs = dict(response.fields)
        if title not in str(theirs.get("Related alerts") or "").split("\n"):
            theirs["Related alerts"] = "\n".join(x for x in (theirs.get("Related alerts"), title) if x)
            response.fields = theirs  # (one response for several accounts of the alert: named once)
            self._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(theirs), response.id))

    # -------------------------------------------------------- correlation
    def correlate_all(self) -> list[Alert]:
        """Re-check every stored signal (after upgrades / rule changes). Returns newly activated signals."""
        with self._lock:
            ids = [r["id"] for r in self._store.query("SELECT id FROM alerts WHERE signal<>''")]
            activated = [i for i in ids if self._correlate_signal(i)]
            return [a for a in (self.get(i) for i in activated) if a and a.status == ACTIVE]

    def _alerts_naming(self, field: str, value: str, exclude_id: int) -> list[Alert]:
        """The alerts whose field of that name has exactly this value."""
        if not (field and value):
            return []
        rows = self._store.query("SELECT * FROM alerts WHERE id<>? AND fields LIKE ?", (exclude_id, f"%{json.dumps(value)}%"))
        return [a for a in (Alert.from_row(r) for r in rows) if str(a.fields.get(field) or "") == value]

    def _alerts_about(self, subjects: list[str], exclude_id: int) -> list[Alert]:
        if not subjects:
            return []
        cond = " OR ".join("subjects LIKE ?" for _ in subjects)
        rows = self._store.query(f"SELECT * FROM alerts WHERE id<>? AND ({cond})",
                                 (exclude_id, *[f"%{json.dumps(s)}%" for s in subjects]))  # (as the subjects are stored)
        return [Alert.from_row(r) for r in rows]

    def _correlate_around(self, alert_id: int) -> list[int]:
        """Correlate the alert itself (if it is a signal) and every signal about the same people."""
        alert = self.get(alert_id)
        if alert is None:
            return []
        candidates = [alert] if alert.signal else []
        candidates += [a for a in self._alerts_about(alert.subjects, alert.id) if a.signal]
        return [a.id for a in candidates if self._correlate_signal(a.id)]

    def _correlate_signal(self, signal_id: int) -> bool:
        """Escalate a signal when a partner exists - worked out afresh every time, so a signal whose partner no
        longer counts (it was judged anew, or the rules changed) goes back to being context. Returns True if it
        just became active."""
        sig = self.get(signal_id)
        if sig is None or not sig.signal:
            return False
        own = [tuple(x) for x in sig.factors if not str(x[1]).startswith(correlation.REASON_PREFIXES)]
        was_correlated = len(own) != len(sig.factors)
        own_score = max(0, sig.score - sum(int(p) for p, t in sig.factors if str(t).startswith(correlation.REASON_PREFIXES)))
        hits: list[tuple[correlation.Correlation, Alert]] = []
        rated = ties.own_score(sig.score, sig.factors)   # what its rule gave it: not what a tie made of it
        # an alert it follows on from (radar.ties) raises it already: as its partner it would count twice
        earlier = {t.earlier_key for t in self.ties_of(sig.key)}
        for rule in correlation.CORRELATIONS:
            if rule.signal != sig.signal or rated < rule.min_signal_score:
                continue
            for other in self._alerts_about(sig.subjects, sig.id):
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
                "WHEN ? AND status=? THEN NULL ELSE snooze_until END WHERE id=?",
                (own_score, int(_severity_for(own_score - ties.tie_points(own))), json.dumps([list(x) for x in own]),
                 json.dumps(fields), sig.status, MUTED if leaves else sig.status,
                 int(leaves and sig.status == SNOOZED), sig.status, sig.id))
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
                    self._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(fields), other.id))
        # (what it follows on from - radar.ties - is rated with the partners' points in view: the lines give way before
        #  the score passes 100, so the points shown still add up to it)
        score, factors = ties.rate(own_score + sum(p for p, _ in factors[len(own):]), factors,
                                   self._ties_with_earlier(sig.key))
        score = min(100, score)
        fields = dict(sig.fields)
        fields["Correlated with"] = "\n".join(partners)
        activate = sig.status == MUTED and score >= 25
        if activate or sig.status in (ACTIVE, SNOOZED):
            fields = _open_again(fields)
        if score == sig.score and factors == [tuple(x) for x in sig.factors] and fields == sig.fields and not activate:
            return False
        self._store.execute(
            f"UPDATE alerts SET score=?, severity=?, factors=?, fields=?, {STATUS_IF_UNCHANGED}, seen_at=CASE WHEN ? "
            "AND status=? THEN NULL ELSE seen_at END WHERE id=?",
            (score, int(_severity_for(score - ties.tie_points(factors))), json.dumps([list(x) for x in factors]),
             json.dumps(fields), sig.status, ACTIVE if activate else sig.status, int(activate), sig.status, sig.id))
        return activate

    def replace_assessment(self, f: Finding, min_severity: Severity = Severity.LOW,
                           as_read: dict[str, tuple] | None = None) -> tuple[Alert, Alert] | None:
        """Overwrite score/severity/explanation of an open alert with a newer assessment of the same events.

        Unlike :meth:`ingest` this may LOWER the rating (used after tuning). Returns (before, after) or None.
        An alert that drops below ``min_severity`` is muted (it stays in the history, no reminder). What it follows on
        from (radar.ties) still raises it: its new own score is rated with its ties.

        ``as_read``: the open alerts as they were stored when the assessment began to read (open_as_stored). An alert
        that was not open then, or for which a scan has stored a finding since that changed its rating or title, is
        left as the scan left it (None): the scan judged later events."""
        with self._lock:
            row = self._store.query_one("SELECT * FROM alerts WHERE key=? AND status IN (?,?)", (f.key, ACTIVE, SNOOZED))
            if row is None:
                return None
            if as_read is not None:
                then, now = as_read.get(f.key), _as_stored(row)
                if then is None or (now[0] != then[0] and now[1:] != then[1:]):
                    return None
            before = Alert.from_row(row)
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
                new_sigs = {_evidence_sig(r) for r in f.evidence}
                times = [r["_created"] for r in f.evidence if r.get("_created")]
                lo, hi = (min(times), max(times)) if times else ("", "")
                drop = {_evidence_sig(r) for r in before.evidence
                        if lo and lo <= (r.get("_created") or "") <= hi and r.get("Type") != "Non-interactive"
                        and _evidence_sig(r) not in new_sigs}
                evidence = _merge_evidence(before.evidence, f.evidence, drop)
                if before.plugin_id == correlation.SUMMARY_PLUGIN:
                    evidence = f.evidence[:MAX_EVIDENCE]  # a summary lists what it is made of now
            self._store.execute(
                f"UPDATE alerts SET severity=?, score=?, factors=?, title=?, summary=?, recommendation=?, fields=?, "
                f"{STATUS_IF_UNCHANGED}, evidence=?, snooze_until=CASE WHEN ?='muted' AND status=? THEN NULL ELSE "
                "snooze_until END WHERE id=?",
                (int(sev), score, json.dumps([list(x) for x in factors]), f.title, f.summary or before.summary,
                 f.recommendation or before.recommendation, json.dumps(fields), before.status, status,
                 json.dumps(evidence), status, before.status, before.id))
            self._keep_keys(f.key, f.keys)
            self._supersede(f, before.id)
            self._tie_around(before.id, utcnow(), min_severity)
            self._apply_responses(before.id)
            return before, self.get(before.id)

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
            self._store.execute("UPDATE alerts SET status=?, dismissed_at=?, snooze_until=NULL WHERE id=?",
                                (DISMISSED, now, int(i)))

    def dismiss_shown(self, shown: Iterable[Alert]) -> list[int]:
        """Dismiss these alerts as a window showed them - only while each is still that: in the same state, with the
        rating its rule gave it and the score it had (what an ingest changes when a scan makes it worse; it then pops
        up). One statement each: the window never waits for a scan. Returns the ids dismissed."""
        now = _iso(utcnow())
        done = []
        for a in shown:
            base = a.base_severity if a.base_severity is not None else a.severity
            if self._store.execute("UPDATE alerts SET status=?, dismissed_at=?, snooze_until=NULL "
                                   "WHERE id=? AND status=? AND severity=? AND score=?",
                                   (DISMISSED, now, a.id, a.status, int(base), a.score)):
                done.append(a.id)
        return done

    def reactivate(self, ids: Iterable[int]) -> int:
        """Put dismissed, snoozed or logged-only alerts back among the reminders, marked as new (unseen) - without
        the note of why they had left them (ENDED_NOTES). Returns how many changed. (System notes are left alone: they
        come and go with their cause.)"""
        changed = 0
        for i in ids:
            row = self._store.query_one("SELECT fields FROM alerts WHERE id=?", (int(i),))
            if row is None:
                continue
            fields = json.loads(row["fields"] or "{}")
            cleaned = _open_again(fields)
            # (the user's window does not wait for a scan: the fields are only written if no scan wrote them meanwhile)
            changed += self._store.execute(
                "UPDATE alerts SET status=?, dismissed_at=NULL, snooze_until=NULL, seen_at=NULL, "
                "fields=CASE WHEN fields=? THEN ? ELSE fields END WHERE id=? AND status IN (?,?,?) AND plugin_id<>?",
                (ACTIVE, row["fields"], json.dumps(cleaned) if cleaned != fields else row["fields"], int(i),
                 DISMISSED, SNOOZED, MUTED, SYSTEM_PLUGIN))
        return changed

    def dismiss_all(self) -> None:
        self._store.execute("UPDATE alerts SET status=?, dismissed_at=?, snooze_until=NULL WHERE status=?",
                            (DISMISSED, _iso(utcnow()), ACTIVE))

    def snooze(self, ids: Iterable[int], minutes: int, now: datetime | None = None) -> None:
        until = _iso((now or utcnow()) + timedelta(minutes=minutes))
        for i in ids:
            self._store.execute("UPDATE alerts SET status=?, snooze_until=? WHERE id=?", (SNOOZED, until, int(i)))

    def wake_due_snoozes(self, now: datetime | None = None) -> int:
        """Re-activate snoozed alerts whose time has come. Returns how many woke up."""
        return self._store.execute("UPDATE alerts SET status=?, snooze_until=NULL WHERE status=? AND snooze_until<=?",
                                   (ACTIVE, SNOOZED, _iso(now or utcnow())))

    def purge(self, older_than_days: int, now: datetime | None = None) -> int:
        """Delete dismissed and logged-only alerts last seen before then - and with them their keys and ties. Not what an
        open alert (a reminder, or snoozed) stands on: the steps of its story (radar.ties), a signal's partner
        (radar.correlation), the responses on record about its accounts - they stay as long as it is open."""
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
            gone = []
            for r in self._store.query("SELECT id, key, title, subjects, fields, signal FROM alerts WHERE status IN (?,?) "
                                       "AND last_seen<?", (DISMISSED, MUTED, cutoff)):
                about = set(json.loads(r["subjects"] or "[]")) & who
                if r["key"] in kept or (r["title"] in partners and about) or (
                        r["signal"] in correlation.RESPONSE_RELATED  # a response: about its accounts, or naming it
                        and (about or set(str(json.loads(r["fields"]).get("Related alerts") or "").split("\n")) & titles)):
                    continue
                gone.append((r["id"],))
            removed = self._store.execute_many("DELETE FROM alerts WHERE id=?", gone)
            self._store.execute("DELETE FROM alert_keys WHERE alert_key NOT IN (SELECT key FROM alerts)")
            self._store.execute("DELETE FROM alert_ties WHERE alert_key NOT IN (SELECT key FROM alerts) "
                                "OR earlier_key NOT IN (SELECT key FROM alerts)")
            return removed
