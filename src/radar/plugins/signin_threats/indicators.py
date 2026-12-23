"""What an attacker demonstrably used - remembered, so that one finding raises everything else that touches it.

Rules judge one account at a time. When one of them proves that an address was in an attacker's hands (a stolen
session came from it, a phishing proxy relayed through it, a guessed password was used from it, a user reported
its MFA prompt as not theirs ...), that address is kept here for a few days. Every later assessment of a sign-in
from it - to whatever account, by whatever rule - is raised, and the "known attacker address reused" rule reports
other accounts that were tried or signed in from it.

Only sign-ins that are foreign to their account mark an address (no office network; no device, network or address
the account used before), and never an address several people regularly sign in from (a hotel, a mobile carrier's
gateway). An indicator counts against a sign-in when what proved it happened before that sign-in - whatever scan judged
which - and so never against the sign-ins it was derived from: its time is when the finding (the alert) that proved it
was proved - the latest of its sign-ins, also of those a later scan reads for the same alert; proved by another alert,
the first proof stays (the alert whose sign-ins began first).
"""
from __future__ import annotations

from ... import timefmt
import json
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from typing import Any, Iterable

from .setting import duration, number

HIGH, MEDIUM = 25, 15  # points an indicator adds to an assessment (proven access / attack traffic)
NETWORK, NETWORK_SOURCE = "asn", "guessing_network"  # a whole network (AS) that only guesses, see derive_networks
MIN_SCORE = 45         # a finding has to be at least Medium to mark anything
SHARED_USERS = 3       # an address this many accounts regularly sign in from is nobody's "attacker address"
OWN_PROMPT_MARK = "(probably their own sign-in)"

# rule -> (points, what the address was used in, which evidence rows count: "access" = the password was right)
SOURCES: dict[str, tuple[int, str, str]] = {
    "mfa_report": (HIGH, "a sign-in whose MFA prompt the user reported as not theirs", "access"),
    "session_theft": (HIGH, "a stolen session", "access"),
    "aitm_replay": (HIGH, "a phishing proxy / replayed session", "access"),
    "distributed_attack": (HIGH, "a password attack that got past the password", "access"),
    "brute_force": (HIGH, "a guessed password", "access"),
    "password_not_completed": (MEDIUM, "a sign-in with the right password that MFA stopped", "access"),
    "mfa_fatigue": (MEDIUM, "MFA prompts sent with the right password", "access"),
    "new_shared_ip": (MEDIUM, "a new address used on several accounts", "access"),
    "attack_tooling": (MEDIUM, "attack-tool sign-ins", "all"),
    "password_spray": (MEDIUM, "a password spray", "all"),
}


@dataclass(frozen=True)
class Indicator:
    kind: str          # "ip"
    value: str
    source: str        # rule id
    reason: str
    points: int
    user_id: str       # the account the finding was about
    upn: str
    when: datetime     # when it was first proved: it counts against what came after (RuleContext.hostile)
    expires: datetime
    # the alert (finding key) that proved it first, and when the attacker was first at the address by that alert's
    # sign-ins (never the time of one from elsewhere, as the person's own at home): its sign-ins a later scan reads are
    # its proof too (see _merge). ("", None: kept by a release before 1.0.16, or a network's mark)
    proof: str = ""
    begun: datetime | None = None
    # the day in the key of the alert about the address (rules.hostile_reuse), set once: see one_alert
    alert_day: str = ""

    def to_json(self) -> str:
        data = asdict(self)
        data["when"], data["expires"] = self.when.isoformat(), self.expires.isoformat()
        data["begun"] = self.begun.isoformat() if self.begun else None
        return json.dumps(data)

    @classmethod
    def from_json(cls, text: str) -> "Indicator":
        data = json.loads(text)
        data["when"], data["expires"] = datetime.fromisoformat(data["when"]), datetime.fromisoformat(data["expires"])
        data["begun"] = datetime.fromisoformat(data["begun"]) if data.get("begun") else None
        if data["kind"] == "ip" and "alert_day" not in data:
            # kept by a version that named the alert after the day of the proof's time: the alert keeps its key. (Where
            # that version kept a beginning, it was that of the whole alert, not of its sign-ins from this address)
            from . import rules

            data["begun"], data["alert_day"] = None, rules._day(data["when"])
        return cls(**data)

    @classmethod
    def read(cls, text: str) -> "Indicator | None":
        """The mark as stored; None for a row that cannot be read (a damaged file): it marks nothing, and stops nothing."""
        try:
            return cls.from_json(text)
        except (TypeError, ValueError, KeyError):
            return None

    def describe(self) -> str:
        if self.kind == NETWORK:
            return f"{self.reason} (since {timefmt.stamp(self.when)})"
        # (the time is the proof's - the latest sign-in of the alert that proved it -, not that account's own sign-in)
        return f"{self.reason} ({self.upn or 'an account'}, proved {timefmt.stamp(self.when)})"


def settings(rc: Any) -> tuple[bool, float]:
    cfg = rc.cfg("hostile_indicators")
    return bool(cfg.get("enabled", True)), duration(cfg, "days", 7, "days", within="hostile_indicators",
                                                    was=float) / timedelta(days=1)


def _qualifies(finding: Any) -> bool:
    rule = finding.rule_id
    if rule not in SOURCES or int(finding.score or 0) < MIN_SCORE:
        return False
    text = " ".join(str(reason) for _points, reason in finding.factors or [])
    if rule == "mfa_report":
        return finding.key.startswith("mfa-report|") and OWN_PROMPT_MARK not in finding.title
    if rule == "distributed_attack":
        return "got past the password" in text or "successful sign-in(s) from unfamiliar" in text
    if rule == "brute_force":
        return finding.key.startswith("brute-success|")
    return True


def derive(rc: Any, findings: Iterable[Any]) -> list[Indicator]:
    """The addresses this run's findings prove to be an attacker's."""
    from . import rules  # (rules imports this module's types lazily too)

    enabled, days = settings(rc)
    if not enabled:
        return []
    found: dict[tuple[str, str, str], list[tuple[Indicator, bool]]] = {}  # each proof; is it new in this scan?
    unread = {s.id for s in rc.new}
    shared: dict[str, bool] = {}
    known = {(i.value, i.source, i.user_id): i for marks_ in rc.hostile_index().values() for i in marks_}
    proved_by: dict[str, list[tuple[str, str, str]]] = {}  # alert -> the marks it proved first
    for key, i in known.items():
        if i.proof:
            proved_by.setdefault(i.proof, []).append(key)
    for f in findings:
        if not _qualifies(f):
            continue
        points, reason, rows = SOURCES[f.rule_id]
        evidence, marks = [], []
        there: dict[str, datetime] = {}  # address -> the alert's first sign-in from it that is foreign to its account
        for row in f.evidence or []:
            # (one id can stand for a sign-in by hand and a background record: the row says which one it shows)
            kind = {"interactiveUser": True, "nonInteractiveUser": False}.get(str(row.get("_event") or ""))
            sid = row.get("Sign-in ID") or ""
            s = (rc.history.get(sid, kind) or rc.history.get(sid)) if sid else None
            if s is not None:
                evidence.append(s)
            if s is None or not s.ip or rc.trusted(s) or s.ip in rc.ignore_ips or s.upn in rc.ignore_users:
                continue
            if s.user_id and not rules._foreign_to_user(rc, s):
                continue
            there[s.ip] = min(there.get(s.ip, s.created), s.created)
            if rows == "access" and not (s.success or rules.password_proven(s)
                                         or s.error_code == rules.MFA_DENIED_CODE):
                continue
            if s.ip not in shared:
                shared[s.ip] = rc.history.ip_regular_users(s.ip, s.created - timedelta(days=3)) >= SHARED_USERS
            if shared[s.ip]:
                continue
            marks.append(s)
        if not evidence:
            continue
        # proved when the finding was: with its latest sign-in - it counts against none of its own (RuleContext.hostile)
        proved = max(s.created for s in evidence)
        news = any(s.id in unread for s in evidence)
        for key in proved_by.get(f.key, ()):
            # the alert that proved a mark, read further: its new sign-ins are its proof too - also those that no
            # longer mark anything themselves (the account used the address in the alert's first part)
            found.setdefault(key, []).append((replace(known[key], when=proved, begun=there.get(key[0], known[key].begun),
                                                      expires=proved + timedelta(days=days)), news))
        for s in marks:
            new = Indicator("ip", s.ip, f.rule_id, reason, points, s.user_id, s.upn or s.who, proved,
                            proved + timedelta(days=days), f.key, there[s.ip])
            found.setdefault((s.ip, f.rule_id, s.user_id), []).append((new, news))
    # (proved again: by the same alert, read further - by another alert, the first proof stays: what came after it is an
    # attacker's whichever finding judged it -, and it is kept the longer)
    return [_merge(known.get(key), _together(proofs)) for key, proofs in found.items()]


def _together(proofs: list[tuple[Indicator, bool]]) -> Indicator:
    """One mark from all its proofs a scan found, in the order they began. An expired one gives way to the next
    (_merge) - but not when it is new itself: one scan reads both after days off, and what the attacker did after the
    first is judged only now."""
    proofs = sorted(proofs, key=lambda p: (p[0].begun or p[0].when, p[0].when, p[0].proof))
    mark, news = proofs[0]
    for new, its_news in proofs[1:]:
        mark, news = _merge(mark, new, expired=not news), news or its_news
    return mark


def _merge(old: Indicator | None, new: Indicator, expired: bool = True) -> Indicator:
    """One mark proved twice, until the later proof expires.

    By the same alert (finding key) - a later scan read more of its sign-ins: proved with the latest of them, it counts
    against none of them, as when one scan reads them all (a replayed session read in two portions, the second round of
    MFA prompts of the day's alert). By another alert: the first proof stays - the alert whose sign-ins began first,
    whichever scan read which (a network's mark, or one kept by a release before 1.0.16: when it was proved). What it
    says (reason, points, account) is the latest proof's. (Began: at this address.) An address proved again after its
    proof expired is proved anew: the old one says nothing about who is there now.
    (``expired`` False: not so, see _together.)"""
    if old is None or (expired and new.kind == "ip" and old.proof != new.proof and old.expires < (new.begun or new.when)):
        return new
    new = replace(new, alert_day=old.alert_day or new.alert_day)
    expires = max(old.expires, new.expires)
    if old.proof and old.proof == new.proof:
        begun = min(t for t in (old.begun, new.begun, old.when) if t is not None)
        return replace(new, when=max(old.when, new.when), begun=begun, expires=expires)
    first = min((old, new), key=lambda i: (i.begun or i.when, i.when, i.proof))
    return replace(new, when=first.when, proof=first.proof, begun=first.begun, expires=expires)


def _proven(marks: Iterable[Indicator]) -> list[Indicator]:
    return [m for m in marks if m.kind == "ip" and m.points >= HIGH]


def one_alert(kept: list[Indicator], new: Indicator) -> list[Indicator]:
    """``new``, a mark of an address about to be stored beside the ``kept`` ones of it, with the day in the key of the
    alert about the address (rules.hostile_reuse) - and those of ``kept`` that change with it. The day is that of the
    attacker's first sign-in there when the address is first proved, and stays: a proof that moves on with its alert,
    one that comes later or is read later, and the first one expiring give the alert no new key - it would be announced
    again with nothing new in it. An address proved again after its marks expired gets an alert of its own."""
    from . import rules

    if not _proven([new]):
        return [new]
    known = [m for m in _proven(kept) if m.expires >= (new.begun or new.when)]
    named = [m for m in known if m.alert_day]
    # (marks kept by a version before can name different days: the alert was named after the first proof)
    day = (min(named, key=lambda m: m.when).alert_day if named else new.alert_day
           or rules._day(min(m.begun or m.when for m in [*known, new])))
    row = (new.source, new.user_id)
    return [replace(m, alert_day=day) for m in known if m.alert_day != day and (m.source, m.user_id) != row] + [
        replace(new, alert_day=day)]


def standing(marks: Iterable[Indicator], now: datetime) -> list[Indicator]:
    """The proofs the alert about an address rests on at ``now``, of all ``marks`` stored for it: those that have not
    expired and, before them, each one that had not yet when the next began. None when all have expired. By the time
    they were proved."""
    chain: list[Indicator] = []
    until = None
    for m in sorted((m for m in _proven(marks) if m.when <= now), key=lambda m: m.begun or m.when):
        if until is not None and (m.begun or m.when) > until:
            chain, until = [], None
        chain.append(m)
        until = m.expires if until is None else max(until, m.expires)
    return sorted(chain, key=lambda m: (m.when, m.source, m.user_id)) if until is not None and until > now else []


def derive_networks(rc: Any) -> list[Indicator]:
    """Networks that only guess: failed passwords for several accounts came from them, and nobody in the tenant has
    ever signed in from them. A guessing campaign changes its address with every attempt, so remembering addresses
    says nothing about its next one - the networks it rents its addresses in stay the same for weeks. The mark
    counts only against what gets past a password from such a network (see Assessor.assess), never against a
    network somebody signs in from: a mobile carrier or a home provider stops being one with the first person on it."""
    from . import rules

    enabled, days = settings(rc)
    minimum = number(rc.cfg("hostile_indicators"), "network_min_accounts", 3, within="hostile_indicators", was=int)
    if not enabled or minimum <= 0:
        return []
    by_network: dict[int, list] = {}
    for s in rc.keep(rc.history.query(rc.now - timedelta(days=days), rc.now, codes=rules.FAILED_PASSWORD_CODES)):
        if s.asn and s.user_id and not rc.trusted(s):
            by_network.setdefault(s.asn, []).append(s)
    out = []
    known = {i.value: i for i in rc.history.indicators(rc.now) if i.kind == NETWORK}
    for asn, rows in by_network.items():
        accounts = {s.user_id for s in rows}
        if len(accounts) < minimum or rc.history.asn_user_count(asn, rc.now):
            continue
        rows.sort(key=lambda s: s.created)
        tried: set[str] = set()
        for s in rows:  # proved with the failed password of the minimum-th account: it counts from there
            tried.add(s.user_id)
            if len(tried) >= minimum:
                proved = s.created
                break
        out.append(_merge(known.get(str(asn)), Indicator(
            NETWORK, str(asn), NETWORK_SOURCE,
            f"passwords of {len(accounts)} accounts were guessed at from it, nobody signs in from it", MEDIUM, "", "",
            proved, rows[-1].created + timedelta(days=days))))
    return out


def withdrawn_networks(rc: Any) -> list[str]:
    """Kept marks of networks that only guess which somebody has signed in from since: the mark says what the sign-ins
    say now - as when one scan reads them all, it was never set (derive_networks). What this scan judges is judged
    again without it (counted); what an earlier scan judged with it keeps it."""
    return [i.value for i in rc.history.indicators(rc.now) if i.kind == NETWORK and str(i.value).isdigit()
            and rc.history.asn_user_count(int(i.value), rc.now)]


def apply(rc: Any, findings: list, reuse: bool = True) -> list[Indicator]:
    """After the rules ran: remember what their findings prove, report what else came from those addresses, and
    name the addresses in the findings. Returns the address indicators of this run."""
    from . import rules

    marked = derive(rc, findings)
    rc.history.add_indicators(marked)  # (first: when the time runs out after it, what the findings prove is kept)
    rc.history.add_indicators(derive_networks(rc))
    rc.history.drop_indicators(NETWORK, withdrawn_networks(rc))
    rc.history.purge_indicators(rc.now)
    rc._hostile = rc._hostile_nets = None
    if reuse and settings(rc)[0]:
        findings.extend(rules.hostile_reuse(rc))
    annotate(rc, findings)
    return marked


def counted(rc: Any) -> list:
    """What counts against each sign-in the scan judges (RuleContext.hostile, hostile_network): when apply changes it,
    the checks judge them again - what the scan proved counts against its later sign-ins, as against a later scan's."""
    def mark(i: Indicator | None) -> tuple | None:
        return None if i is None else (i.kind, i.value, i.source, i.user_id, i.when)

    return [(mark(rc.hostile(s)), mark(rc.hostile_network(s))) for s in rc.new]


def annotate(rc: Any, findings: Iterable[Any]) -> None:
    """Name the known attacker addresses among a finding's evidence."""
    index = rc.hostile_index()
    if not index:
        return
    for f in findings:
        seen: dict[str, Indicator] = {}
        for row in f.evidence or []:
            ip = row.get("IP address") or ""
            marks = index.get(ip, ())
            s = None
            if any(ind.source == "password_not_completed" for ind in marks):
                # (the person's own completion of the stopped attempt that proved a mark is not named by it:
                # RuleContext.own_completion - the row's sign-in looked up as derive does)
                kind = {"interactiveUser": True, "nonInteractiveUser": False}.get(str(row.get("_event") or ""))
                sid = row.get("Sign-in ID") or ""
                s = (rc.history.get(sid, kind) or rc.history.get(sid)) if sid else None
            for ind in marks:
                if s is not None and rc.own_completion(ind, s):
                    continue
                if ip not in seen or ind.points > seen[ip].points:
                    seen[ip] = ind
        if seen:
            f.fields[FIELD] = "; ".join(f"{ip} - {ind.describe()}" for ip, ind in list(seen.items())[:4])


FIELD = "Known attacker address"


def addresses_in(fields: dict[str, str]) -> list[str]:
    """The addresses named in an alert's 'Known attacker address' field."""
    return [part.split(" - ")[0].strip() for part in str(fields.get(FIELD) or "").split(";") if part.strip()]
