"""What follows on from what: a later alert "follows on from" an earlier one when they share proof of being one story.

Each finding records what it saw that can show this - its keys (radar.plugin_api.ProofKey): a sign-in session, an
address, a device, an application's credential, a known attacker address, the account that did it. The alert store
(radar.alerts) keeps them with the alert for good and, when an alert is stored, looks at the alerts of the days around
it. A tie it finds is written ONCE, on the later alert, with one plain sentence - and never worked out again: it is a
fact about two alerts, kept as long as both exist.

B follows on from A when B happened after A (log latency: up to ORDER_TOLERANCE before it when the stage order says
which came first), A and B are different alerts of different rules, both are steps (no response, no notice of RADAR's
own, no attack-chain alert, nothing merged into another alert), A was at least Low on its own - whatever happened to it
since -, B's own score is at least chains.MIN_WEAK_SCORE (what its rule rated next to nothing follows on from nothing)
and the first of these holds:

1. session      the same sign-in session (one of the two keys not own), within 24 h, same account, B goes further
2. attacker     the same known attacker address, within 7 days: across accounts always, on one account if B goes further
3. address      the same address, new to the account at A (A's key not own - what it became by B does not count,
                unless B came from a device that is the person's own), within 72 h: on one account if B goes further; across accounts when
                the account under suspicion (A's, at least Medium) is the one that did B. (A session works the same way
                across accounts.)
4. device       A registered a device (not the account's own), B signed in with it, within 72 h, same account
5. credential   A saw a credential added to an application, B is a sign-in with it, within 7 days
6. in time      nothing shared: same account, within 24 h, B goes further, and A is "password known" for that account
                with B stage 3 or more - or both are at least Medium and B is stage 4 or more; never when A's or B's
                keys could not be worked out (NOT_WORKED_OUT_KIND, and no address, attacker or device of its own):
                where it came from is not known, so it may well be the person's own doing

"The same account": an account by its UPN, an application by its id (linkify.app_ids) - by its name only while the
alert names no id (two applications may carry one name).
"Goes further" is a strictly higher stage (radar.chains.stage_of). Never: the same account and time alone, the same
country, keys that are the account's own. A step made wholly from the person's own place or device - every key of it
that says where it came from (address, attacker, device) is own - is the person's own doing: a B like that ties neither
in time nor through a device or credential (the person set it up and used it themselves), and an A like that ties
nothing in time (an MFA prompt reported by mistake from the person's own device is no "password known").

The rating: a tied alert's score is its own score raised to at least the earlier step's own score, plus BONUS (in time:
IN_TIME_BONUS), at most 100 - one factor line "Follows on from <A> (<sentence>)". An alert's OWN score is the score its
rule gave: the stored score without what responses took off or added (correlation.RESPONSE_PREFIX), what correlations
added (correlation.REASON_PREFIXES) and what a tie added (TIE_PREFIX). :func:`rate` starts from that every time, so the
ties can be applied again on every path that stores an alert - a new scan, a reassessment, a signal's correlation - and
come to the same: it never stacks. So that the own score can always be told from the stored one, the lines give way
where they would take the score past 100 or below 0 - the tie line first, then the others from the last one up: the
points shown add up to the score. A tie lends nothing to an alert its rule rates below chains.MIN_WEAK_SCORE (also when
a reassessment rates it so after the tie was made).

Pure functions over stored alerts and their keys; no UI, no Graph.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from . import chains, correlation, linkify
from .plugin_api import ProofKey, Severity

TIE_PREFIX = "Follows on from "
IN_TIME = "in time"
BONUS, IN_TIME_BONUS = 10, 5
SESSION_WINDOW = timedelta(hours=24)
ATTACKER_WINDOW = timedelta(days=7)
ADDRESS_WINDOW = timedelta(hours=72)
DEVICE_WINDOW = timedelta(hours=72)
CREDENTIAL_WINDOW = timedelta(days=7)
IN_TIME_WINDOW = timedelta(hours=24)
LOOK_AROUND = timedelta(days=7)         # the store looks for ties among the alerts this far around one (both ways)
MAX_STEPS = 10                          # a story is told with at most this many steps
SHARED_KINDS = ("session", "attacker", "address", "device", "credential")
PLACE_KINDS = ("address", "attacker", "device")   # what says where a step came from
# the kind of the key a finding carries when its keys could not be worked out (proofkeys.NOT_WORKED_OUT in the sign-in
# plugin - not imported: no plugin is a dependency of this module)
NOT_WORKED_OUT_KIND = "unknown"
REGISTERED = "registered"
FROM_SIGN_IN = ("sign-in", "matched")
# "Correct password, MFA not completed": the person may still complete the sign-in this long after the attempt (the
# sign-in check's COMPLETED_AFTER) - an alert said before that stays, and the completion does not follow on from it
# (unless the alert holds an attempt from there before that it does not complete: see find)
OWN_COMPLETION_OF, OWN_COMPLETION = "password_not_completed", timedelta(minutes=30)
APP_PREFIX = "app:"
# (not imported: radar.alerts imports this module)
SYSTEM_PLUGIN = "core"                  # alerts.SYSTEM_PLUGIN: RADAR's own notices
MERGED_FIELD = "Merged into"            # written by the alert store when another alert took an alert's place


@dataclass(frozen=True)
class Tie:
    """What ties a later alert to an earlier one: the rule that holds (one of SHARED_KINDS, or IN_TIME), the value
    both carry ("" in time) and the sentence shown with it."""
    kind: str
    value: str
    text: str


@dataclass(frozen=True)
class StoredTie:
    """A tie as the alert store keeps it: on the later alert (``alert_key``), naming the earlier one."""
    alert_key: str
    earlier_key: str
    kind: str
    value: str
    text: str
    made_at: datetime | None


@dataclass
class Step:
    """One step of a story: an alert, and the ties by which it follows on from the earlier steps (none for the first)."""
    alert: Any
    ties: list[StoredTie] = field(default_factory=list)


def norm(value: Any) -> str:
    """A key's value as it is compared and stored: trimmed, lower case (ids, addresses and UPNs alike)."""
    return str(value or "").strip().lower()


# ------------------------------------------------------------------ the parts of a rating
def _is_tie(text: Any) -> bool:
    return str(text).startswith(TIE_PREFIX)


def _is_response(text: Any) -> bool:
    return str(text).startswith(correlation.RESPONSE_PREFIX)


def _is_correlation(text: Any) -> bool:
    return str(text).startswith(correlation.REASON_PREFIXES)


def _is_added(text: Any) -> bool:
    """A line no rule wrote: what a tie, a response or a correlation added or took off."""
    return _is_tie(text) or _is_response(text) or _is_correlation(text)


def tie_points(factors: Iterable[tuple[int, str]]) -> int:
    """What a tie added to a score (its factor line)."""
    return sum(int(p) for p, t in factors if _is_tie(t))


def own_score(score: int, factors: Iterable[tuple[int, str]]) -> int:
    """What the alert's rule gave it: its score without responses, correlations and ties (see the module text)."""
    return max(0, int(score or 0) - sum(int(p) for p, t in factors if _is_added(t)))


def severity_for(score: int) -> Severity:
    """The level a score stands for (alerts._severity_for - not imported: radar.alerts imports this module)."""
    return (Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25
            else Severity.INFO)


def level(alert: Any) -> Severity:
    """The level the alert's rule gave it (not what a response, a tie or a correlation made of it). A signal that a
    partner made an alert of (radar.correlation) is stored with the level its partner's points gave it: its own is
    that of its own score."""
    base = getattr(alert, "base_severity", None)
    base = Severity.parse(base if base is not None else alert.severity)
    if any(_is_correlation(t) for _p, t in alert.factors or ()):
        return min(base, severity_for(own_score(alert.score, alert.factors)))
    return base


def stage(alert: Any, about: Iterable[str] | None = None) -> int | None:
    """How far along an account takeover the alert is (radar.chains.STAGE_NAMES), by its rule's own factors.
    ``about``: the accounts it is judged for. An alert about several accounts got as far as its factors say only for
    the accounts it names to secure (correlation.accounts_to_secure: those that got past the password); for its other
    accounts - for all of them when it names none - it is where its rule begins: a spray in which one account got in
    is no "password known" for the accounts it only tried."""
    full = chains.stage_of(alert.rule_id, [(int(p), t) for p, t in alert.factors or ()
                                           if not (_is_tie(t) or _is_response(t))])
    if about is None or len(accounts(alert)) < 2:
        return full
    secure = correlation.accounts_to_secure(alert.fields or {}) or set()
    return full if {norm(a) for a in about} & secure else chains.stage_of(alert.rule_id)


def is_step(alert: Any) -> bool:
    """Can the alert be a step of a story at all? Not a response (sessions revoked ...), a notice of RADAR's own, a
    report, an attack-chain alert of earlier versions, nor an alert merged into another."""
    return not (alert.plugin_id in (SYSTEM_PLUGIN, chains.CHAIN_PLUGIN) or alert.signal in chains.NOT_LINKS
                or alert.signal == correlation.REPORT_SIGNAL or alert.rule_id in correlation.NOT_A_PARTNER_RULES
                or (alert.fields or {}).get(MERGED_FIELD))


# ------------------------------------------------------------------ accounts
def accounts(alert: Any, actors: Iterable[str] = ()) -> set[str]:
    """The accounts (UPNs) and applications an alert is about: its subjects, without ``actors`` - the accounts that
    only did what it is about to somebody else. An application by its id ("app:#<id>", linkify.app_ids - as the
    alert store names it for "repeated"); by its name ("app:<name>") only when the alert names no id: another
    application may carry the name."""
    ids = linkify.app_ids(getattr(alert, "fields", None) or {})
    every = {norm(s) for s in alert.subjects or () if "@" in str(s) or (norm(s).startswith(APP_PREFIX) and not ids)}
    return (every | {f"{APP_PREFIX}#{i}" for i in ids}) - {norm(a) for a in actors}


def same_account(a: Any, b: Any, actors_a: Iterable[str] = (), actors_b: Iterable[str] = ()) -> bool:
    """About the same account: the two share an account or application (see accounts) they are about. Without the
    actors: the accounts they name at all; with them: not through the one who only did it."""
    return bool(accounts(a, actors_a) & accounts(b, actors_b))


# ------------------------------------------------------------------ the rules
def _values(keys: Iterable[ProofKey], kind: str) -> set[str]:
    return {norm(k.value) for k in keys if k.kind == kind and norm(k.value)}


def _at(k: ProofKey, alert: Any) -> datetime:
    """When the event that carried the key happened (the alert's time when the key does not say)."""
    t = k.at or alert.when
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _shared(keys_earlier: list[ProofKey], keys_later: list[ProofKey], kind: str) -> list[tuple[ProofKey, ProofKey]]:
    """The pairs (earlier key, later key) of this kind with the same value - in a fixed order."""
    pairs = [(a, b) for a in keys_earlier if a.kind == kind and norm(a.value)
             for b in keys_later if b.kind == kind and norm(b.value) == norm(a.value)]
    return sorted(pairs, key=lambda p: (norm(p[0].value), str(p[0].at), str(p[1].at), p[0].own, p[1].own))


def _sign_ins(alert: Any) -> set[str]:
    """The sign-ins an alert's evidence holds (by their id)."""
    return {str(row["Sign-in ID"]) for row in (getattr(alert, "evidence", None) or []) if row.get("Sign-in ID")}


def _utc(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _attempts(alert: Any, keys: Iterable[ProofKey]) -> list[tuple[str, datetime]]:
    """Where and when the sign-ins of an alert of OWN_COMPLETION_OF were made: its address keys of sign-ins (one per
    address and finding, at its newest use) and its evidence rows (the store keeps every row it was shown - every
    attempt, also one a finding's keys no longer name). (address, time) pairs."""
    out = [(norm(k.value), _utc(k.at)) for k in keys if k.kind == "address" and k.source in FROM_SIGN_IN and k.at]
    for row in getattr(alert, "evidence", None) or []:
        ip, when = norm(row.get("IP address")), str(row.get("_created") or "")
        if ip and when:
            try:
                out.append((ip, _utc(datetime.fromisoformat(when))))
            except ValueError:
                continue
    return out


def _new_then(keys_earlier: Iterable[ProofKey]) -> set[str]:
    """Addresses that were new to the account when the earlier step happened. Whether an address is the account's own
    is settled at the FIRST step: one that was new then does not become the person's by being held for a day - that
    is exactly what somebody who got in does before the next step."""
    return {norm(k.value) for k in keys_earlier if k.kind == "address" and not k.own}


def _own_device(keys: Iterable[ProofKey]) -> bool:
    return any(k.kind == "device" and k.own for k in keys)


def from_own_place(keys: Iterable[ProofKey], besides: ProofKey | None = None, new_then: Iterable[str] = ()) -> bool:
    """The step came wholly from the person's own place or device: every key that says where it came from (address,
    attacker, device - other than ``besides``) is own, and there is at least one. An address in ``new_then`` (new to
    the account at the earlier step) is not own, whatever the key says."""
    new_then = set(new_then)
    place = [k for k in keys if k.kind in PLACE_KINDS
             and not (besides is not None and k.kind == besides.kind and norm(k.value) == norm(besides.value))]
    return bool(place) and all(k.own and not (k.kind == "address" and norm(k.value) in new_then) for k in place)


def _place_unknown(keys: Iterable[ProofKey]) -> bool:
    """The step's keys could not be worked out, and none says where it came from: had they been, it might have been
    the person's own doing - from the person's own place or device."""
    keys = list(keys)
    return any(k.kind == NOT_WORKED_OUT_KIND for k in keys) and not any(k.kind in PLACE_KINDS for k in keys)


def find(later: Any, earlier: Any, keys_later: Iterable[ProofKey], keys_earlier: Iterable[ProofKey]) -> Tie | None:
    """Does ``later`` follow on from ``earlier``? The first rule that holds (see the module text), or None."""
    keys_later, keys_earlier = list(keys_later), list(keys_earlier)
    if later.key == earlier.key or later.rule_id == earlier.rule_id:
        return None
    if earlier.rule_id == OWN_COMPLETION_OF and accounts(later, _values(keys_later, "actor")) & accounts(
            earlier, _values(keys_earlier, "actor")):
        # The account's own sign-in from where its password was stopped by MFA, within the time in which the person
        # completes it: the completion, not a step after the attempt. An alert that came from there only does not
        # follow on from the attempt's; one with other places is judged by those. Not the completion of the alert,
        # though, when the alert holds an attempt from there before it that it does not complete (more than
        # OWN_COMPLETION before it): that attempt was stopped on its own - one scan reading it all makes the alert of
        # that attempt alone, and the sign-in follows on from it, whatever scan read which
        tried = _attempts(earlier, keys_earlier)

        def completes(b: ProofKey) -> bool:
            if b.at is None:
                return False
            at, value = _utc(b.at), norm(b.value)
            return (any(v == value and t - timedelta(minutes=5) <= at <= t + OWN_COMPLETION for v, t in tried)
                    and not any(v == value and t + OWN_COMPLETION < at for v, t in tried))

        done = [b for b in keys_later if b.kind in ("address", "attacker") and b.source in FROM_SIGN_IN and b.at
                and completes(b)]
        if done and all(b in done for b in keys_later if b.kind in PLACE_KINDS):
            return None
        keys_later = [b for b in keys_later if b not in done]
    if not (is_step(later) and is_step(earlier)) or level(earlier) < Severity.LOW:
        return None
    # what was judged harmless on its own (below Low) follows on only from a real suspicion: a Low finding does not
    # bring an administrator's logged routine up
    if level(later) < Severity.LOW and level(earlier) < Severity.MEDIUM:
        return None
    # ... and what its rule rated next to nothing (a consent that only lets an app sign somebody in) follows on from
    # nothing at all
    if own_score(later.score, later.factors) < chains.MIN_WEAK_SCORE:
        return None
    actors_later, actors_earlier = _values(keys_later, "actor"), _values(keys_earlier, "actor")
    shared = accounts(later, actors_later) & accounts(earlier, actors_earlier)
    same = bool(shared)
    # how far each got for the accounts both are about (see stage)
    s_later, s_earlier = stage(later, shared or None), stage(earlier, shared or None)
    further = s_later is not None and s_earlier is not None and s_later > s_earlier
    # two rules judging the very same sign-in are one event seen twice, not one step after another (what was DONE
    # in that sign-in - a method added, a device registered - is a later stage and stays a step)
    if (s_later or 0) <= 3 and _sign_ins(later) & _sign_ins(earlier):
        return None
    if not (later.when > earlier.when or (further and later.when >= earlier.when - chains.ORDER_TOLERANCE)):
        return None
    # the account under suspicion did the later step to somebody else: what ties them is its session or address
    acted_by = sorted(accounts(earlier, actors_earlier) & actors_later)
    suspected = bool(acted_by) and level(earlier) >= Severity.MEDIUM

    def near(a: ProofKey, b: ProofKey, window: timedelta) -> bool:
        return abs(_at(b, later) - _at(a, earlier)) <= window

    for a, b in _shared(keys_earlier, keys_later, "session"):                                    # 1
        if (a.own and b.own) or not near(a, b, SESSION_WINDOW):
            continue
        if acted_by:
            if suspected:
                return Tie("session", norm(a.value), f"in {acted_by[0]}'s session")
        elif same and further:
            return Tie("session", norm(a.value), "same session")
    for a, b in _shared(keys_earlier, keys_later, "attacker"):                                   # 2
        if not (a.own or b.own) and near(a, b, ATTACKER_WINDOW) and (not same or further):
            return Tie("attacker", norm(a.value), "the same known attacker address")
    for a, b in _shared(keys_earlier, keys_later, "address"):                                    # 3
        if a.own or not near(a, b, ADDRESS_WINDOW):
            continue
        # new at the earlier step is what counts (see _new_then) - unless the later step came from a device that
        # is the person's own: then the place became theirs (a hotel, a new home line)
        if b.own and _own_device(keys_later):
            continue
        if acted_by:
            if suspected:
                return Tie("address", norm(a.value), f"from the address of {acted_by[0]}'s session")
        elif same and further:
            return Tie("address", norm(a.value), "same address, new to the account")
    for kind, window, text in (("device", DEVICE_WINDOW, "the device registered then"),                     # 4
                               ("credential", CREDENTIAL_WINDOW, "the credential added then")):               # 5
        if kind == "device" and not same:
            continue
        for a, b in _shared(keys_earlier, keys_later, kind):
            if (a.source == REGISTERED and not a.own and b.source in FROM_SIGN_IN and near(a, b, window)
                    and not from_own_place(keys_later, besides=b)):
                return Tie(kind, norm(a.value), text)
    gap = later.when - earlier.when                                                               # 6
    if (same and further and abs(gap) <= IN_TIME_WINDOW
            and not (_place_unknown(keys_later) or _place_unknown(keys_earlier))
            and not from_own_place(keys_later, new_then=() if _own_device(keys_later) else _new_then(keys_earlier))
            and not from_own_place(keys_earlier)):
        if (s_earlier == 2 and s_later >= 3) or (level(earlier) >= Severity.MEDIUM and level(later) >= Severity.MEDIUM
                                                 and s_later >= 4):
            hours = max(1, math.ceil(abs(gap.total_seconds()) / 3600))
            return Tie(IN_TIME, "", f"nothing shared; it followed within {hours} h")
    return None


# ------------------------------------------------------------------ the rating
def bonus(tie: Any) -> int:
    """What a tie adds on top of the higher of the two own scores (a Tie, a StoredTie or its kind)."""
    kind = tie if isinstance(tie, str) else tie.kind
    return IN_TIME_BONUS if kind == IN_TIME else BONUS


def rate(score: int, factors: Iterable[tuple[int, str]],
         earlier: Iterable[tuple[Any, Any]]) -> tuple[int, list[tuple[int, str]]]:
    """The score and factors of an alert with its ties applied. ``earlier``: (tie, earlier alert) for each of its ties.

    The alert's own score (:func:`own_score`) is raised to at least the earlier step's own score plus the tie's bonus,
    at most 100; of several earlier steps the one that raises it most (then the oldest) gives the one factor line -
    none while its own score is below chains.MIN_WEAK_SCORE. What a correlation added (a signal's partner) comes after
    it, then the responses. Where the lines would take the score past 100 or below 0 they give way (:func:`_fit`): the
    points shown always add up to the score, so the own score can be told from it again. Deterministic: rating what
    it returns with the same ties returns the same.

    ``score``: the stored score, or what the caller made of it with lines it added in ``factors`` - not cut at 0 or
    100 (the lines are fitted here)."""
    factors = [(int(p), str(t)) for p, t in factors]
    own_factors = [(p, t) for p, t in factors if not _is_added(t)]
    correlated = [(p, t) for p, t in factors if _is_correlation(t) and not _is_response(t)]
    responses = [(p, t) for p, t in factors if _is_response(t)]
    own = own_score(score, factors)
    best = None
    for tie, alert in earlier if own >= chains.MIN_WEAK_SCORE else ():
        raised = min(100, max(own, own_score(alert.score, alert.factors)) + bonus(tie))
        rank = (-raised, alert.when, alert.key)
        if best is None or rank < best[0]:
            best = (rank, raised, tie, alert)
    line = []
    if best is not None:
        _rank, raised, tie, alert = best
        line = [(max(0, raised - own), f"{TIE_PREFIX}{alert.title} ({tie.text})")]
    total, lines = _fit(own, line + correlated + responses)
    return total, own_factors + lines


def _fit(own: int, lines: list[tuple[int, str]]) -> tuple[int, list[tuple[int, str]]]:
    """The score of ``own`` with ``lines`` (a tie line first, then what correlations and responses added or took off),
    kept within 0..100 by the lines themselves: where they would take it past 100 - or below 0 - they give way, the
    tie line first, then the others from the last one up, each at most down to 0 points. So the points shown always
    add up to the score, and :func:`own_score` reads the rule's own score from it. Returns (score, fitted lines)."""
    points = [p for p, _t in lines]
    left = own + sum(points)
    left = left - 100 if left > 100 else left if left < 0 else 0   # (> 0: too much; < 0: too little)
    for i in sorted(range(len(lines)), key=lambda i: (not _is_tie(lines[i][1]), -i)):
        give = (min(points[i], left) if left > 0 and points[i] > 0 else
                max(points[i], left) if left < 0 and points[i] < 0 else 0)
        points[i] -= give
        left -= give
    return max(0, min(100, own + sum(points))), [(p, t) for p, (_p, t) in zip(points, lines)]


def refit(score: int, factors: Iterable[tuple[int, str]]) -> list[tuple[int, str]] | None:
    """The factors of a rating an earlier version stored with its score cut at 0 or 100 and its lines not: the score
    less the lines is then not what the rule gave it. That lies between it and the bound - the rule's own factors say
    where. Returns the factors with the lines given way (:func:`_fit`), so that :func:`own_score` reads that; None
    when there is nothing to fit. (Once per database: a rating this version stored is fitted already, and the rule's
    factors need not add up to its score.)"""
    factors = [(int(p), str(t)) for p, t in factors]
    own_factors, lines = [x for x in factors if not _is_added(x[1])], [x for x in factors if _is_added(x[1])]
    added = sum(p for p, _t in lines)
    read, rule = int(score) - added, sum(p for p, _t in own_factors)
    if score >= 100 and added > 0:
        own = min(100, max(read, rule))
    elif score <= 0 and added < 0:
        own = max(0, min(read, rule))
    else:
        return None
    return None if own == read else own_factors + _fit(own, lines)[1]
