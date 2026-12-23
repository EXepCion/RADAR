"""Many short histories of scans, made at random (fixed seeds): alerts that take each other's place, rated up and down,
while the user dismisses, snoozes, puts back, opens and switches off in between - and now and then an open alert is
judged anew (as after an update), RADAR starts again (every signal correlated anew), or what was done about an account
comes in (an account disabled: a response, radar.correlation). Some are context signals (an invitation of a guest): an
alert only while an alert about the same account is open beside it - they take the place of others and others take
theirs. After every scan - and after every start:

- the same scan run a second time changes nothing and announces nothing; run in another order, it ends the same;
- no alert is merged into one the user is not shown (below the notification level, switched off, a context record,
  merged into such, or gone);
- an alert the user dismissed is dismissed still - unless the scan's finding of it rated it worse;
- an alert the scan rated worse is announced - or merged into one the scan announces;
- an alert that was in the reminders or snoozed is not merged into one the user dismissed or snoozed."""
import json
import random
from datetime import datetime, timedelta

import pytest

from radar import quiet as quiet_rules
from radar import ties
from radar.alerts import ACTIVE, DISMISSED, MERGED_KEY_FIELD, MUTED, PUT_BACK_FIELD, SNOOZED, WORSE_BY, AlertCenter
from radar.plugin_api import Finding, Severity
from radar.quiet import Quiet
from radar.store import Store
from test_open_again import ANNA, NOW, by_key, finding

BOB = "bob@contoso.com"
KEYS = "abcdefghij"
SIGNALS = "ij"                                         # (with the seed's coin: some histories have none)
RULES = ("distributed_attack", "password_spray")
SCORES = (10, 30, 50, 60, 80, 95)                     # Info, Low, Medium, Medium, High, High
# what the user can switch off: a rule for an account, up to a level (each entry as it was made: put back, the same)
ENTRIES = [Quiet(rule, who, NOW + timedelta(days=30), int(level), NOW - timedelta(days=1, minutes=i))
           for i, (rule, who, level) in enumerate((r, w, lv) for r in RULES for w in (ANNA, BOB)
                                                  for lv in (Severity.MEDIUM, Severity.HIGH))]


def as_stored(ac):
    return {k: (a.status, str(a.snooze_until or ""), a.seen, int(a.severity), a.score, json.dumps(a.fields, sort_keys=True))
            for k, a in sorted(by_key(ac).items())}


def merged(a):
    return a.status == MUTED and bool(a.fields.get("Merged into"))


def covering(quiet, a):
    """The entries that can switch the alert off: none made before the user put it back while one covered it."""
    at = a.fields.get(PUT_BACK_FIELD)
    return [q for q in quiet if not at or q.since > datetime.fromisoformat(at)]


def shown(alerts, key, quiet, seen=()):
    """Is the alert shown to the user (as the store's rules say it)? (A signal is never switched off: it is shown while
    its partners make it an alert - or the user put it back.)"""
    a = alerts.get(key)
    if a is None or key in seen or not a.signal and quiet_rules.match(covering(quiet, a), a.rule_id, a.subjects,
                                                                      a.base_severity, NOW, a.fields):
        return False
    return not a.status == MUTED or (merged(a) and shown(alerts, a.fields.get(MERGED_KEY_FIELD), quiet, (*seen, key)))


def held_by_another(alerts, host, key):
    """Is the signal ``host`` an alert through another alert than ``key`` (radar.correlation: one about its account,
    Medium or above, not a signal, not muted)?"""
    return any(o.key != key and not o.signal and o.severity >= Severity.MEDIUM and o.status != MUTED
               and set(o.subjects) & set(alerts[host].subjects) for o in alerts.values())


def end_of(alerts, key):
    """The alert it is merged into, followed to its end."""
    while key in alerts and merged(alerts[key]):
        key = alerts[key].fields.get(MERGED_KEY_FIELD)
    return key


def rated_worse(before, score):
    """Does a finding at ``score`` rate the alert worse than it was rated? (A signal's never: its partners decide.)"""
    level, own = Severity.parse(finding("k", score).severity), ties.own_score(before.score, before.factors)
    return not before.signal and level >= Severity.LOW and (level > before.base_severity or (
        (before.base_severity >= Severity.HIGH or merged(before)) and score >= own + WORSE_BY))


def disabled(who, n):
    """The account disabled by an administrator half a day ago: a response to the alerts about it."""
    return Finding(key=f"disabled|{who}|{n}", rule_id="account_changes", severity=Severity.INFO, score=0,
                   title=f"Account disabled: {who}", signal="account_disabled", subjects=[who],
                   fields={"User": who, "Initiated by": "admin@contoso.com"}, occurred_at=NOW - timedelta(hours=12))


def none_merged_out_of_sight(ac, quiet, why):
    after = by_key(ac)
    for a in after.values():
        if merged(a):
            assert shown(after, a.fields.get(MERGED_KEY_FIELD), quiet, (a.key,)), why


def twin(ac):
    """The store as it is now, a copy."""
    store = Store(":memory:")
    ac._store._conn.backup(store._conn)
    return AlertCenter(store)


@pytest.mark.parametrize("seed", range(50))
def test_histories_of_merges_keep_to_the_rules(seed):
    rnd = random.Random(seed)
    about = {k: rnd.choice(([ANNA], [BOB], [ANNA, BOB])) for k in KEYS}
    rule = {k: rnd.choice(RULES) for k in KEYS}
    signals = SIGNALS if rnd.random() < 0.6 else ""

    def made(key, score, supersedes):
        if key in signals:  # a guest invited by the account a day before: context, until an alert about it is open
            return finding(key, score, rule="guest_invites", signal="guest_invite", subjects=about[key],
                           fields={"Invited by": about[key][0]}, supersedes=list(supersedes), days_ago=2)
        return finding(key, score, rule=rule[key], fields={"Accounts": ", ".join(about[key])}, subjects=about[key],
                       supersedes=list(supersedes))

    def others(key):
        return rnd.sample([k for k in KEYS if k != key], rnd.choice((0, 1, 1, 2)))

    def told(center, scan):
        return sorted(a.key for a in center.ingest("signin_threats", [made(*f) for f in scan], now=NOW, quiet=quiet))

    ac, quiet, dismissed = AlertCenter(Store(":memory:")), [], set()
    for _scan in range(10):
        for _step in range(rnd.randint(0, 3)):                    # what the user does in between
            alerts = list(by_key(ac).values())
            if not alerts:
                break
            a, what = rnd.choice(alerts), rnd.random()
            if what < 0.25:
                ac.dismiss([a.id])
                dismissed.add(a.key)
            elif what < 0.4:
                ac.snooze([a.id], 60, now=NOW)
                dismissed.discard(a.key)
            elif what < 0.55:
                ac.reactivate([a.id])
                dismissed.discard(a.key)
            elif what < 0.65:
                ac.mark_seen([a.id])
            elif what < 0.8:                                      # switched on and off (one entry for a rule and account)
                quiet = list({(q.rule_id, q.subject): q for q in rnd.sample(ENTRIES, rnd.randint(0, 3))}.values())
            elif what < 0.86:                                     # RADAR starts again
                ac = AlertCenter(ac._store)
                ac.correlate_all(Severity.LOW, quiet)
                none_merged_out_of_sight(ac, quiet, (seed, "start", as_stored(ac)))
                ends = as_stored(ac)
                ac.correlate_all(Severity.LOW, quiet)                 # (and again: nothing changes)
                assert as_stored(ac) == ends, (seed, "start again")
            elif what < 0.9:                                      # an account disabled
                ac.ingest("directory_audit", [disabled(rnd.choice((ANNA, BOB)), _scan)], now=NOW, quiet=quiet)
            elif a.status in (ACTIVE, SNOOZED) and a.key in KEYS:  # judged anew
                ac.replace_assessment(made(a.key, rnd.choice(SCORES), others(a.key)))
        scan = [(k, rnd.choice(SCORES), others(k)) for k in rnd.sample(KEYS, rnd.randint(1, 4))]
        before, other = by_key(ac), twin(ac)
        announced = told(ac, scan)
        after, ends = by_key(ac), as_stored(ac)
        why = (seed, scan, ends)
        assert told(other, scan[::-1]) == announced and as_stored(other) == ends, why          # in another order
        for key in sorted(dismissed):
            if after[key].status != DISMISSED:
                assert any(k == key and rated_worse(before[key], score) for k, score, _s in scan), why
                dismissed.discard(key)
        none_merged_out_of_sight(ac, quiet, why)
        for key, b in before.items():                             # merged, it stays while the one it is in is shown
            host = b.fields.get(MERGED_KEY_FIELD)
            if merged(b) and not merged(after[key]) and shown(after, host, quiet, (key,)):
                # (a signal it was all that kept an alert is an alert again only because it came out: it could not stay)
                if not after[host].signal or held_by_another(after, host, key):
                    assert any(k == key and rated_worse(b, score) for k, score, _s in scan), why
        for key, score, _s in scan:
            b = before.get(key)
            if b and b.status != MUTED or b and merged(b):
                if rated_worse(b, score) and not quiet_rules.match(covering(quiet, b), b.rule_id, b.subjects,
                                                                   Severity.parse(made(key, score, ()).severity), NOW):
                    assert key in announced or end_of(after, key) in announced, why
            if b and b.status in (ACTIVE, SNOOZED) and merged(after[key]):
                assert after[end_of(after, key)].status == ACTIVE, why
        assert told(ac, rnd.sample(scan, len(scan))) == [] and as_stored(ac) == ends, why    # the same scan again
