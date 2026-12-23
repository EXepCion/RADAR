"""An alert read again as it was changes nothing - also where what was added to it (a correlation, a tie, a response)
makes it what it is on screen; and the same scan twice leaves everything as the first one left it. Example data only."""
from datetime import datetime, timedelta, timezone

import pytest

from radar.alerts import ACTIVE, MERGED_KEY_FIELD, MUTED, AlertCenter
from radar.plugin_api import Finding, ProofKey, Severity
from radar.quiet import NOTE_FIELD, Quiet
from radar.store import Store

# now, not a fixed time: ties bring back only what was stored after the store had ties (TIES_SINCE)
NOW = datetime.now(timezone.utc)
ANNA, BOB = "anna@contoso.com", "bob@contoso.com"


def sev(score):
    return (Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25
            else Severity.INFO)


def finding(key, score, rule, who, days, **kw):
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=f"{rule} ({key})",
                   occurred_at=NOW - timedelta(days=days), fields={"Account": who}, subjects=[who],
                   factors=[(score, f"rated {score}")], **kw)


def invite(key, score, who, **kw):
    """A guest invited by ``who`` (a signal: an alert only where the inviter's alerts make it one)."""
    return Finding(key=key, rule_id="guest_invites", severity=sev(score), score=score, title=f"guest ({key})",
                   occurred_at=NOW - timedelta(days=2) + timedelta(hours=1), fields={"Invited by": who},
                   subjects=[who], signal="guest_invite", factors=[(score, f"rated {score}")], **kw)


def disabled(who, hours=12):
    """The account was disabled (a response: it takes points off what it answers)."""
    return Finding(key=f"disabled|{who}", rule_id="account_changes", severity=Severity.INFO, score=0,
                   title=f"Account disabled: {who}", signal="account_disabled", subjects=[who],
                   fields={"User": who, "Initiated by": "admin@contoso.com"}, occurred_at=NOW - timedelta(hours=hours))


def attacker(days):
    """The same known attacker address, with its proof (a successful sign-in) at that time."""
    return ProofKey("attacker", "203.0.113.7", NOW - timedelta(days=days), False, "sign-in")


def by_key(ac):
    return {a.key: a for a in ac.recent(1000)}


def told(ac, plugin, found, quiet=()):
    return [a.key for a in ac.ingest(plugin, list(found), Severity.LOW, now=NOW, quiet=list(quiet))]


def state(ac):
    return {k: (a.status, a.seen, a.score, a.fields) for k, a in by_key(ac).items()}


def test_a_correlated_guest_invite_read_again_is_not_announced_again():
    # Anna's session theft (Medium), then a guest she invited an hour later: the invite is correlated with it (an alert)
    # and announced. The same invite read again (an overlap of the audit log) changes nothing: it is stored at its own
    # level, and what its partner made of it is worked out afresh - no tie is made that its own level does not make
    theft = finding("h", 60, "session_theft", ANNA, 2)
    ac = AlertCenter(Store(":memory:"))
    assert told(ac, "signin_threats", [theft]) == ["h"]
    assert told(ac, "directory_audit", [invite("j", 30, ANNA)]) == ["j"]
    ac.mark_seen([a.id for a in by_key(ac).values()])
    was = {k: (a.status, a.seen, a.score) for k, a in by_key(ac).items()}
    assert told(ac, "directory_audit", [invite("j", 30, ANNA)]) == []
    assert {k: (a.status, a.seen, a.score) for k, a in by_key(ac).items()} == was


def test_an_alert_on_screen_does_not_go_into_a_guest_invite_read_again():
    # Bob's alert in the reminders, the invite correlated with it: the invite read again, naming Bob's alert in its
    # place, takes nothing in that its own level would not - and announces nothing
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("a", 60, "session_theft", BOB, 2)])
    told(ac, "directory_audit", [invite("j", 30, BOB)])
    ac.mark_seen([a.id for a in by_key(ac).values()])
    was = state(ac)
    assert told(ac, "directory_audit", [invite("j", 30, BOB)]) == []
    assert state(ac) == was


@pytest.mark.parametrize("read_again", [False, True])
def test_whether_an_alert_goes_into_a_correlated_invite_does_not_hang_on_another_alert_read_again(read_again):
    # Bob's spray (Medium) and his session theft (High) - both answered: his account was disabled (each rated 20 lower,
    # the spray Low now: no partner of a correlation). The guest he invited is correlated with the session theft only.
    # A finding of the invite takes the theft's place: the invite would be context without it - the theft stays in the
    # reminders. The spray read again as it was (an overlap of the log) is no partner either: the same outcome.
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("e", 50, "distributed_attack", BOB, 2)])
    told(ac, "signin_threats", [finding("a", 80, "session_theft", BOB, 2)])
    told(ac, "directory_audit", [disabled(BOB)])
    told(ac, "directory_audit", [invite("j", 30, BOB)])
    alerts = by_key(ac)
    assert (alerts["e"].score, alerts["a"].score) == (30, 60) and alerts["j"].status == ACTIVE
    ac.mark_seen([a.id for a in alerts.values()])
    scan = [invite("j", 30, BOB, supersedes=["a"])] + ([finding("e", 50, "distributed_attack", BOB, 2)]
                                                         if read_again else [])
    assert told(ac, "signin_threats", scan) == []
    after = by_key(ac)
    assert after["a"].status == ACTIVE and MERGED_KEY_FIELD not in after["a"].fields
    assert after["e"].score == 30


def test_the_same_scan_twice_leaves_a_tied_alert_as_the_first_left_it():
    # Anna's session theft rated Low, switched off for her up to Low - but a tie to the earlier attack from the same
    # known attacker address raises it to High: it is in the reminders, without the note "switched off". Read again as
    # it was, it is judged at the level it shows with that tie: the same scan twice changes nothing
    entry = Quiet("session_theft", ANNA, NOW + timedelta(days=30), int(Severity.LOW), NOW - timedelta(days=1))
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("e", 60, "distributed_attack", ANNA, 3, keys=[attacker(3)])], quiet=[entry])
    told(ac, "signin_threats", [finding("c", 30, "session_theft", ANNA, 2, keys=[attacker(2)])], quiet=[entry])
    first = by_key(ac)["c"]
    assert first.status == ACTIVE and NOTE_FIELD not in first.fields
    told(ac, "signin_threats", [finding("c", 30, "session_theft", ANNA, 2, keys=[attacker(2)])], quiet=[entry])
    again = by_key(ac)["c"]
    assert (again.status, again.fields, again.score) == (first.status, first.fields, first.score)


@pytest.mark.parametrize("read_again", [False, True])
def test_an_alert_put_back_is_tied_whether_or_not_its_earlier_step_is_read_again(read_again):
    # Bob's spray from the known attacker address was merged into a campaign; Anna's session theft from the same
    # address three days ago came after. The user puts the spray back: it follows on from the theft - whether or not
    # the next scan reads the theft again as it was
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("g", 80, "distributed_attack", BOB, 2)])
    told(ac, "signin_threats", [finding("c", 60, "password_spray", BOB, 1, keys=[attacker(1)])])
    told(ac, "signin_threats", [finding("g", 80, "distributed_attack", BOB, 2, supersedes=["c"])])
    theft = finding("d", 60, "session_theft", ANNA, 3, keys=[attacker(3)])
    told(ac, "signin_threats", [theft])
    assert by_key(ac)["c"].status == MUTED
    ac.reactivate([by_key(ac)["c"].id])
    ac.mark_seen([a.id for a in by_key(ac).values()])
    told(ac, "signin_threats", [theft] if read_again else [finding("z", 30, "other", "carol@contoso.com", 1)])
    c = by_key(ac)["c"]
    assert (c.score, c.seen) == (70, True)


def test_an_alert_put_back_is_correlated_at_once_not_at_the_next_start():
    # Bob's session theft merged into his campaign (High), a guest he invited correlated with the campaign. The user
    # puts the theft back: it is a partner of the invite now - said on both at once, not only after a restart
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("a", 60, "session_theft", BOB, 2)])
    told(ac, "signin_threats", [finding("h", 70, "distributed_attack", BOB, 2, supersedes=["a"])])
    told(ac, "directory_audit", [invite("j", 30, BOB)])
    ac.reactivate([by_key(ac)["a"].id])
    put_back = state(ac)
    ac.correlate_all(Severity.LOW, [])                               # (the next start)
    assert state(ac) == put_back


def dump(ac, but=""):
    """Everything the store holds: every column of every alert - but the status and seen columns of the alert ``but``
    (its key), and when its status changed -, the keys, the ties and the store's own entries."""
    left_out = ("status", "dismissed_at", "snooze_until", "seen_at", "changed_at")
    store = ac._store
    return ({r["key"]: {k: r[k] for k in r.keys() if not (r["key"] == but and k in left_out)}
             for r in store.query("SELECT * FROM alerts")},
            [tuple(r) for r in store.query("SELECT * FROM alert_keys ORDER BY alert_key, kind, value, at")],
            [tuple(r) for r in store.query("SELECT * FROM alert_ties ORDER BY alert_key, earlier_key")],
            [tuple(r) for r in store.query("SELECT * FROM kv ORDER BY namespace, key")])


def spray_merged(ac):
    """Bob's spray from the known attacker address, a day ago, merged into his campaign."""
    told(ac, "signin_threats", [finding("g", 80, "distributed_attack", BOB, 2)])
    told(ac, "signin_threats", [finding("c", 60, "password_spray", BOB, 1, keys=[attacker(1)])])
    told(ac, "signin_threats", [finding("g", 80, "distributed_attack", BOB, 2, supersedes=["c"])])
    assert by_key(ac)["c"].fields.get(MERGED_KEY_FIELD) == "g"
    return by_key(ac)["c"]


@pytest.mark.parametrize("how", ["dismissed", "snoozed", "logged only"])
@pytest.mark.parametrize("quiet", [None, []], ids=["entries-kept", "entries-handed"])
def test_putting_back_an_alert_with_nothing_to_tie_changes_nothing_else_in_the_store(how, quiet):
    # Erin's alert has nothing to do with the others - no account, address or partner in common: put back, it is in the
    # reminders again, and not one other thing in the store changes
    erin = "erin@contoso.com"
    ac = AlertCenter(Store(":memory:"))
    spray_merged(ac)
    told(ac, "signin_threats", [finding("h", 60, "session_theft", ANNA, 2, keys=[attacker(2)])])
    told(ac, "directory_audit", [invite("j", 30, ANNA), disabled(BOB)])
    told(ac, "signin_threats", [finding("x", 50 if how != "logged only" else 20, "new_country", erin, 1,
                                        keys=[ProofKey("address", "198.51.100.9", NOW - timedelta(days=1), False,
                                                       "sign-in")])])
    x = by_key(ac)["x"]
    if how == "dismissed":
        ac.dismiss([x.id])
    elif how == "snoozed":
        ac.snooze([x.id], 60, now=NOW)
    assert by_key(ac)["x"].status == {"dismissed": "dismissed", "snoozed": "snoozed", "logged only": MUTED}[how]
    ac.mark_seen([a.id for a in by_key(ac).values()])
    was = dump(ac, but="x")
    back = []
    assert ac.reactivate([x.id], Severity.LOW, quiet, back=back) == 1
    assert (by_key(ac)["x"].status, by_key(ac)["x"].seen, back) == (ACTIVE, False, [])
    assert dump(ac, but="x") == was


def test_putting_back_twice_is_putting_back_once():
    ac = AlertCenter(Store(":memory:"))
    c = spray_merged(ac)
    told(ac, "signin_threats", [finding("d", 60, "session_theft", ANNA, 3, keys=[attacker(3)])])
    told(ac, "directory_audit", [invite("j", 30, BOB)])
    assert by_key(ac)["j"].fields["Correlated with"] == "distributed_attack (g)"
    assert ac.reactivate([c.id, c.id]) == 1                         # (tied to the theft, a partner of the invite)
    once = dump(ac)
    assert by_key(ac)["c"].score == 70 and "password_spray (c)" in by_key(ac)["j"].fields["Correlated with"]
    assert ac.reactivate([c.id]) == 0
    assert dump(ac) == once


@pytest.mark.parametrize("how", ["open", "dismissed"])
def test_an_alert_put_back_is_not_announced_but_what_a_new_tie_to_it_makes_worse_is(how):
    # Anna's session theft (Medium) came a day after Bob's spray from the same known attacker address - while the spray
    # was merged into his campaign: no step of a story, nothing tied. The user puts the spray back: the theft follows on
    # from it now, High - back with attention, as a scan that stored the spray would bring it back. The spray is not
    # announced (the user put it back), and it is not merged into the campaign again
    ac = AlertCenter(Store(":memory:"))
    c = spray_merged(ac)
    told(ac, "signin_threats", [finding("l", 55, "session_theft", ANNA, 0.5, keys=[attacker(0.5)])])
    ac.mark_seen([a.id for a in by_key(ac).values()])
    if how == "dismissed":
        ac.dismiss([by_key(ac)["l"].id])
    back = []
    assert ac.reactivate([c.id], Severity.LOW, [], back=back) == 1
    after = by_key(ac)
    assert [a.key for a in back] == ["l"] and (after["l"].status, after["l"].seen, after["l"].score) == (ACTIVE, False, 70)
    assert (after["c"].status, after["c"].seen) == (ACTIVE, False) and MERGED_KEY_FIELD not in after["c"].fields
    assert told(ac, "signin_threats", [finding("g", 80, "distributed_attack", BOB, 2, supersedes=["c"])]) == []
    assert by_key(ac)["c"].status == ACTIVE                         # (it came out of the campaign: OUT_OF_FIELD)


def test_what_a_new_tie_to_an_alert_put_back_raises_within_high_by_fewer_than_ten_points_stays_dismissed():
    ac = AlertCenter(Store(":memory:"))
    c = spray_merged(ac)
    told(ac, "signin_threats", [finding("l", 95, "session_theft", ANNA, 0.5, keys=[attacker(0.5)])])
    ac.dismiss([by_key(ac)["l"].id])
    back = []
    ac.reactivate([c.id], Severity.LOW, [], back=back)
    assert back == [] and (by_key(ac)["l"].status, by_key(ac)["l"].score) == ("dismissed", 100)
