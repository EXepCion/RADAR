"""An alert merged into another ("Merged into": a finding took its place, Finding.supersedes) is out of the reminders as a
dismissed one is. It comes back when its rule rates it worse than it had - a higher level, or a higher score (one that is
High already can get no higher level) - by its own rating, not what a tie, a response or a correlation made of it; it is
then announced, without the note. Read again no worse, it stays merged: its evidence and last-seen are updated, its note
stays. (Until 1.0.15 it came back each time it was read again at the threshold, and left again with the next scan that
reported the alert in its place.)

It stays merged while the alert it was merged into is shown - whether or not a scan reads it again, and also when a scan
names an alert nobody sees in its place. (The store keeps that alert's key, hidden: "Merged into" names it by its title.
One merged by 1.0.15 got it once, after the update: the key of the one alert of its plug-in carrying that title.) When
that alert is no longer shown - switched off since, judged anew below the threshold, merged into one nobody sees -, it
comes back, also when no scan reads it again: the scan (or the reassessment) that changes that alert, the first scan
after the switch-off entry, or a scan that reads the merged alert looks at it. Whether that alert is switched off follows
the alert as stored, not one reading of it. What was hidden before the update - in an alert switched off or below the
threshold then - stays hidden, also when a scan reads that alert again or the entry is edited later: only an entry made
after the update (by when it was made; one that does not say counts as made before) brings it back, also before the
first scan has delivered. One merged by a title no alert carries gets the key once a finding names it in its place. An
alert that comes back outside a scan - judged anew after an update, or in one that turns into context at start - is
announced as a scan's is. The history keeps an alert as long as an alert merged into it.

What takes an alert's place is followed to its end: it is merged where that one ends up, and only if that is shown. An
alert that is in the reminders (or snoozed) does not leave for one the user dismissed or snoozed; one the scan rated worse
is merged only into one the scan announces too; one that came out of a merge rated worse, or that the user put back, is
not merged into that alert again.

Within one scan the order of the findings does not matter: what they take the place of is merged once all of them are
stored - each decided with all the others in view -, and an alert the scan merges is neither brought back nor announced
by it. Of findings that take each other's place, one stays. (Many histories at random: test_merge_histories.)"""
import itertools
import json
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from conftest import T0, make_signin
from radar import quiet as quiet_rules
from radar import ties
from radar.alerts import (ACTIVE, DISMISSED, HIDDEN_AT_UPDATE, HIDDEN_AT_UPDATE_PENDING, MERGED_HOSTS_KNOWN,
                          MERGED_KEY_FIELD, MUTED, MUTED_AT_UPDATE, OUT_OF_FIELD, SNOOZED, SWITCHED_OFF_SEEN,
                          SWITCHED_OFF_UPDATED, AlertCenter)
from radar.plugin_api import Finding, ProofKey, Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.rules import RuleContext
from radar.quiet import Quiet
from radar.store import SCORES_TO_FIT, TIES_SINCE, TOLD_SINCE, Store
from radar.ui import details
from earlier_version import earlier_version, same  # noqa: F401  (the release before, run side by side)
from test_distributed_attack import HOME, campaign
from test_fix_threads import app  # noqa: F401  (a real App, without windows)
from test_open_again import ANNA, NOW, by_key, finding, merged

MERGED = "distributed_attack (both)"  # the title of the alert that takes the place of "one"
BOB = "bob@contoso.com"


def one(score=50, **kw):
    return finding("one", score, **kw)


def both(score=55):
    return finding("both", score, supersedes=["one"])


def told(ac, found, **kw):
    """One scan: the keys of what it announced."""
    return [a.key for a in ac.ingest("signin_threats", found, now=kw.pop("now", NOW), **kw)]


def came_out_of(alert):
    """The keys of the alerts it came out of, as the store keeps them (a JSON list: no key text can break it)."""
    return json.loads(alert.fields[OUT_OF_FIELD])


def state(ac):
    """What the alerts are now, by key: status, snooze, fields (the notes among them)."""
    return {k: (a.status, str(a.snooze_until or ""), json.dumps(a.fields, sort_keys=True))
            for k, a in sorted(by_key(ac).items())}


# ------------------------------------------------------------------------------ the scans that made it come and go
def test_an_alert_merged_into_another_is_announced_once_whatever_the_scans_report_after():
    ac = AlertCenter(Store(":memory:"))
    scans = [[one], [both], [one], [both], [one], [one, both], [both, one]]
    announced, ends = [], []
    for scan in scans:
        announced.append(told(ac, [make() for make in scan]))
        ends.append(state(ac))
    assert announced == [["one"], ["both"], [], [], [], [], []]
    assert ends[5] == ends[6]                                     # the same findings in another order: the same end
    alerts = by_key(ac)
    assert alerts["one"].status == MUTED and alerts["one"].fields["Merged into"] == MERGED
    assert alerts["both"].status == ACTIVE


# ------------------------------------------------------------------------------ across scans: as a dismissed one
def test_a_merged_alert_whose_rule_rates_it_higher_comes_back_announced_and_without_its_note():
    ac = AlertCenter(Store(":memory:"))
    ac.mark_seen([merged(ac).id])
    assert told(ac, [one(80)]) == ["one"]
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and not alert.seen and "Merged into" not in alert.fields


def tie_on(ac, key, own, points):
    """The alert as an earlier step left it: its rule's ``own`` score, raised by a tie."""
    alert = by_key(ac)[key]
    ac._store.execute("UPDATE alerts SET score=?, factors=? WHERE id=?", (own + points, json.dumps(
        [[own, f"rated {own}"], [points, f"{ties.TIE_PREFIX}an earlier step (in time)"]]), alert.id))


def response_on(ac, key, own, points):
    """The alert as a response on record left it: its rule's ``own`` score, lowered by the response."""
    alert = by_key(ac)[key]
    ac._store.execute("UPDATE alerts SET score=?, factors=? WHERE id=?", (own + points, json.dumps(
        [[own, f"rated {own}"], [points, "Response: sessions revoked (example)"]]), alert.id))


def test_a_merged_alert_is_judged_by_its_own_level_not_what_a_tie_made_of_it():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    tie_on(ac, "one", 50, 25)                                      # shown High, its rule rated it Medium
    alert = by_key(ac)["one"]
    assert alert.severity == Severity.HIGH and alert.base_severity == Severity.MEDIUM
    assert told(ac, [one(75)]) == ["one"]                          # its rule rates it High now: worse than it was
    assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields


def test_a_merged_high_alert_is_judged_by_its_own_score_not_what_a_tie_added():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one(70)], now=NOW)
    ac.ingest("signin_threats", [both(75)], now=NOW)
    tie_on(ac, "one", 70, 15)                                      # stored 85: its rule's 70, and 15 a tie added
    assert told(ac, [one(80)]) == ["one"]                          # its rule rates it higher than 70: worse
    assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields


@pytest.mark.parametrize("score", [60, 80])
def test_a_merged_alert_is_judged_by_its_own_rating_not_what_a_response_took_off(score):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one(80)], now=NOW)
    ac.ingest("signin_threats", [both(85)], now=NOW)
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.fields["Merged into"] == MERGED
    response_on(ac, "one", 80, -30)                                # shown Medium (50), its rule rated it High (80)
    alert = by_key(ac)["one"]
    assert alert.severity == Severity.MEDIUM and alert.base_severity == Severity.HIGH and alert.score == 50
    assert told(ac, [one(score)]) == []                            # above the 50 shown, not above its rule's 80
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.fields["Merged into"] == MERGED


# An alert already High can get no higher level: worse is then a score of its rule at least 10 higher (WORSE_BY: a score
# that creeps up scan after scan brings nothing back). (Merged while High, it never came back otherwise: an admin's attack
# merged into the campaign, that then got past the password, stayed out of sight.) 75 came back here until the step.
@pytest.mark.parametrize("score, back", [(100, True), (80, True), (79, False), (75, False), (70, False), (65, False)])
def test_a_merged_high_alert_comes_back_when_its_rule_rates_it_higher_and_only_then(score, back):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one(70)], now=NOW)                # High, shown
    ac.ingest("signin_threats", [both(75)], now=NOW)               # merged into the campaign
    assert by_key(ac)["one"].status == MUTED
    assert told(ac, [one(score, title="got past the password")]) == (["one"] if back else [])
    alert = by_key(ac)["one"]
    assert (alert.status, "Merged into" in alert.fields) == ((ACTIVE, False) if back else (MUTED, True))


@pytest.mark.parametrize("score, back", [(60, True), (59, False)])
def test_a_merged_medium_alert_comes_back_for_a_score_at_least_ten_higher_within_medium(score, back):
    ac = AlertCenter(Store(":memory:"))
    merged(ac)                                                     # its rule rated it 50, Medium
    assert told(ac, [one(score)]) == (["one"] if back else [])
    assert by_key(ac)["one"].status == (ACTIVE if back else MUTED)


def test_an_admin_merged_into_the_campaign_who_then_got_past_the_password_comes_back(history):
    admin = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="paula@contoso.com",
                                                roles=["Global Administrator"])}, T0)
    history.add([make_signin(-60 * 24 * 5 - i, user_id="u1", upn="paula@contoso.com", **HOME) for i in range(5)])
    ac = AlertCenter(Store(":memory:"))

    def scan(rows, hours):
        history.add(rows)
        found = rules.distributed_attack(RuleContext.build(rows, history, {}, T0 + timedelta(hours=hours), accounts=admin))
        return found, told(ac, found, now=NOW + timedelta(hours=hours))

    # the admin alone: a plain attack, High (an admin)
    found, announced = scan(campaign(user="u1", upn="paula@contoso.com", n=20), 2)
    (mine,) = found
    assert mine.key.startswith("dpa|u1|") and mine.severity == Severity.HIGH and announced == [mine.key]
    # a second account: one campaign, the admin's alert is merged into it
    found, announced = scan(campaign(user="u3", upn="omar@contoso.com", n=10), 3)
    assert [f.key.split("|")[0] for f in found] == ["dpa-campaign"] and mine.key in found[0].supersedes
    assert by_key(ac)[mine.key].status == MUTED
    # a wrong password more, and the right one (MFA asked): the attacker got past the password on the admin
    more = make_signin(130, user_id="u1", upn="paula@contoso.com", ip="203.0.113.77", asn=64497, country="US",
                       city="X", error_code=50126)
    past = make_signin(140, user_id="u1", upn="paula@contoso.com", ip="203.0.113.99", asn=64499, country="US",
                       city="X", error_code=50074, failure_reason="Strong Authentication is required.")
    found, announced = scan([more, past], 4)
    worse = next(f for f in found if f.key == mine.key)
    assert "got past the password" in worse.title and worse.severity == Severity.HIGH and worse.score > mine.score
    alert = by_key(ac)[mine.key]
    assert announced == [mine.key] and alert.status == ACTIVE and "Merged into" not in alert.fields
    assert "got past the password" in alert.title


@pytest.mark.parametrize("score", [50, 30])
def test_a_merged_alert_read_again_no_worse_stays_merged_and_takes_in_what_it_saw(score):
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    later = NOW + timedelta(hours=1)
    row = {"Sign-in ID": "00000000-0000-4000-8000-000000000001", "Time": "", "User": ANNA, "Result": "Failure",
           "IP": "203.0.113.7"}
    assert told(ac, [one(score, evidence=[row])], now=later) == []
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.fields["Merged into"] == MERGED
    assert alert.last_seen == later and [r["IP"] for r in alert.evidence] == ["203.0.113.7"]
    assert alert.base_severity == Severity.MEDIUM                  # (its level so far stays)


@pytest.mark.parametrize("read_again", [True, False])
def test_a_merged_alert_stays_merged_while_its_alert_is_shown_also_when_a_scan_names_one_nobody_sees_in_its_place(
        read_again):
    # nothing is merged into the one below the threshold - and "one" is merged into "both" still, which the user sees:
    # it does not come back, whether or not the scan reads it again (one merged by an earlier version, of which the
    # store does not know the key: test_decisions)
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    below = finding("below", 10, supersedes=["one"])
    assert told(ac, [one(), below] if read_again else [below]) == []
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.fields["Merged into"] == MERGED


def test_a_merged_alert_is_not_kept_in_an_alert_switched_off_since():
    # Bob's alert, merged into the campaign against Anna and Bob; the campaign is switched off for Anna ("Don't remind
    # me again" dismisses it). Read again, in a scan that would merge it into one nobody sees, Bob's alert comes back
    ac = AlertCenter(Store(":memory:"))

    def bob():
        return finding("one", 50, fields={"Account": BOB}, subjects=[BOB])

    ac.ingest("signin_threats", [bob()], now=NOW)
    ac.ingest("signin_threats", [finding("both", 60, fields={"Accounts": f"{ANNA}, {BOB}"}, subjects=[ANNA, BOB],
                                         supersedes=["one"])], now=NOW)
    assert by_key(ac)["one"].status == MUTED
    off = Quiet("distributed_attack", ANNA, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(days=1))
    ac.dismiss([by_key(ac)["both"].id])
    assert told(ac, [bob(), finding("below", 10, supersedes=["one"])], quiet=[off]) == ["one"]
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and "Merged into" not in alert.fields and MERGED_KEY_FIELD not in alert.fields


def test_a_merged_alert_whose_alert_is_judged_anew_below_the_threshold_comes_back_and_takes_in_what_it_replaces():
    ac = AlertCenter(Store(":memory:"))
    ac.mark_seen([merged(ac).id])                                  # "one" is merged into "both" ...
    ac.replace_assessment(finding("both", 10))                     # ... which, judged anew, is below the threshold
    assert by_key(ac)["both"].status == MUTED
    alert = by_key(ac)["one"]                                      # back as it would have shown, marked new
    assert alert.status == ACTIVE and not alert.seen and "Merged into" not in alert.fields
    told(ac, [one()])                                              # (read again as it was: it stays)
    assert by_key(ac)["one"].status == ACTIVE
    assert told(ac, [finding("x", 50), one(supersedes=["x"])]) == []   # a new alert it takes the place of: merged
    assert by_key(ac)["x"].status == MUTED and by_key(ac)["x"].fields[MERGED_KEY_FIELD] == "one"


def test_the_key_of_the_alert_it_was_merged_into_is_neither_shown_nor_copied():
    ac = AlertCenter(Store(":memory:"))
    alert = merged(ac)
    assert alert.fields[MERGED_KEY_FIELD] == "both"
    assert MERGED_KEY_FIELD not in dict(details.shown_fields(alert.fields))
    assert MERGED_KEY_FIELD not in details.alert_as_text(alert) and MERGED in details.alert_as_text(alert)
    ac.reactivate([alert.id])                                      # (and the one it came out of)
    alert = by_key(ac)["one"]
    assert came_out_of(alert) == ["both"] and OUT_OF_FIELD not in dict(details.shown_fields(alert.fields))
    assert OUT_OF_FIELD not in details.alert_as_text(alert)


@pytest.mark.parametrize("before, then", [((20, Severity.LOW), (30, Severity.LOW)),          # it reaches the threshold
                                          ((50, Severity.HIGH), (50, Severity.MEDIUM))])     # the threshold comes down
def test_an_alert_muted_below_the_threshold_and_never_merged_still_becomes_a_reminder_there(before, then):
    ac = AlertCenter(Store(":memory:"))
    assert told(ac, [one(before[0])], min_severity=before[1]) == []
    assert by_key(ac)["one"].status == MUTED and "Merged into" not in by_key(ac)["one"].fields
    assert told(ac, [one(then[0])], min_severity=then[1]) == ["one"]
    assert by_key(ac)["one"].status == ACTIVE


# ------------------------------------------------------------------------------ within one scan: the order does not matter
@pytest.mark.parametrize("status", [ACTIVE, SNOOZED])
@pytest.mark.parametrize("score", [50, 80])                        # read again as it was, and worse
@pytest.mark.parametrize("first", ["one", "both"])
def test_an_open_alert_a_scan_reports_and_merges_is_merged_and_not_announced(status, score, first):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one()], now=NOW)
    alert = by_key(ac)["one"]
    ac.mark_seen([alert.id])
    if status == SNOOZED:
        ac.snooze([alert.id], 60, now=NOW)
    found = [one(score), both()]
    assert told(ac, found if first == "one" else found[::-1]) == ["both"]
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.snooze_until is None and alert.fields["Merged into"] == MERGED
    assert alert.seen                                              # (not marked new either)


def test_findings_handed_over_one_at_a_time_are_merged_as_a_list_of_them_is():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one()], now=NOW)
    assert told(ac, (make() for make in (one, both))) == ["both"]    # (a plug-in may hand them over as a generator)
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.fields["Merged into"] == MERGED


def test_an_alert_judged_anew_merges_what_it_takes_the_place_of_now():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one(), finding("both", 55)], now=NOW)     # both open: neither takes the other's place
    ac.replace_assessment(both(60))                                         # a reassessment (after an update): it does
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.fields["Merged into"] == MERGED


def test_three_findings_two_of_which_take_the_place_of_the_same_alert_end_the_same_in_any_order():
    ends = set()
    for order in itertools.permutations(range(3)):
        ac = AlertCenter(Store(":memory:"))
        ac.ingest("signin_threats", [one()], now=NOW)
        found = [one(), both(), finding("all", 60, supersedes=["one"])]
        ends.add((tuple(sorted(told(ac, [found[i] for i in order]))), json.dumps(state(ac), sort_keys=True)))
    assert len(ends) == 1
    ((announced, end),) = ends
    assert announced == ("all", "both")
    status, _snooze, fields = json.loads(end)["one"]
    assert status == MUTED and json.loads(fields)["Merged into"] in ("distributed_attack (all)", MERGED)


@pytest.mark.parametrize("round_", [{"a": ["b"], "b": ["a"]},                     # two that take each other's place
                                    {"a": ["b"], "b": ["c"], "c": ["a"]}])         # and three, round
def test_of_findings_that_take_each_others_place_one_stays_whatever_the_order(round_):
    ends = set()
    for order in itertools.permutations(sorted(round_)):
        ac = AlertCenter(Store(":memory:"))
        announced = told(ac, [finding(k, 60, supersedes=round_[k]) for k in order])
        ends.add((tuple(announced), json.dumps(state(ac), sort_keys=True)))
    assert len(ends) == 1                                          # the same end in any order
    ((announced, end),) = ends
    statuses = {k: status for k, (status, _snooze, _fields) in json.loads(end).items()}
    assert announced == ("a",) and statuses == {k: ACTIVE if k == "a" else MUTED for k in round_}


def test_two_findings_of_one_new_key_in_a_scan_end_the_same_in_either_order():
    # a scan reports a new alert twice (Medium, then High - or High, then Medium) and an alert on screen takes its
    # place: the second finding is not "rated worse" than the alert the first one stored - it is merged either way
    ends = set()
    for scores in ((50, 80), (80, 50)):
        ac = AlertCenter(Store(":memory:"))
        told(ac, [finding("h", 60)])
        announced = told(ac, [finding("x", scores[0]), finding("x", scores[1]), finding("h", 60, supersedes=["x"])])
        x = by_key(ac)["x"]
        ends.add((tuple(announced), x.status, x.fields.get(MERGED_KEY_FIELD)))
    assert ends == {((), MUTED, "h")}, ends


# ------------------------------------------------------------------------------ a merged signal: not through a partner
def test_a_signal_merged_into_another_alert_is_not_brought_back_by_its_partners():
    ac = AlertCenter(Store(":memory:"))
    invite = finding("guest|g1", 65, rule="guest_invites", fields={"Invited by": ANNA}, signal="guest_invite",
                     title=f"Guest invited by {ANNA}: jane.doe1@example.net", subjects=[ANNA, "jane.doe1@example.net"],
                     days_ago=2)
    ac.ingest("directory_audit", [invite], now=NOW)

    def partner():
        return finding("session|anna", 60, rule="session_theft", fields={"User": ANNA})

    ac.ingest("signin_threats", [partner()], now=NOW)
    assert by_key(ac)["guest|g1"].status == ACTIVE                 # (an alert through its partner)
    # an alert takes its place - and is a partner of it, too: the scan that merges it does not bring it back
    assert told(ac, [finding("host", 75, supersedes=["guest|g1"])]) == ["host"]
    for _scan in range(2):                                         # its partners, reported again
        assert "guest|g1" not in told(ac, [partner(), finding("host", 75)])
        signal = by_key(ac)["guest|g1"]
        assert signal.status == MUTED and signal.fields["Merged into"] == "distributed_attack (host)"


def guest_invite(**kw):
    return finding("guest|g1", 65, rule="guest_invites", fields={"Invited by": ANNA}, signal="guest_invite",
                   title=f"Guest invited by {ANNA}: jane.doe1@example.net", subjects=[ANNA, "jane.doe1@example.net"],
                   days_ago=2, **kw)


def session_of_anna(**kw):
    return finding("session|anna", 60, rule="session_theft", fields={"User": ANNA}, **kw)


def test_an_alert_is_not_left_merged_into_a_signal_that_the_same_scan_turns_back_into_context():
    # the signal is an alert through its partner, and an alert is merged into it. A scan merges the partner into another
    # alert: the signal is context again - and what is merged into it comes back in that scan
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("directory_audit", [guest_invite()], now=NOW)
    told(ac, [session_of_anna()])
    told(ac, [bob(rule="distributed_attack", key="x")])
    assert by_key(ac)["guest|g1"].status == ACTIVE                       # (an alert through its partner)
    ac.ingest("directory_audit", [guest_invite(supersedes=["x"])], now=NOW)
    assert by_key(ac)["x"].fields.get(MERGED_KEY_FIELD) == "guest|g1"
    told(ac, [session_of_anna(), bob(70, key="camp", rule="distributed_attack", supersedes=["session|anna"])])
    told(ac, [finding("z", 50, rule="other", fields={"Account": "carol@contoso.com"}, subjects=["carol@contoso.com"])])
    alerts = by_key(ac)
    x, host = alerts["x"], alerts["guest|g1"]
    assert not (x.status == MUTED and x.fields.get(MERGED_KEY_FIELD) == "guest|g1" and host.status == MUTED), (
        x.status, host.status)


def test_the_same_scan_twice_does_not_merge_a_signal_the_first_run_brought_up():
    # the scan's partner of the signal takes its place: what the partner makes of the signal is part of the picture the
    # scan decides on - the same scan again changes nothing
    def scan():
        return [guest_invite(), session_of_anna(supersedes=["guest|g1"])]

    ac = AlertCenter(Store(":memory:"))
    told(ac, scan())
    first = {k: (a.status, a.fields.get(MERGED_KEY_FIELD)) for k, a in by_key(ac).items()}
    told(ac, scan())
    assert {k: (a.status, a.fields.get(MERGED_KEY_FIELD)) for k, a in by_key(ac).items()} == first, first


def invited_by(who, key="j", **kw):
    """A guest invited by ``who`` - a signal, Low on its own: an alert only where the inviter's alerts make it one."""
    return finding(key, 30, rule="guest_invites", fields={"Invited by": who}, subjects=[who], signal="guest_invite",
                   title=f"guest ({key})", days_ago=2 - 1 / 24, **kw)


def where(ac):
    """Each alert's status, and the key of the alert it is merged into (None for none)."""
    return {k: (a.status, a.fields.get(MERGED_KEY_FIELD)) for k, a in by_key(ac).items()}


def test_an_entry_for_the_rule_of_a_signal_does_not_take_out_what_is_merged_into_that_signal():
    # a switch-off entry never covers a signal (a scan never switches one off): what is merged into a correlated signal
    # stays there when an entry for the signal's rule is made
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(80, key="a", rule="session_theft", days_ago=2)], quiet=[])
    told(ac, [bob(key="x", rule="unfamiliar_signin", days_ago=2)], quiet=[])
    assert told(ac, [invited_by(BOB)], quiet=[]) == ["j"]                  # correlated with Bob's theft
    told(ac, [invited_by(BOB, supersedes=["x"])], quiet=[])                 # the invite takes x's place
    assert where(ac)["x"] == (MUTED, "j")
    entry = Quiet("guest_invites", BOB, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(minutes=1))
    carol = "carol@contoso.com"
    assert told(ac, [finding("z", 50, rule="other", fields={"Account": carol}, subjects=[carol])], quiet=[entry]) == ["z"]
    assert where(ac)["x"] == (MUTED, "j") and where(ac)["j"] == (ACTIVE, None)


@pytest.mark.parametrize("snoozed", [False, True])
def test_a_signal_that_takes_the_place_of_all_its_partners_takes_in_all_but_the_one_that_holds_it_up(snoozed):
    # Bob's invite is an alert through his two alerts p1 and p2 (in the reminders, or both snoozed), and is read again
    # naming both in its place: neither can go into it at first (each one's partner might go too); the scan's last
    # look - with the partners as the scan leaves them - merges one after another while a partner is left: p1 goes into
    # the invite, p2 stays and holds it up
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(60, key="p1", rule="session_theft", days_ago=2)], quiet=[])
    told(ac, [bob(55, key="p2", rule="unfamiliar_signin", days_ago=2)], quiet=[])
    assert told(ac, [invited_by(BOB)], quiet=[]) == ["j"]
    if snoozed:
        ac.snooze([by_key(ac)["p1"].id, by_key(ac)["p2"].id], 60, now=NOW)
    assert told(ac, [invited_by(BOB, supersedes=["p1", "p2"])], quiet=[]) == []
    alerts = by_key(ac)
    assert alerts["j"].status == ACTIVE and where(ac)["p1"] == (MUTED, "j")
    assert alerts["p2"].status == (SNOOZED if snoozed else ACTIVE) and "Merged into" not in alerts["p2"].fields


def test_the_last_look_is_taken_also_when_a_signal_was_brought_up_in_the_same_scan():
    # the scan brings Anna's invite up (by her new alert) and reads Bob's invite again naming its two partners in its
    # place: what the re-read invite takes the place of is merged in the scan's last look all the same
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(60, key="p1", rule="session_theft", days_ago=2)], quiet=[])
    told(ac, [bob(55, key="p2", rule="unfamiliar_signin", days_ago=2)], quiet=[])
    assert told(ac, [invited_by(BOB)], quiet=[]) == ["j"]
    assert told(ac, [invited_by(ANNA, key="k")], quiet=[]) == []          # context: Anna has no alert yet
    popped = told(ac, [invited_by(BOB, supersedes=["p1", "p2"]),
                       finding("a1", 60, rule="session_theft", days_ago=1)], quiet=[])
    assert "k" in popped                                                   # brought up by a1, in this scan
    assert where(ac)["p1"] == (MUTED, "j") and where(ac)["p2"] == (ACTIVE, None) and where(ac)["k"] == (ACTIVE, None)


def test_in_the_last_look_an_alert_that_stays_still_holds_up_the_signal_it_is_a_partner_of():
    # Bob's invite is an alert through his two alerts a and b. The scan names a in the place of Carol's alert the user
    # dismissed - a stays: an open alert does not leave for a dismissed one - and b in the invite's place: b cannot go
    # at first (a might go too); the last look sees a stay - it holds the invite up, b goes into it
    carol = "carol@contoso.com"
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(60, key="a", rule="session_theft", days_ago=2)], quiet=[])
    told(ac, [bob(55, key="b", rule="unfamiliar_signin", days_ago=2)], quiet=[])
    assert told(ac, [invited_by(BOB)], quiet=[]) == ["j"]
    told(ac, [finding("h", 60, rule="other", fields={"Account": carol}, subjects=[carol])], quiet=[])
    ac.dismiss([by_key(ac)["h"].id])
    told(ac, [finding("h", 60, rule="other", fields={"Account": carol}, subjects=[carol], supersedes=["a"]),
              invited_by(BOB, supersedes=["b"])], quiet=[])
    assert where(ac)["a"] == (ACTIVE, None) and "Merged into" not in by_key(ac)["a"].fields
    assert where(ac)["b"] == (MUTED, "j") and where(ac)["j"] == (ACTIVE, None) and where(ac)["h"] == (DISMISSED, None)


def test_a_correlated_signal_that_comes_out_of_a_merge_is_brought_up_again_by_its_partners():
    # the invite, an alert through Bob's session theft, is merged into another alert of Bob's - which the user then
    # switches off: the invite comes out of it as context, with the rating and the lines it had, and its partner brings
    # it up again (announced)
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(80, key="p", rule="session_theft", days_ago=2)], quiet=[])
    assert told(ac, [invited_by(BOB)], quiet=[]) == ["j"]                  # correlated with Bob's theft
    told(ac, [bob(60, key="h", rule="other_rule", supersedes=["j"])], quiet=[])
    assert where(ac)["j"] == (MUTED, "h")
    entry = Quiet("other_rule", BOB, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(minutes=1))
    carol = "carol@contoso.com"
    announced = told(ac, [finding("z", 50, rule="other", fields={"Account": carol}, subjects=[carol])], quiet=[entry])
    j = by_key(ac)["j"]
    assert j.status == ACTIVE and "Merged into" not in j.fields and "j" in announced


# ------------------------------------------------------------------------------ the rounds of a scan: six at most
def line_of_signals(n):
    """Signals one after another: j<i> (Anna<i>'s invite) is an alert through p<i> and holds q<i> (about Bob<i>); k<i>
    (Bob<i>'s invite) is context while q<i> is merged. ``n`` links, and the alerts of one more. Returns the store, and
    a scan that names p1 in the place of a new alert of Carol's and each p<i + 1> in the place of k<i>: each link it
    settles lets go of the next."""
    ac = AlertCenter(Store(":memory:"))
    anna, bob_ = (lambda i: f"anna{i}@contoso.com"), (lambda i: f"bob{i}@contoso.com")
    for i in range(1, n + 2):
        told(ac, [finding(f"p{i}", 60, rule="session_theft", fields={"Account": anna(i)}, subjects=[anna(i)],
                          days_ago=2)])
        told(ac, [invited_by(anna(i), key=f"j{i}")])
    for i in range(1, n + 1):
        told(ac, [invited_by(bob_(i), key=f"k{i}")])
        told(ac, [finding(f"q{i}", 55, rule="unfamiliar_signin", fields={"Account": bob_(i)}, subjects=[bob_(i)],
                          days_ago=2)])
        told(ac, [invited_by(anna(i), key=f"j{i}", supersedes=[f"q{i}"])])
    carol = "carol@contoso.com"
    scan = [finding("h0", 60, rule="other", fields={"Account": carol}, subjects=[carol], supersedes=["p1"])]
    scan += [invited_by(bob_(i), key=f"k{i}", supersedes=[f"p{i + 1}"]) for i in range(1, n + 1)]
    return ac, scan


def test_a_line_of_signals_longer_than_a_scan_settles_is_left_with_nothing_in_an_alert_nobody_sees():
    # a scan correlates and settles six rounds at most: three links of the line take them all. The fourth is left as
    # the sixth round leaves it - j4's partner went into k3, j4 is not correlated again in this scan: it stays an alert,
    # q4 in it. The next start correlates every signal: j4 turns into context, q4 comes back (announced) and brings k4
    # up; the next scan goes on with the line
    ac, scan = line_of_signals(4)
    assert all(where(ac)[f"q{i}"] == (MUTED, f"j{i}") and where(ac)[f"k{i}"] == (MUTED, None) for i in range(1, 5))
    assert told(ac, scan, quiet=[]) == ["h0", "q1", "k1", "q2", "k2", "q3", "k3"]
    now = where(ac)
    assert [now[f"p{i}"] for i in range(1, 5)] == [(MUTED, "h0"), (MUTED, "k1"), (MUTED, "k2"), (MUTED, "k3")]
    assert all(now[f"j{i}"] == (MUTED, None) and now[f"q{i}"] == (ACTIVE, None) and now[f"k{i}"] == (ACTIVE, None)
               for i in range(1, 4))
    assert (now["j4"], now["q4"], now["k4"], now["p5"], now["j5"]) == (
        (ACTIVE, None), (MUTED, "j4"), (MUTED, None), (ACTIVE, None), (ACTIVE, None))
    assert not [k for k, (_status, into) in now.items() if into and now[into][0] == MUTED]
    back = []
    ac.correlate_all(Severity.LOW, [], back=back)                  # the next start
    assert sorted(a.key for a in back) == ["k4", "q4"]
    now = where(ac)
    assert (now["j4"], now["q4"], now["k4"]) == ((MUTED, None), (ACTIVE, None), (ACTIVE, None))
    assert told(ac, scan, quiet=[]) == []                          # the next scan: p5 goes into k4, j5 is context
    now = where(ac)
    assert (now["p5"], now["j5"]) == ((MUTED, "k4"), (MUTED, None))


# ------------------------------------------------------------------------------ followed to its end
def test_an_alert_is_merged_into_where_what_takes_its_place_ends_up():
    # "mid" (below Low) takes its place, and "top" takes mid's: it is in "top" - not in "mid", which nobody sees
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one()], now=NOW)
    assert told(ac, [finding("mid", 10, supersedes=["one"]), finding("top", 60, supersedes=["mid"])]) == ["top"]
    alerts = by_key(ac)
    assert alerts["one"].status == MUTED and alerts["one"].fields[MERGED_KEY_FIELD] == "top"
    assert alerts["one"].fields["Merged into"] == "distributed_attack (top)"
    assert alerts["mid"].status == MUTED and "Merged into" not in alerts["mid"].fields


@pytest.mark.parametrize("new", ["a", "k"])                       # (named before or after the others: the same end)
def test_an_open_alert_does_not_end_in_one_the_user_dismissed_through_a_new_one(new):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding("j", 50), finding("h", 60)], now=NOW)
    ac.dismiss([by_key(ac)["h"].id])
    # the new one takes j's place, the dismissed "h" takes the new one's, "w" (below Low) takes h's: it ends in "w"
    told(ac, [finding(new, 60, supersedes=["j"]), finding("h", 60, supersedes=[new]), finding("w", 10, supersedes=["h"])])
    alerts = by_key(ac)
    assert alerts["j"].status == ACTIVE and alerts[new].status == ACTIVE and alerts["h"].status == DISMISSED


def in_a_row(store, n, score=50, account=ANNA, rule="distributed_attack", end=None):
    """k0000 merged into k0001 merged into ... - the last one shown, or merged into ``end`` (a rule whose alert takes
    the place of its last one, scan after scan, makes such a chain; one rated down since it was merged stays in it)."""
    when, title = NOW.isoformat(), {end: f"distributed_attack ({end})"}
    keys = [f"k{i:04d}" for i in range(n)] + ([end] if end else [])
    store.execute_many(
        "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, evidence, first_seen, last_seen, status,"
        " score, factors, subjects, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(key, "signin_threats", rule, int(finding(key, score).severity), f"{rule} ({key})",
          json.dumps({"Account": account, **({"Merged into": title.get(into, f"{rule} ({into})"), MERGED_KEY_FIELD: into}
                                             if into else {})}),
          "[]", when, when, MUTED if into else ACTIVE, score, json.dumps([[score, f"rated {score}"]]),
          json.dumps([account]), when) for key, into in zip(keys[:n], [*keys[1:], None])])


def test_a_long_chain_of_merges_read_again_changes_nothing():
    # followed to its end without recursion - and in time linear in its length
    took = []
    for n in (1100, 4400):
        ac = AlertCenter(Store(":memory:"))
        in_a_row(ac._store, n)
        began = time.perf_counter()
        assert told(ac, [finding("k0000", 50)]) == []                      # read again as it was: nothing changes
        took.append(time.perf_counter() - began)
        row = ac._store.query_one("SELECT status, fields FROM alerts WHERE key='k0000'")
        assert row["status"] == MUTED and json.loads(row["fields"])[MERGED_KEY_FIELD] == "k0001"
    assert took[1] < 12 * took[0] + 0.05, took                              # (four times as long a chain: not 16 times)


def test_a_long_chain_of_merges_below_the_level_comes_out_in_one_scan():
    # 400 alerts below Low about Bob, each merged into the next, the last in the campaign - switched off since: all of
    # them come out (kept: below the level) in the scan that is handed the entry
    ac = AlertCenter(Store(":memory:"))
    told(ac, [anna_and_bob()])
    in_a_row(ac._store, 400, score=10, account=BOB, rule="password_spray", end="both")
    ac.dismiss([by_key(ac)["both"].id])
    assert told(ac, [finding("z", 50, rule="other")], quiet=[for_anna()]) == ["z"]
    alerts = by_key(ac)
    assert all(a.status == MUTED and "Merged into" not in a.fields for k, a in alerts.items() if k.startswith("k"))


def stored_as(store, rows):
    """Alerts about Bob as the store keeps them: (key, score, the key of the alert it is merged into or None, status)."""
    when = NOW.isoformat()
    store.execute_many(
        "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, evidence, first_seen, last_seen, status,"
        " score, factors, subjects, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(key, "signin_threats", "password_spray", int(finding(key, score).severity), f"password_spray ({key})",
          json.dumps({"Account": BOB, **({"Merged into": f"password_spray ({into})", MERGED_KEY_FIELD: into}
                                         if into else {})}),
          "[]", when, when, status, score, json.dumps([[score, f"rated {score}"]]), json.dumps([BOB]), when)
         for key, score, into, status in rows])


def test_what_is_merged_into_a_line_of_alerts_below_the_level_comes_out_in_time_linear_in_its_length():
    # a line of alerts below the level, each merged into the next, the last in the campaign - switched off since -, and
    # into each of them an alert that would show itself: all of those come back in one scan, each found once (an alert
    # that shows itself does not make the scan walk the line up again)
    def took(n):
        ac = AlertCenter(Store(":memory:"))
        told(ac, [anna_and_bob()])
        rows = []
        for i in range(n):
            rows.append((f"c{i:05d}", 10, f"c{i + 1:05d}" if i + 1 < n else "both", MUTED))   # Info: would not show
            rows.append((f"s{i:05d}", 50, f"c{i:05d}", MUTED))                             # Medium: would show
        stored_as(ac._store, rows)
        ac.dismiss([by_key(ac)["both"].id])
        entry = Quiet("distributed_attack", BOB, NOW + timedelta(days=30), int(Severity.HIGH), NOW)
        began = time.perf_counter()
        assert len(told(ac, [finding("z", 50, rule="other")], quiet=[entry])) == n + 1
        return time.perf_counter() - began

    small, large = min(took(500) for _ in range(2)), took(2000)
    assert large < 8 * small + 0.1, (small, large)                # (four times as long: about four times the time)


# ------------------------------------------------------------------------------ in the reminders: not out of sight
@pytest.mark.parametrize("host", [DISMISSED, SNOOZED])
@pytest.mark.parametrize("status", [ACTIVE, SNOOZED])
def test_an_alert_in_the_reminders_or_snoozed_never_leaves_for_one_out_of_sight(status, host):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one(), finding("host", 60)], now=NOW)
    alerts = by_key(ac)
    for key, wanted in (("one", status), ("host", host)):
        if wanted == SNOOZED:
            ac.snooze([alerts[key].id], 60, now=NOW)               # "remind me in an hour"
        elif wanted == DISMISSED:
            ac.dismiss([alerts[key].id])
    for _scan in range(3):
        assert told(ac, [one(), finding("host", 60, supersedes=["one"])]) == []
        assert by_key(ac)["one"].status == status and "Merged into" not in by_key(ac)["one"].fields
    ac.wake_due_snoozes(NOW + timedelta(hours=2))
    assert by_key(ac)["one"].status == ACTIVE


# ------------------------------------------------------------------------------ while the one it is in is shown
def bob(score=50, key="one", **kw):
    return finding(key, score, fields={"Account": BOB}, subjects=[BOB], **kw)


def anna_and_bob(score=60, **kw):
    return finding("both", score, fields={"Accounts": f"{ANNA}, {BOB}"}, subjects=[ANNA, BOB], **kw)


def for_anna(level=Severity.HIGH, since=None):
    """The campaign's rule switched off for Anna, up to ``level`` (the level of the alert the entry was made from)."""
    return Quiet("distributed_attack", ANNA, NOW + timedelta(days=30), int(level), since or NOW - timedelta(days=1))


def open_again(ac, key):
    """The alert open again while the entry covers it, as the release before put an alert back (Alert history >
    Reactivate) - or as an alert is that was open when the entry was made from another one. (One this version puts back
    while an entry covers it is shown for good - no entry made before covers it: tests/test_quiet.py.)"""
    ac._store.execute("UPDATE alerts SET status=?, dismissed_at=NULL WHERE key=?", (ACTIVE, key))


def switched_off_for_anna():
    """Bob's alert, merged into the campaign against Anna and Bob - which the user switched off for Anna ("Don't remind
    me again" dismisses it). Returns the store and the switch-off entry."""
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [bob()], now=NOW)
    ac.ingest("signin_threats", [anna_and_bob(supersedes=["one"])], now=NOW)
    assert by_key(ac)["one"].status == MUTED
    ac.dismiss([by_key(ac)["both"].id])
    return ac, for_anna()


@pytest.mark.parametrize("scan", [[anna_and_bob], [lambda: anna_and_bob(supersedes=["one"])],
                                  [bob, lambda: anna_and_bob(supersedes=["one"])], [lambda: finding("other", 50)]],
                         ids=["campaign", "campaign naming it", "it and the campaign", "something else"])
def test_an_alert_merged_into_one_switched_off_since_comes_back_whether_or_not_a_scan_reads_it(scan):
    ac, off = switched_off_for_anna()
    assert "one" in told(ac, [make() for make in scan], quiet=[off])
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and not alert.seen and "Merged into" not in alert.fields
    assert MERGED_KEY_FIELD not in alert.fields and by_key(ac)["both"].status == DISMISSED
    assert "one" not in told(ac, [make() for make in scan], quiet=[off])   # (once)


@pytest.mark.parametrize("mine, host", [("a", "z"), ("z", "a")], ids=["merged-key-first", "host-key-first"])
def test_an_alert_that_takes_the_place_of_the_one_it_is_in_switched_off_since_comes_back_whatever_the_keys(mine, host):
    # Anna's alert is merged into Bob's. After the update the user switches the rule off for Bob (an entry made from
    # another alert of the rule: Bob's stays open). The next scan names Anna's alert in the place of Bob's: Bob's goes
    # into Anna's, and Anna's comes out of it - announced; neither is left merged into the other
    ac = AlertCenter(Store(":memory:"))
    told(ac, [finding(mine, 55, rule="password_spray"),
              finding(host, 60, fields={"Account": BOB}, subjects=[BOB], supersedes=[mine])])
    assert by_key(ac)[mine].fields[MERGED_KEY_FIELD] == host
    entry = Quiet("distributed_attack", BOB, NOW + timedelta(days=30), int(Severity.HIGH),
                  datetime.now(timezone.utc) + timedelta(seconds=5))                # made after the update
    found = [finding(mine, 55, rule="password_spray", supersedes=[host])]
    assert told(ac, found, quiet=[entry]) == [mine]
    alerts = by_key(ac)
    assert alerts[mine].status == ACTIVE and "Merged into" not in alerts[mine].fields
    assert alerts[host].status == MUTED and alerts[host].fields[MERGED_KEY_FIELD] == mine
    assert told(ac, found, quiet=[entry]) == [] and by_key(ac)[mine].status == ACTIVE      # (the same scan again)


def test_a_switch_off_entry_is_looked_at_once_and_what_a_later_scan_reads_by_that_scan():
    # (the look-up is bounded: what is merged into an alert is looked for when a scan reads or names that alert, and for
    # the alerts a switch-off entry covers the first time a scan is handed the entry - not every alert at every scan)
    ac, off = switched_off_for_anna()
    told(ac, [finding("other", 50)])                                # (a delivery without the entries: nothing)
    assert by_key(ac)["one"].status == MUTED
    told(ac, [finding("other", 50)], quiet=[off])
    assert by_key(ac)["one"].status == ACTIVE
    open_again(ac, "both")                                          # merged into it again by a delivery without the
    ac.ingest("signin_threats", [anna_and_bob(supersedes=["one"])], now=NOW)    # entries
    ac.dismiss([by_key(ac)["both"].id])
    assert by_key(ac)["one"].status == MUTED
    told(ac, [finding("other", 50)], quiet=[off])                   # the entry was looked at: nothing reads the campaign
    assert by_key(ac)["one"].status == MUTED
    told(ac, [anna_and_bob()], quiet=[off])                         # a scan reads it: what is merged into it is looked at
    assert by_key(ac)["one"].status == ACTIVE


def test_an_entry_removed_and_put_back_is_looked_at_again():
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(), anna_and_bob()])
    told(ac, [finding("z", 50)], quiet=[for_anna()])               # looked at
    told(ac, [finding("z", 50)], quiet=[])                         # removed (the only one)
    told(ac, [anna_and_bob(supersedes=["one"])], quiet=[])         # not switched off now: Bob's alert is merged into it
    ac.dismiss([by_key(ac)["both"].id])
    told(ac, [finding("z", 50)], quiet=[for_anna()])               # put back as it was
    assert by_key(ac)["one"].status == ACTIVE


@pytest.mark.parametrize("how", ["start", "judged anew", "scan"])
def test_an_entry_counts_as_looked_at_only_with_what_it_brings_back_also_where_that_fails_partway(how, monkeypatch):
    # Bob's alert is in the campaign the user switched off for Anna. Where the entry is first looked at - at start
    # (correlate_all), judged anew after an update (replace_assessment), a scan outside a delivery (the run of the rules
    # after an update stores a new alert so) - and settling what it brings back fails partway (a full disk for a
    # moment: RADAR logs it and goes on), none of it is written: the next start looks at the entry again, Bob's alert
    # comes back
    ac, off = switched_off_for_anna()
    told(ac, [finding("x", 50, rule="other")], quiet=[])            # a scan: no entries yet
    assert by_key(ac)["one"].status == MUTED

    def disk_full(self, *args, **kw):
        raise OSError("database or disk is full")

    with monkeypatch.context() as m:
        m.setattr(AlertCenter, "_settle_all", disk_full)
        with pytest.raises(OSError):
            if how == "start":
                ac.correlate_all(Severity.LOW, [off])
            elif how == "judged anew":
                ac.replace_assessment(finding("x", 50, rule="other"), Severity.LOW, quiet=[off])
            else:
                told(ac, [finding("y", 50, rule="other")], quiet=[off])
    assert "y" not in by_key(ac) and by_key(ac)["one"].status == MUTED
    ac = AlertCenter(ac._store)                                     # the next start ...
    ac.correlate_all(Severity.LOW, [off])
    told(ac, [finding("y", 50, rule="other")], quiet=[off])         # ... and scan
    assert by_key(ac)["one"].status == ACTIVE


@pytest.mark.parametrize("kept", [{"entries": []}, "seen", 3], ids=["object", "text", "number"])
def test_a_scan_does_not_fail_on_the_entries_the_store_kept_in_another_shape(kept):
    # (written by an intermediate build, or edited): counted as none kept - each entry handed is looked at, as by the
    # first scan it is handed to
    ac, off = switched_off_for_anna()
    told(ac, [finding("other", 50)], quiet=[off])                   # looked at
    open_again(ac, "both")                                          # merged into it again by a delivery without the
    ac.ingest("signin_threats", [anna_and_bob(supersedes=["one"])], now=NOW)    # entries
    ac.dismiss([by_key(ac)["both"].id])
    ac._store.kv_set("core", SWITCHED_OFF_SEEN, kept)
    entry = Quiet("password_spray", BOB, NOW + timedelta(days=30), int(Severity.MEDIUM), NOW - timedelta(days=1))
    assert told(ac, [finding("z", 50, fields={"Account": "carl@contoso.com"}, subjects=["carl@contoso.com"])],
                quiet=[entry, off]) == ["z", "one"]
    assert ac._store.kv_get("core", SWITCHED_OFF_SEEN) == [entry.to_dict(), off.to_dict()]


@pytest.mark.parametrize("kept", [{"entries": []}, "seen", 3, ["a", 3, {}], "2026-12-01T10:00:00", "not JSON"],
                         ids=["object", "text", "number", "odd-list", "time-without-zone", "no-json"])
@pytest.mark.parametrize("name", [SWITCHED_OFF_SEEN, HIDDEN_AT_UPDATE, HIDDEN_AT_UPDATE_PENDING, SWITCHED_OFF_UPDATED,
                                  MERGED_HOSTS_KNOWN, MUTED_AT_UPDATE, TIES_SINCE, TOLD_SINCE, SCORES_TO_FIT])
def test_what_the_store_keeps_of_its_own_in_another_shape_ends_neither_a_start_nor_a_scan(name, kept):
    # every value of its own the alert store reads: one of another shape counts as none (a time without its zone too)
    store = Store(":memory:")
    AlertCenter(store)                                              # (its one-time step done: the values are its own)
    if kept == "not JSON":
        store.execute("INSERT OR REPLACE INTO kv(namespace, key, value) VALUES('core', ?, ?)", (name, "{not json"))
    else:
        store.kv_set("core", name, kept)
    ac = AlertCenter(store)
    attacker = [ProofKey("attacker", "203.0.113.7", NOW - timedelta(days=2), False, "sign-in")]
    began = NOW - timedelta(days=2)
    rows = [{"Sign-in ID": f"s{h}", "Time": "", "User": ANNA, "Result": "Success",
             "_created": (began + timedelta(hours=h)).isoformat()} for h in (1, 10)]
    revoked = Finding(key="revoked|anna", rule_id="session_revocations", severity=Severity.INFO, score=0,
                      title="Sessions revoked", signal="sessions_revoked", subjects=[ANNA],
                      fields={"User": ANNA, "Initiated by": "admin@contoso.com"}, occurred_at=began + timedelta(hours=5))
    off = for_anna(Severity.MEDIUM)
    told(ac, [bob(keys=attacker), anna_and_bob(supersedes=["one"])], quiet=[off])
    ac.ingest("directory_audit", [revoked], now=NOW, quiet=[off])
    told(ac, [finding("theft", 60, rule="session_theft", fields={"User": ANNA}, days_ago=2, evidence=rows,
                      keys=[replace(attacker[0], at=began + timedelta(hours=10))])], quiet=[off])
    ac.replace_assessment(bob(40), quiet=[off])
    ac.correlate_all(quiet=[off])
    ac.purge(1, now=NOW + timedelta(days=40))
    carl = "carl@contoso.com"
    assert told(AlertCenter(store), [finding("z", 50, fields={"Account": carl}, subjects=[carl])], quiet=[off]) == ["z"]


def test_whether_the_alert_it_is_in_is_switched_off_follows_that_alert_not_each_reading_of_it():
    # the campaign is High; the entry was made from a Medium alert of its rule: it does not cover the campaign - also
    # not in a scan that reads the campaign at Medium (it stays High)
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [bob()], now=NOW)
    ac.ingest("signin_threats", [anna_and_bob(80, supersedes=["one"])], now=NOW)
    off = for_anna(Severity.MEDIUM)
    announced = [told(ac, [anna_and_bob(score, supersedes=["one"])], quiet=[off]) for score in (50, 80, 50, 80)]
    assert announced == [[]] * 4 and by_key(ac)["one"].status == MUTED
    assert by_key(ac)["both"].status == ACTIVE and by_key(ac)["both"].severity == Severity.HIGH


ATTACKER = "203.0.113.7"


def attacked(key, score, rule, who, days, **kw):
    """A finding that saw the same known attacker address as the others (its proof then): the later follows on from the
    earlier (radar.ties)."""
    return finding(key, score, rule=rule, fields={"Account": who}, subjects=[who], days_ago=days,
                   keys=[ProofKey("attacker", ATTACKER, NOW - timedelta(days=days), False, "sign-in")], **kw)


def up_to_medium():
    """"Don't remind me again" for the spray and Anna, made from a Medium alert of its rule (it covers up to Medium),
    after the update."""
    return Quiet("password_spray", ANNA, NOW + timedelta(days=30), int(Severity.MEDIUM),
                 datetime.now(timezone.utc) + timedelta(seconds=2))


def test_an_alert_a_tie_raised_above_what_an_entry_covers_keeps_what_is_merged_into_it():
    # c is merged into e. e's rule rates it Medium; its tie to Bob's earlier session theft raises it to High. An entry
    # up to Medium is judged at the level e shows with its ties wherever it is judged - in the scan that reads e, and
    # when what is merged into e is looked at: e stays on screen (no note), and c stays in it, not announced
    ac = AlertCenter(Store(":memory:"))
    told(ac, [attacked("b", 60, "session_theft", BOB, 3)], quiet=[])
    told(ac, [finding("c", 50, days_ago=2)], quiet=[])
    told(ac, [attacked("e", 55, "password_spray", ANNA, 2, supersedes=["c"])], quiet=[])
    e = by_key(ac)["e"]
    assert (e.status, e.severity, e.base_severity) == (ACTIVE, Severity.HIGH, Severity.MEDIUM)
    assert by_key(ac)["c"].fields.get(MERGED_KEY_FIELD) == "e"
    ac.mark_seen([a.id for a in by_key(ac).values()])
    announced = told(ac, [finding("z", 50, rule="other", fields={"Account": BOB}, subjects=[BOB])], quiet=[up_to_medium()])
    after = by_key(ac)
    assert after["e"].status == ACTIVE and after["e"].severity == Severity.HIGH and "c" not in announced
    assert after["c"].status == MUTED and after["c"].fields.get(MERGED_KEY_FIELD) == "e"


def test_an_alert_a_tie_raised_above_what_an_entry_covers_takes_in_what_it_takes_the_place_of():
    # the same the other way: e is read (and announced: not switched off at High) and takes c's place - c goes into it
    ac = AlertCenter(Store(":memory:"))
    told(ac, [attacked("b", 60, "session_theft", BOB, 3)], quiet=[])
    told(ac, [finding("c", 50, days_ago=2)], quiet=[])
    announced = told(ac, [attacked("e", 55, "password_spray", ANNA, 2, supersedes=["c"])], quiet=[up_to_medium()])
    assert announced == ["e"] and by_key(ac)["e"].severity == Severity.HIGH
    assert by_key(ac)["c"].fields.get(MERGED_KEY_FIELD) == "e"


def test_what_is_merged_into_an_answered_alert_comes_back_when_the_user_switches_that_alert_off_from_its_card():
    # Carl's alert is merged into Anna's spray, which a response lowered to Low. The user clicks "Don't remind again" on
    # the spray: its rule is switched off for Anna up to the level the store judges it at (Medium, its rule's - not the
    # Low the card shows), the spray is dismissed. An alert never stays in one switched off (_settle): the next scan,
    # handed the entry, brings Carl's alert back - as it does for a spray no response lowered (switched_off_for_anna).
    # (Made at the level shown and judged at its rule's, the entry did not switch off the alert it was made from: Carl's
    # alert stayed merged into it, out of sight.)
    import test_ties_store as ts

    carl = "carl@contoso.com"
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [ts.finding("c", "brute_force", 50, 50, user=carl)], now=ts.NOW, quiet=[])
    ac.ingest("signin_threats", [ts.finding("e", "password_spray", 45, 48, supersedes=["c"])], now=ts.NOW, quiet=[])
    ac.ingest("directory_audit", [ts.disabled()], now=ts.NOW, quiet=[])
    e = by_key(ac)["e"]
    assert (e.severity, e.base_severity, by_key(ac)["c"].fields.get(MERGED_KEY_FIELD)) == (Severity.LOW, Severity.MEDIUM, "e")
    cfg = ts.Settings()
    quiet_rules.add(cfg, e, ANNA, 30, now=ts.NOW - timedelta(minutes=5))
    ac.dismiss_shown([e])
    announced = told(ac, [ts.finding("z", "other", 50, 1, user=ts.BEN)], now=ts.NOW, quiet=quiet_rules.active(cfg, ts.NOW))
    c = by_key(ac)["c"]
    assert c.status == ACTIVE and "c" in announced, (c.status, c.fields.get(MERGED_KEY_FIELD))


def test_an_alert_merged_into_one_that_is_gone_is_not_shown_through_it():
    # (whatever left it so: an alert merged into one the history no longer holds, through one merged into such an
    #  alert, or merged round to itself, is shown through none of them - the way along the merges ends there)
    ac = AlertCenter(Store(":memory:"))
    told(ac, [finding(k, 60) for k in ("a", "b", "c", "d")])
    for key, into in (("a", "gone"), ("b", "a"), ("c", "d"), ("d", "c")):
        alert = by_key(ac)[key]
        ac._store.execute("UPDATE alerts SET status=?, fields=? WHERE id=?",
                          (MUTED, json.dumps({**alert.fields, "Merged into": f"distributed_attack ({into})",
                                              MERGED_KEY_FIELD: into}), alert.id))
    assert not ac._shown_as_stored("a", [], NOW)                    # in one that is gone
    assert not ac._shown_as_stored("b", [], NOW)                    # in one that is in one that is gone
    assert not ac._shown_as_stored("c", [], NOW)                    # round to itself


def test_the_same_scan_twice_changes_nothing_the_second_time():
    # Bob's alert comes back (the campaign it is in is switched off since) in the scan that names it in the place of a
    # new one: the new one is merged into it in that scan, not in the next
    ac, off = switched_off_for_anna()

    def scan():
        return [bob(supersedes=["x"]), bob(key="x")]

    assert told(ac, scan(), quiet=[off]) == ["one"]
    first = state(ac)
    assert by_key(ac)["x"].status == MUTED and by_key(ac)["x"].fields[MERGED_KEY_FIELD] == "one"
    assert told(ac, scan(), quiet=[off]) == [] and state(ac) == first


def test_the_same_scan_twice_changes_nothing_when_a_response_on_record_did_not_end_an_alert_another_takes_the_place_of():
    # sessions revoked at 05:00 are on record; the scan reads a sign-in at 10:00 for the dismissed session alert (the
    # revocation did not end it: worse) and a campaign that takes its place. What the response makes of it is part of
    # what the scan decides on: the second run of the same scan changes nothing
    began = NOW - timedelta(days=2)

    def signin(sid, hours):
        return {"Sign-in ID": sid, "Time": "", "User": ANNA, "Result": "Success",
                "_created": (began + timedelta(hours=hours)).isoformat()}

    def theft(*rows):
        return finding("theft", 60, rule="session_theft", fields={"User": ANNA}, days_ago=2, evidence=list(rows))

    def camp(**kw):
        return finding("camp", 70, fields={"Accounts": ANNA}, **kw)

    revoked = Finding(key="revoked|anna", rule_id="session_revocations", severity=Severity.INFO, score=0,
                      title="Sessions revoked", signal="sessions_revoked", subjects=[ANNA],
                      fields={"User": ANNA, "Initiated by": "admin@contoso.com"}, occurred_at=began + timedelta(hours=5))
    ac = AlertCenter(Store(":memory:"))
    told(ac, [theft(signin("x1", 1)), camp()])
    ac.dismiss([by_key(ac)["theft"].id])
    ac.ingest("directory_audit", [revoked], now=NOW, quiet=[])
    scan = lambda: [theft(signin("x1", 1), signin("x2", 10)), camp(supersedes=["theft"])]  # noqa: E731
    told(ac, scan(), quiet=[])
    first = state(ac)
    assert told(ac, scan(), quiet=[]) == [] and state(ac) == first


def test_an_alert_others_are_merged_into_stays_in_the_history_as_long_as_they_do():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    ac.dismiss([by_key(ac)["both"].id])
    long_ago = (NOW - timedelta(days=200)).isoformat()
    ac._store.execute("UPDATE alerts SET last_seen=? WHERE key='both'", (long_ago,))
    assert ac.purge(90, now=NOW) == 0 and "both" in by_key(ac)
    assert told(ac, [one()]) == [] and by_key(ac)["one"].status == MUTED   # (still in it)
    ac._store.execute("UPDATE alerts SET last_seen=? WHERE key='one'", (long_ago,))
    assert ac.purge(90, now=NOW) == 2 and by_key(ac) == {}                  # together, when it goes


def test_what_is_merged_into_one_merged_into_another_comes_back_when_neither_is_shown():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding("m", 50, rule="password_spray", fields={"Account": BOB}, subjects=[BOB])], now=NOW)
    ac.ingest("signin_threats", [bob(55)], now=NOW)
    ac.ingest("signin_threats", [finding("one", 55, fields={"Account": BOB}, subjects=[BOB], supersedes=["m"])], now=NOW)
    assert told(ac, [anna_and_bob(supersedes=["one"])]) == ["both"]
    alerts = by_key(ac)
    assert alerts["m"].fields[MERGED_KEY_FIELD] == "one" and alerts["one"].fields[MERGED_KEY_FIELD] == "both"
    ac.dismiss([alerts["both"].id])
    # switched off for Bob: the campaign and Bob's own attack alert ("one") - not his password spray ("m")
    off = Quiet("distributed_attack", BOB, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(days=1))
    assert told(ac, [anna_and_bob()], quiet=[off]) == ["m"]
    alerts = by_key(ac)
    assert alerts["m"].status == ACTIVE and "Merged into" not in alerts["m"].fields
    assert alerts["one"].status == MUTED and "Merged into" not in alerts["one"].fields   # (kept: switched off itself)


@pytest.mark.parametrize("read_again", [False, True])               # (decided with "h" back in view, also when read)
def test_what_is_merged_into_one_merged_into_another_stays_while_that_one_comes_back(read_again):
    def m():
        return finding("m", 50, rule="password_spray", fields={"Account": BOB}, subjects=[BOB])

    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [m()], now=NOW)
    ac.ingest("signin_threats", [finding("h", 55, rule="password_spray", fields={"Account": BOB}, subjects=[BOB],
                                         supersedes=["m"])], now=NOW)
    ac.ingest("signin_threats", [anna_and_bob(supersedes=["h"])], now=NOW)
    ac.dismiss([by_key(ac)["both"].id])
    off = Quiet("distributed_attack", BOB, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(days=1))
    scan = [anna_and_bob(), m()] if read_again else [anna_and_bob()]
    assert told(ac, scan, quiet=[off]) == ["h"]                    # the campaign is switched off: "h" is back ...
    alerts = by_key(ac)
    assert alerts["h"].status == ACTIVE and alerts["m"].status == MUTED   # ... and "m" stays in it
    assert alerts["m"].fields[MERGED_KEY_FIELD] == "h"


def test_whether_an_unchanged_alert_is_read_again_does_not_change_which_alert_comes_back():
    # a in d in c in j; j is switched off since, and the scan says d takes c's place (c is d's host: each in the
    # other's way). The merge before the scan stands - c comes back, d stays in it - whether "a" is read again or not
    def chain():
        ac = AlertCenter(Store(":memory:"))
        told(ac, [bob(key="a", rule="password_spray")])
        told(ac, [bob(key="d", rule="password_spray", supersedes=["a"])])
        told(ac, [bob(key="c", rule="password_spray", supersedes=["d"])])
        told(ac, [finding("j", 60, supersedes=["c"])])
        ac.dismiss([by_key(ac)["j"].id])
        return ac

    ends = []
    for extra in ([], [bob(key="a", rule="password_spray")]):
        ac = chain()
        announced = sorted(told(ac, [bob(key="d", rule="password_spray", supersedes=["c"]), *extra], quiet=[for_anna()]))
        alerts = by_key(ac)
        ends.append((announced, {k: (alerts[k].status, alerts[k].fields.get(MERGED_KEY_FIELD)) for k in "acd"}))
    assert ends[0] == ends[1], ends
    assert ends[0] == (["c"], {"a": (MUTED, "d"), "c": (ACTIVE, None), "d": (MUTED, "c")}), ends


# ------------------------------------------------------------------------------ merged by 1.0.15: by its title
def as_merged_by_an_earlier_version(ac, key="one"):
    """The alert as 1.0.15 left it: the title of the alert it was merged into, not its key (and the database not
    opened by a later version yet)."""
    alert = by_key(ac)[key]
    fields = {k: v for k, v in alert.fields.items() if k != MERGED_KEY_FIELD}
    ac._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(fields), alert.id))
    ac._store.kv_delete("core", MERGED_HOSTS_KNOWN)


def test_an_alert_an_earlier_version_merged_into_an_alert_on_screen_stays_merged():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    as_merged_by_an_earlier_version(ac)
    ac = AlertCenter(ac._store)                                     # RADAR starts anew (after the update)
    assert by_key(ac)["both"].status == ACTIVE
    for _scan in range(2):
        assert told(ac, [one(), finding("below", 10, supersedes=["one"])]) == []
        assert by_key(ac)["one"].status == MUTED and by_key(ac)["one"].fields["Merged into"] == MERGED


def test_an_alert_an_earlier_version_merged_gets_the_key_of_its_alert_and_follows_it():
    ac, off = switched_off_for_anna()
    ac.reactivate([by_key(ac)["both"].id])
    as_merged_by_an_earlier_version(ac)
    ac = AlertCenter(ac._store)                                     # RADAR starts anew (after the update)
    assert by_key(ac)["one"].fields[MERGED_KEY_FIELD] == "both"
    told(ac, [finding("other", 50)], quiet=[])                      # its first scan: nothing switched off yet
    ac.dismiss([by_key(ac)["both"].id])
    assert told(ac, [finding("other", 50)], quiet=[off]) == ["one"]   # switched off since: it comes back
    assert by_key(ac)["one"].status == ACTIVE


def test_the_scans_after_the_update_bring_back_nothing_hidden_in_an_alert_switched_off_before_it():
    # (no burst of old alerts: what was hidden before the update stays so - also when a scan reads the alert it is in;
    # an entry made after the update brings it back)
    ac, off = switched_off_for_anna()                               # Bob's alert, in the campaign switched off ...
    as_merged_by_an_earlier_version(ac)                                         # ... by 1.0.15, which never looked at it for that
    ac = AlertCenter(ac._store)
    assert told(ac, [finding("z", 50, rule="other")], quiet=[off]) == ["z"]
    assert by_key(ac)["one"].status == MUTED and by_key(ac)["both"].status == DISMISSED
    assert told(ac, [anna_and_bob()], quiet=[off]) == []
    assert by_key(ac)["one"].status == MUTED
    anew = for_anna(since=datetime.now(timezone.utc) + timedelta(minutes=1))   # "Don't remind me again", after it
    assert told(ac, [finding("z", 50, rule="other")], quiet=[anew]) == ["one"]


@pytest.mark.parametrize("by_title", [True, False])                 # (merged by its title, or by its key)
def test_an_entry_made_after_the_update_before_the_first_scan_brings_back_what_is_merged_into_its_alert(by_title):
    # after the update - before any scan has delivered (offline, signed out, the first scan still running) - the user
    # switches the campaign off for Anna: only what was switched off before the update counts as seen
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(rule="distributed_attack")])
    told(ac, [anna_and_bob(supersedes=["one"])])
    if by_title:
        as_merged_by_an_earlier_version(ac)
    ac._store.kv_delete("core", MERGED_HOSTS_KNOWN)
    ac._store.kv_delete("core", SWITCHED_OFF_SEEN)
    updated = datetime.now(timezone.utc)
    ac = AlertCenter(ac._store)                                     # RADAR starts after the update
    assert by_key(ac)["one"].fields[MERGED_KEY_FIELD] == "both"
    entry = for_anna(since=updated + timedelta(minutes=1))          # "Don't remind me again", after the update
    ac.dismiss([by_key(ac)["both"].id])
    assert "one" in told(ac, [finding("z", 50, rule="other")], quiet=[entry])
    assert by_key(ac)["one"].status == ACTIVE


def test_the_one_time_step_after_the_update_takes_as_long_as_reading_the_history_once():
    # (each alert merged by 1.0.15 was looked up by its title in the whole history: 5,000 of them among 50,000 alerts
    # took minutes, before RADAR started. Eight times the history, a tenth of it merged: about eight times as long -
    # not 64 times)
    rows = json.dumps([{"Sign-in ID": f"s{i}", "Time": "2026-11-01 10:00", "User": BOB, "Result": "Failure"}
                       for i in range(20)])

    def started_in(n):
        store, merged = Store(":memory:"), n // 10
        store.execute_many(
            "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, evidence, first_seen, last_seen, status)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            [(f"k{i}", "p", "r", 2, f"title k{i}", json.dumps({"Merged into": f"title k{merged + i}"} if i < merged else {}),
              rows, NOW.isoformat(), NOW.isoformat(), MUTED if i < merged else DISMISSED) for i in range(n)])
        store.kv_delete("core", MERGED_HOSTS_KNOWN)
        began = time.perf_counter()
        AlertCenter(store)
        took = time.perf_counter() - began
        assert json.loads(store.query_one("SELECT fields FROM alerts WHERE key='k0'")["fields"])[MERGED_KEY_FIELD] \
            == f"k{merged}"
        return took

    small, large = (min(started_in(n) for _run in range(3)) for n in (1000, 8000))
    assert large < 24 * small + 0.05, (small, large)


def test_an_alert_an_earlier_version_merged_into_a_title_two_alerts_carry_is_not_given_a_key():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    as_merged_by_an_earlier_version(ac)
    ac.ingest("signin_threats", [finding("twin", 60, title=MERGED)], now=NOW)
    ac = AlertCenter(ac._store)
    assert MERGED_KEY_FIELD not in by_key(ac)["one"].fields and by_key(ac)["one"].status == MUTED


def test_an_alert_an_earlier_version_merged_into_its_own_title_that_two_others_carry_is_not_given_a_key():
    # (the merged alert may carry the title it names itself: it takes three to tell that one other carries it)
    store = Store(":memory:")
    for key, status, fields in (("m", MUTED, {"Merged into": "Password attack on anna"}), ("h1", DISMISSED, {}),
                                ("h2", ACTIVE, {})):
        store.execute("INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, first_seen, last_seen, "
                      "status) VALUES(?,?,?,?,?,?,?,?,?)", (key, "signin_threats", "distributed_attack", 2,
                                                            "Password attack on anna", json.dumps(fields),
                                                            NOW.isoformat(), NOW.isoformat(), status))
    store.kv_delete("core", MERGED_HOSTS_KNOWN)                     # (as 1.0.15 left it)
    ac = AlertCenter(store)
    assert MERGED_KEY_FIELD not in by_key(ac)["m"].fields          # two alerts carry it: not known which


def merged_by_titles(ac, merged):
    """key -> the key of the alert it is merged into: muted, "Merged into" that one's title, no key - as 1.0.15 wrote
    it, the database not yet opened by a later version."""
    alerts = by_key(ac)
    for key, into in merged.items():
        fields = {k: v for k, v in alerts[key].fields.items() if k != MERGED_KEY_FIELD}
        fields["Merged into"] = alerts[into].title if into in alerts else into
        ac._store.execute("UPDATE alerts SET status=?, fields=? WHERE id=?", (MUTED, json.dumps(fields), alerts[key].id))
    for name in (MERGED_HOSTS_KNOWN, SWITCHED_OFF_SEEN, SWITCHED_OFF_UPDATED, HIDDEN_AT_UPDATE):
        ac._store.kv_delete("core", name)


@pytest.mark.parametrize("read", ["x", "a", "b"])
@pytest.mark.parametrize("into", ["a", "b"])
def test_what_is_merged_into_a_round_of_merges_an_earlier_version_left_stays_hidden_when_read_again(into, read):
    # 1.0.15 left a and b merged into each other (by their titles: a round) and x merged into one of them - nobody was
    # shown any of the three. The update gives each the key of the alert it is in and keeps a and b as hidden at the
    # update. A scan reads x - or one of the round - again, rated as before: the round is cut at its first alert by key
    # among those the scan decides (else at its first): that one stays as it is and holds what is merged into it, as
    # one hidden at the update does - x stays out of sight, nothing is announced, every merge stands
    ac = AlertCenter(Store(":memory:"))
    told(ac, [finding(k, 60) for k in "abx"], quiet=[])
    merged_by_titles(ac, {"a": "b", "b": "a", "x": into})
    ac = AlertCenter(ac._store)                                     # RADAR starts after the update
    assert set(ac._store.kv_get("core", HIDDEN_AT_UPDATE)) == {"a", "b"}
    assert by_key(ac)["x"].fields[MERGED_KEY_FIELD] == into
    was = where(ac)
    assert told(ac, [finding(read, 60)], quiet=[]) == []
    assert where(ac) == was and was["x"] == (MUTED, into)


def merged_by_a_title_no_alert_carries(switched_off=False):
    """Bob's alert as an earlier version left it in the campaign, which grew since - its title with it: the update can
    not tell which alert it is in (``switched_off``: the user switched the campaign off for Anna then). Returns the
    store, opened after the update."""
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob()])
    told(ac, [anna_and_bob(supersedes=["one"])])
    as_merged_by_an_earlier_version(ac)
    if switched_off:
        ac.dismiss([by_key(ac)["both"].id])
    ac._store.execute("UPDATE alerts SET title=? WHERE key='both'", ("Password attack on 3 accounts",))
    ac = AlertCenter(ac._store)
    assert MERGED_KEY_FIELD not in by_key(ac)["one"].fields
    return ac


def grown(**kw):
    return anna_and_bob(title="Password attack on 3 accounts", **kw)


def test_an_alert_merged_by_a_title_no_alert_carries_gets_the_key_when_the_alert_it_is_in_names_it():
    # the campaign's finding names Bob's alert in its place: the store knows from then on which alert it is in - it
    # stays there while that is shown, comes back when it is switched off after the update, and keeps it in the history
    ac = merged_by_a_title_no_alert_carries()
    assert told(ac, [grown(supersedes=["one"])], quiet=[]) == []
    assert by_key(ac)["one"].status == MUTED and by_key(ac)["one"].fields[MERGED_KEY_FIELD] == "both"
    ac.dismiss([by_key(ac)["both"].id])
    ac._store.execute("UPDATE alerts SET last_seen=? WHERE key='both'", ((NOW - timedelta(days=200)).isoformat(),))
    assert ac.purge(90, now=NOW) == 0 and "both" in by_key(ac)
    after = for_anna(since=datetime.now(timezone.utc) + timedelta(minutes=1))   # "Don't remind me again", after it
    assert "one" in told(ac, [finding("z", 50, rule="other")], quiet=[after])
    assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields


def test_an_alert_merged_by_a_title_no_alert_carries_into_one_switched_off_before_the_update_stays_when_it_gets_the_key():
    ac = merged_by_a_title_no_alert_carries(switched_off=True)
    before = for_anna()                                             # made before the update
    for _scan in range(2):
        assert told(ac, [grown(supersedes=["one"])], quiet=[before]) == []
        assert by_key(ac)["one"].status == MUTED and by_key(ac)["one"].fields[MERGED_KEY_FIELD] == "both"


def test_the_user_puts_back_an_alert_merged_by_a_title_no_alert_carries():
    ac = merged_by_a_title_no_alert_carries()
    assert ac.reactivate([by_key(ac)["one"].id]) == 1
    one = by_key(ac)["one"]
    assert one.status == ACTIVE and "Merged into" not in one.fields and OUT_OF_FIELD not in one.fields


def test_an_alert_merged_by_a_title_gets_the_key_of_the_alert_named_in_its_place_that_is_shown_through_another():
    # Bob's alert, merged by 1.0.15 by a title no alert carries, is named by a finding in the place of an alert that is
    # merged by key into one on screen: that alert is shown (through the one it is in) - Bob's gets its key and stays
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob()])
    merged_by_titles(ac, {"one": "A campaign no alert is called any more"})
    told(ac, [finding("both", 50)])
    told(ac, [finding("top", 60, supersedes=["both"])])            # both: merged into top by key
    assert where(ac)["both"] == (MUTED, "top") and where(ac)["top"] == (ACTIVE, None)
    ac = AlertCenter(ac._store)                                     # the update
    assert MERGED_KEY_FIELD not in by_key(ac)["one"].fields
    assert told(ac, [finding("both", 50, supersedes=["one"])], quiet=[]) == []
    assert where(ac)["one"] == (MUTED, "both")


def test_an_alert_merged_by_a_title_is_not_given_the_key_of_an_alert_merged_into_it():
    # 1.0.15 left both merged into one (by one's title: the update gives it one's key) and one merged by a title no
    # alert carries. both, switched off by an entry made before the update, names one in its place: one is not given
    # both's key - one merged into it, through others or not: the merge before the scan stands (no round by keys)
    ac = AlertCenter(Store(":memory:"))
    told(ac, [finding("one", 50, rule="brute_force")])
    told(ac, [finding("both", 50)])
    merged_by_titles(ac, {"one": "A campaign no alert is called any more", "both": "one"})
    entry = Quiet("distributed_attack", ANNA, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(days=1))
    ac = AlertCenter(ac._store)                                     # the update
    assert by_key(ac)["both"].fields[MERGED_KEY_FIELD] == "one" and MERGED_KEY_FIELD not in by_key(ac)["one"].fields
    assert told(ac, [finding("both", 50, supersedes=["one"])], quiet=[entry]) == []
    alerts = by_key(ac)
    assert MERGED_KEY_FIELD not in alerts["one"].fields and alerts["both"].fields[MERGED_KEY_FIELD] == "one"


@pytest.mark.parametrize("named", [False, True], ids=["not-named", "named"])
def test_what_is_merged_after_the_update_into_one_that_turns_into_context_comes_back_also_when_it_names_an_old_one(
        tmp_path, named):
    # the update: "a" was merged by the release before into "spray (3 accounts)" - a title no alert carries now (it grew
    # to 4 accounts): its alert is not known. After the update "c" is merged into "b" (the spray, shown) by its key.
    # Then a scan reports "b" as context (a report) - and, or not, names "a" in its place. "c" comes back either way:
    # merged after the update into an alert that was shown, it is not held by what "a" was hidden in; "a" stays out
    # of sight as the release before left it (the alert it names in its place is not shown)
    path = tmp_path / "radar.db"
    store, when = Store(path), NOW.isoformat()
    carl = "carl@contoso.com"
    store.execute_many(
        "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, evidence, first_seen, last_seen, status,"
        " score, factors, subjects, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [("a", "signin_threats", "distributed_attack", int(Severity.MEDIUM), "attack (a)",
          json.dumps({"Account": ANNA, "Merged into": "spray (3 accounts)"}), "[]", when, when, MUTED, 50,
          json.dumps([[50, "rated 50"]]), json.dumps([ANNA]), when),
         ("b", "signin_threats", "distributed_attack", int(Severity.MEDIUM), "spray (4 accounts)",
          json.dumps({"Account": BOB}), "[]", when, when, ACTIVE, 55, json.dumps([[55, "rated 55"]]),
          json.dumps([BOB]), when)])
    store.close()
    ac = AlertCenter(Store(path))                                   # the update
    assert ac._store.kv_get("core", HIDDEN_AT_UPDATE) == []

    def spray(**kw):
        return finding("b", 55, fields={"Account": BOB}, subjects=[BOB], title="spray (4 accounts)", **kw)

    assert told(ac, [finding("c", 50, fields={"Account": carl}, subjects=[carl], title="attack (c)")], quiet=[]) == ["c"]
    told(ac, [spray(supersedes=["c"])], quiet=[])
    assert by_key(ac)["c"].fields[MERGED_KEY_FIELD] == "b"          # merged after the update, "b" shown
    assert told(ac, [spray(signal="report", supersedes=["a"] if named else [])], quiet=[]) == ["c"]
    assert by_key(ac)["c"].status == ACTIVE and by_key(ac)["a"].status == MUTED
    assert ac._store.kv_get("core", HIDDEN_AT_UPDATE) == []
    ac._store.close()


@pytest.mark.parametrize("at_update, since, hidden_then", [
    (MUTED, [], True),                                  # below the level at the update, and since
    (ACTIVE, ["context"], False),                       # shown at the update, context since (a scan before)
    (MUTED, [55, "context"], False),                    # below the level at the update, shown since, context now
    (None, ["new"], False),                             # made since the update, below the level
], ids=["hidden-then", "shown-then", "shown-since", "made-since"])
def test_what_an_earlier_version_merged_by_a_title_gets_the_key_of_one_hidden_now_only_if_that_was_hidden_at_the_update(
        tmp_path, at_update, since, hidden_then):
    # "a" was merged by the release before into "spray (3 accounts)" - a title no alert carries now. A scan names it in
    # the place of "h" (Bob's), which nobody is shown now. Hidden at the update (and not shown since), "h" keeps "a" as
    # it kept it then: "a" gets its key and stays hidden with it (HIDDEN_AT_UPDATE). Not hidden at the update - shown
    # then, shown since, or made since -, "a" stays as it is, merged by the title, out of sight. The same scan again
    # changes nothing
    path = tmp_path / "radar.db"
    store, when = Store(path), NOW.isoformat()
    rows = [("a", "signin_threats", "distributed_attack", int(Severity.MEDIUM), "attack (a)",
             json.dumps({"Account": ANNA, "Merged into": "spray (3 accounts)"}), "[]", when, when, MUTED, 50,
             json.dumps([[50, "rated 50"]]), json.dumps([ANNA]), when)]
    if at_update is not None:
        score = 20 if at_update == MUTED else 55
        rows.append(("h", "signin_threats", "distributed_attack", int(Severity.INFO if score < 25 else Severity.MEDIUM),
                     "spray (4 accounts)", json.dumps({"Account": BOB}), "[]", when, when, at_update, score,
                     json.dumps([[score, f"rated {score}"]]), json.dumps([BOB]), when))
    store.execute_many(
        "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, evidence, first_seen, last_seen, status,"
        " score, factors, subjects, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    store.close()
    ac = AlertCenter(Store(path))                                   # the update
    assert ("h" in ac._store.kv_get("core", MUTED_AT_UPDATE)) == (at_update == MUTED)
    later = datetime.now(timezone.utc) + timedelta(hours=1)         # (after the update, as a scan of now is)

    def spray(score=20, **kw):
        return finding("h", score, fields={"Account": BOB}, subjects=[BOB], title="spray (4 accounts)", **kw)

    signal = {}
    for step in since:
        if step == "context":
            signal = {"signal": "report"}
            told(ac, [spray(**signal)], quiet=[])
        elif step == "new":
            told(ac, [spray()], quiet=[], now=later)
        else:
            told(ac, [spray(step)], quiet=[])
            assert by_key(ac)["h"].status == ACTIVE and "h" not in ac._store.kv_get("core", MUTED_AT_UPDATE)
    assert by_key(ac)["h"].status == MUTED
    for _scan in range(2):
        assert told(ac, [spray(supersedes=["a"], **signal)], quiet=[], now=later if "new" in since else NOW) == []
        a = by_key(ac)["a"]
        assert a.status == MUTED and a.fields["Merged into"] == "spray (3 accounts)"
        assert a.fields.get(MERGED_KEY_FIELD) == ("h" if hidden_then else None)
        assert ac._store.kv_get("core", HIDDEN_AT_UPDATE) == (["h"] if hidden_then else [])
    ac._store.close()


# ------------------------------------------------------------------------------ after the update: hidden then, hidden
def as_an_earlier_version_left_it(path):
    """A radar.db as an earlier version left it (rows as its merge wrote them): Bob's alert merged into the campaign
    against Anna and Bob - by the campaign's title only -, the campaign dismissed ("Don't remind me again" for Anna)."""
    store = Store(path)
    when = NOW.isoformat()
    store.execute_many(
        "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, evidence, first_seen, last_seen, status,"
        " score, factors, subjects, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [("one", "signin_threats", "distributed_attack", int(Severity.MEDIUM), "distributed_attack (one)",
          json.dumps({"Account": BOB, "Merged into": MERGED}), "[]", when, when, MUTED, 50,
          json.dumps([[50, "rated 50"]]), json.dumps([BOB]), when),
         ("both", "signin_threats", "distributed_attack", int(Severity.MEDIUM), MERGED,
          json.dumps({"Accounts": f"{ANNA}, {BOB}"}), "[]", when, when, DISMISSED, 60,
          json.dumps([[60, "rated 60"]]), json.dumps([ANNA, BOB]), when)])
    store.close()


def test_an_entry_made_before_the_update_and_edited_later_brings_back_nothing_hidden_before_it(tmp_path):
    # (an entry whose end date the user changes in the settings file, or that quiet.pin narrows to an application's
    # id, is still the entry made before the update - by when it was made, not by whether it is the same text)
    path = tmp_path / "radar.db"
    as_an_earlier_version_left_it(path)
    entry = for_anna(since=NOW - timedelta(days=3))                 # made three days before the update
    ac = AlertCenter(Store(path))                                   # the update
    for _scan in range(2):
        assert told(ac, [finding("z", 50, rule="other")], quiet=[entry]) == ["z"][:1 - _scan]
        assert by_key(ac)["one"].status == MUTED
    ac._store.close()
    ac = AlertCenter(Store(path))                                   # RADAR starts again
    longer = replace(entry, until=entry.until + timedelta(days=60))  # the end date moved in the settings file
    assert told(ac, [finding("z", 50, rule="other")], quiet=[longer]) == []
    assert by_key(ac)["one"].status == MUTED


def test_an_entry_without_since_in_the_settings_file_counts_as_made_before_the_update(tmp_path):
    # (quiet.Quiet.from_dict takes "until" - a date ahead - for a missing "since": no entry is made after its end)
    path = tmp_path / "radar.db"
    as_an_earlier_version_left_it(path)
    stored = for_anna(since=NOW - timedelta(days=3)).to_dict()
    del stored["since"]                                             # (edited by hand, or written without it)
    ac = AlertCenter(Store(path))
    assert told(ac, [finding("z", 50, rule="other")], quiet=[Quiet.from_dict(stored)]) == ["z"]
    assert by_key(ac)["one"].status == MUTED


def test_an_entry_made_at_the_very_moment_of_the_update_counts_as_made_after_it():
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(rule="distributed_attack")])
    told(ac, [anna_and_bob(supersedes=["one"])])
    ac._store.kv_delete("core", MERGED_HOSTS_KNOWN)
    ac._store.kv_delete("core", SWITCHED_OFF_SEEN)
    ac = AlertCenter(ac._store)                                     # RADAR starts after the update
    updated = datetime.fromisoformat(ac._store.kv_get("core", SWITCHED_OFF_UPDATED))
    ac.dismiss([by_key(ac)["both"].id])
    assert "one" in told(ac, [finding("z", 50, rule="other")], quiet=[for_anna(since=updated)])
    assert by_key(ac)["one"].status == ACTIVE


def test_an_open_alert_hidden_at_the_update_judged_anew_below_the_level_no_longer_holds_what_is_merged_into_it():
    # the campaign is open, switched off for Anna by an entry made before the update (from another alert of its rule):
    # Bob's alert, merged into it, was hidden then and stays so - until the campaign is judged anew below the level:
    # Bob's alert comes back then, announced, and the campaign is no longer one hidden at the update
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob()])
    told(ac, [anna_and_bob(supersedes=["one"])])
    ac._store.kv_delete("core", MERGED_HOSTS_KNOWN)
    ac = AlertCenter(ac._store)                                     # RADAR starts after the update
    off = for_anna(since=NOW - timedelta(days=3))                   # made before the update
    told(ac, [finding("z", 50, rule="other")], quiet=[off])
    assert ac._store.kv_get("core", HIDDEN_AT_UPDATE) == ["both"]
    assert where(ac)["one"] == (MUTED, "both") and where(ac)["both"] == (ACTIVE, None)
    back = []
    ac.replace_assessment(anna_and_bob(10, supersedes=["one"]), Severity.LOW, quiet=[off], back=back)
    assert where(ac)["both"] == (MUTED, None) and where(ac)["one"] == (ACTIVE, None)
    assert [a.key for a in back] == ["one"]
    assert ac._store.kv_get("core", HIDDEN_AT_UPDATE) == []


def test_a_reassessment_that_fails_partway_leaves_what_was_hidden_at_the_update_hidden_also_in_memory(monkeypatch):
    # the same, but judging the campaign anew below the level fails partway (a full disk for a moment): none of it is
    # written, the campaign stays hidden at the update. What the store keeps of it in memory is read again (_together):
    # the next scan that reads the campaign again leaves Bob's alert where it is
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob()])
    told(ac, [anna_and_bob(supersedes=["one"])])
    ac._store.kv_delete("core", MERGED_HOSTS_KNOWN)
    ac = AlertCenter(ac._store)                                     # RADAR starts after the update
    off = for_anna(since=NOW - timedelta(days=3))                   # made before the update
    told(ac, [finding("z", 50, rule="other")], quiet=[off])
    assert ac._store.kv_get("core", HIDDEN_AT_UPDATE) == ["both"]

    def disk_full(*args, **kw):
        raise OSError("database or disk is full")

    with monkeypatch.context() as m:
        m.setattr(AlertCenter, "_learn_hosts", disk_full)           # (after the settle)
        with pytest.raises(OSError):
            ac.replace_assessment(anna_and_bob(10, supersedes=["one"]), Severity.LOW, quiet=[off])
    assert ac._store.kv_get("core", HIDDEN_AT_UPDATE) == ["both"]   # nothing of it written
    assert by_key(ac)["one"].status == MUTED
    assert told(ac, [anna_and_bob(supersedes=["one"])], quiet=[off]) == []
    assert where(ac)["one"] == (MUTED, "both")


@pytest.mark.parametrize("host_score, switched_off", [(60, True), (10, False)], ids=["switched-off", "below-level"])
def test_what_the_release_before_hid_in_a_campaign_stays_hidden_when_the_campaign_is_reported_again(
        earlier_version, tmp_path, host_score, switched_off):  # noqa: F811
    # the release before merged Bob's alert into the campaign; the user switched the campaign off for Anna ("Don't
    # remind me again": an entry and the campaign dismissed) - or the campaign was below the level all along. The same
    # two scans on the same store: this version announces nothing either, Bob's alert stays out of sight
    db = tmp_path / "radar.db"
    earlier_version(f"""
        ac = AlertCenter(Store(sys.argv[1]))
        told(ac, [bob_alone()])
        told(ac, [campaign({host_score}, supersedes=["m"])])
        if {switched_off}:
            ac.dismiss([by_key(ac)["h"].id])
        assert by_key(ac)["m"].status == "muted" and by_key(ac)["m"].fields["Merged into"]
    """, db)
    copy = tmp_path / "copy.db"
    copy.write_bytes(db.read_bytes())
    scans = """
        ac = AlertCenter(Store(sys.argv[1]))
        entry = [entry_for_anna(NOW - timedelta(days=1))] if %s else []
        print(json.dumps([told(ac, [], now=NOW + timedelta(hours=1), quiet=entry),
                          told(ac, [campaign(%d, supersedes=["m"])], now=NOW + timedelta(hours=2), quiet=entry),
                          by_key(ac)["m"].status]))
    """ % (switched_off, host_score)
    was = earlier_version(scans, copy)
    assert was == [[], [], MUTED]
    ac = AlertCenter(Store(str(db)))                                # the update
    entry = [same.entry_for_anna(same.NOW - timedelta(days=1))] if switched_off else []   # made before the update
    now = [same.told(ac, [], now=same.NOW + timedelta(hours=1), quiet=entry),            # a scan that finds nothing
           same.told(ac, [same.campaign(host_score, supersedes=["m"])], now=same.NOW + timedelta(hours=2), quiet=entry),
           same.by_key(ac)["m"].status]
    assert now == was


@pytest.mark.parametrize("bob_key", ["b", "m"])                    # (before and after the campaign's key "h")
def test_what_the_release_before_hid_stays_hidden_when_it_names_its_host_in_its_place_whatever_its_key(
        earlier_version, tmp_path, bob_key):  # noqa: F811
    # the release before merged Bob's alert (High) into the campaign h - below the level, muted, and itself merged into
    # an alert by a title that alert no longer carries: Bob's alert was out of sight at the update. A later finding of
    # Bob's alert, no worse, names h in its place - a round with the merge before the update, which stands: Bob's
    # alert stays out of sight, nothing is announced, whatever its key
    db = tmp_path / "radar.db"
    earlier_version(f"""
        ac = AlertCenter(Store(sys.argv[1]))
        told(ac, [finding("{bob_key}", 95, who=(BOB,))])
        told(ac, [campaign(10, supersedes=["{bob_key}"])])
        ac.reactivate([by_key(ac)["h"].id])
        told(ac, [finding("e", 60, title="Spray on 5 accounts", supersedes=["h"])])
        told(ac, [finding("e", 60, title="Spray on 6 accounts")])
        assert by_key(ac)["{bob_key}"].status == "muted" and by_key(ac)["{bob_key}"].fields["Merged into"]
        assert by_key(ac)["h"].status == "muted" and by_key(ac)["h"].fields["Merged into"] == "Spray on 5 accounts"
    """, db)
    ac = AlertCenter(Store(str(db)))                                # the update
    ac.correlate_all(Severity.LOW, [])                              # (the start)
    now = [same.told(ac, [same.finding(bob_key, 50, who=(BOB,), supersedes=["h"])], now=same.NOW + timedelta(hours=1)),
           same.by_key(ac)[bob_key].status]
    assert now == [[], MUTED]
    assert same.by_key(ac)["h"].fields["Merged into"] == "Spray on 5 accounts"     # (its merge stands, as it was)


def test_after_the_update_nothing_is_merged_into_an_open_alert_switched_off_also_in_a_store_without_merged_alerts(
        earlier_version, tmp_path):  # noqa: F811
    # the release before: the campaign is open; "Don't remind me again" for Anna on another alert of the rule switched
    # it off (the next scan wrote its note, it stays open); Bob's alert is open, nothing is merged. Judged anew after
    # the update, before any scan: the campaign takes Bob's alert's place - it stays (kept to the note it carries)
    db = tmp_path / "radar.db"
    earlier_version("""
        ac = AlertCenter(Store(sys.argv[1]))
        told(ac, [bob_alone(), campaign(), finding("g", 50)])
        ac.dismiss([by_key(ac)["g"].id])
        told(ac, [campaign()], quiet=[entry_for_anna(NOW - timedelta(days=1))])
        assert by_key(ac)["h"].status == "active" and "Reminder" in by_key(ac)["h"].fields
    """, db)
    ac = AlertCenter(Store(str(db)))
    ac.replace_assessment(same.campaign(supersedes=["m"]), Severity.LOW)   # App.settle_after_update, before any scan
    assert same.by_key(ac)["m"].status == ACTIVE, same.by_key(ac)["m"].fields.get(MERGED_KEY_FIELD)


# ------------------------------------------------------------------------------ out of a merge: not into that one again
def test_a_merged_alert_that_came_back_worse_stays_whatever_the_scans_after_report():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    assert told(ac, [one(80)]) == ["one"]                          # its rule rates it High: back, announced
    assert came_out_of(by_key(ac)["one"]) == ["both"]
    for scan in ([one(80), both()], [both()], [both(), one(80)]):  # the campaign, as it was, for three more scans
        assert told(ac, scan) == []
        assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields


def test_an_alert_that_came_out_of_a_merge_worse_is_not_merged_back_after_another_named_it():
    # in the scan it comes out of "both" worse, "all" (on screen, not new) names it as well: it remembers both
    ac = AlertCenter(Store(":memory:"))
    told(ac, [one(), finding("all", 60)])
    told(ac, [both()])
    assert by_key(ac)["one"].fields[MERGED_KEY_FIELD] == "both"
    assert told(ac, [one(80), finding("all", 60, supersedes=["one"])]) == ["one"]   # back, worse
    assert came_out_of(by_key(ac)["one"]) == ["all", "both"]
    for scan in ([both()], [finding("all", 60, supersedes=["one"])]):
        assert told(ac, scan) == []
        one_ = by_key(ac)["one"]
        assert one_.status == ACTIVE and "Merged into" not in one_.fields, one_.fields.get(MERGED_KEY_FIELD)


def test_an_open_alert_rated_worse_in_the_scan_that_would_merge_it_into_one_on_screen_is_announced_and_stays():
    # (merged, it would be out of sight without a word of it; when the scan announces the one in its place - a new one
    # - it is merged and not announced: test_an_open_alert_a_scan_reports_and_merges_is_merged_and_not_announced)
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [one(), finding("both", 55)], now=NOW)
    ac.mark_seen([a.id for a in ac.recent()])
    assert told(ac, [one(80), both()]) == ["one"]                  # Medium -> High
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and not alert.seen and came_out_of(alert) == ["both"]
    assert told(ac, [one(80), both()]) == [] and by_key(ac)["one"].status == ACTIVE    # (nor merged into it later)


def test_a_merged_alert_that_got_worse_comes_back_also_when_the_scan_reports_the_one_it_is_in():
    ac = AlertCenter(Store(":memory:"))
    ac.mark_seen([merged(ac).id])
    assert told(ac, [one(80), both()]) == ["one"]
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and not alert.seen and came_out_of(alert) == ["both"]


def test_an_alert_the_user_put_back_is_not_merged_into_that_one_again():
    ac = AlertCenter(Store(":memory:"))
    alert = merged(ac)
    assert ac.reactivate([alert.id]) == 1
    ac.mark_seen([alert.id])
    for scan in ([one(), both()], [both()], [both(), one()]):
        assert told(ac, scan) == []
        assert by_key(ac)["one"].status == ACTIVE and by_key(ac)["one"].seen
    # another alert takes its place: it is merged into that one (and the one it came out of is forgotten)
    assert told(ac, [finding("all", 70, supersedes=["one"])]) == ["all"]
    alert = by_key(ac)["one"]
    assert alert.status == MUTED and alert.fields[MERGED_KEY_FIELD] == "all" and OUT_OF_FIELD not in alert.fields


def test_an_alert_that_came_out_of_an_alert_whose_key_holds_a_line_break_is_not_merged_back_into_it():
    # (a plug-in's key may hold any text: what an alert came out of is kept as a list, not one key a line)
    ac = AlertCenter(Store(":memory:"))
    host = "campaign\n2026-12-14"
    told(ac, [finding("one", 50)])
    told(ac, [finding(host, 55, supersedes=["one"])])
    assert by_key(ac)["one"].fields[MERGED_KEY_FIELD] == host
    assert told(ac, [finding("one", 80)]) == ["one"]                # its rule rates it High: back, announced
    assert came_out_of(by_key(ac)["one"]) == [host]
    told(ac, [finding(host, 55, supersedes=["one"])])
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and MERGED_KEY_FIELD not in alert.fields, alert.fields


@pytest.mark.parametrize("kept", ["a\nb", "a\nb\n"])
def test_what_an_alert_came_out_of_as_an_earlier_build_kept_it_one_key_a_line_is_still_read(kept):
    ac = AlertCenter(Store(":memory:"))
    told(ac, [finding("one", 50), finding("a", 55), finding("b", 55)])
    alert = by_key(ac)["one"]
    ac._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps({**alert.fields, OUT_OF_FIELD: kept}), alert.id))
    told(ac, [finding("a", 55, supersedes=["one"]), finding("b", 55, supersedes=["one"])])
    assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields


# ------------------------------------------------------------------------------ after an update
def test_judged_anew_nothing_is_merged_into_an_alert_switched_off():
    # (the reassessment is handed no switch-off entries: it keeps to those the last scan was handed)
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(), anna_and_bob()])
    told(ac, [anna_and_bob()], quiet=[for_anna()])                 # open, switched off (another alert's "Don't remind
    ac.replace_assessment(anna_and_bob(supersedes=["one"]))        # me again")
    assert by_key(ac)["one"].status == ACTIVE
    told(ac, [finding("z", 50)], quiet=[for_anna()])
    assert by_key(ac)["one"].status == ACTIVE


def test_a_scan_that_reads_a_merged_alert_looks_whether_the_alert_it_is_in_is_still_shown():
    # the campaign is context now (as an earlier build left it: its rule turned into context, what was merged into it
    # not looked at) - Bob's alert, merged into the campaign, comes back with the next scan that reads it
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [bob(rule="password_spray")], now=NOW)
    ac.ingest("signin_threats", [anna_and_bob(supersedes=["one"])], now=NOW)
    assert by_key(ac)["one"].status == MUTED
    ac._store.execute("UPDATE alerts SET status=?, signal=? WHERE key='both'", (MUTED, "campaign"))
    assert told(ac, [bob(rule="password_spray")]) == ["one"]
    assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields


def test_an_alert_whose_rule_turns_into_context_no_longer_holds_what_is_merged_into_it():
    # the campaign's rule reports context only from now on (to_signal, at start): its alerts leave the reminders - Bob's
    # alert, merged into the campaign, comes back then, marked new (the reminders show it at start)
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [bob(rule="password_spray")], now=NOW)
    ac.ingest("signin_threats", [anna_and_bob(supersedes=["one"])], now=NOW)
    ac.mark_seen([by_key(ac)["one"].id])
    assert ac.to_signal("distributed_attack", "campaign") == 1
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and not alert.seen and "Merged into" not in alert.fields
    assert told(ac, [bob(rule="password_spray")]) == [] and by_key(ac)["one"].status == ACTIVE


def test_after_an_update_nothing_is_merged_into_an_alert_switched_off(app, monkeypatch):  # noqa: F811
    # the run of the rules after an update (App.settle_after_update) stores the alert that takes the place of open
    # ones as a scan does: one switched off is kept, not shown - and nothing is merged into it
    app.alerts.ingest("signin_threats", [finding("a", 50, rule="password_spray"),
                                         finding("b", 50, rule="password_spray", fields={"Account": BOB}, subjects=[BOB])])
    quiet_rules.add(app.cfg, SimpleNamespace(rule_id="distributed_attack", severity=Severity.HIGH, title="campaign",
                                             fields={}), ANNA, 30)
    plugin = app.plugins.get("signin_threats").plugin
    monkeypatch.setattr(type(plugin), "reevaluate", lambda self, ctx, hours: [anna_and_bob(supersedes=["a", "b"])])
    app.cfg.set("general", "rules_settled_for", value="")
    app.settle_after_update()
    alerts = {a.key: a for a in app.alerts.recent()}
    assert alerts["both"].status == MUTED and quiet_rules.NOTE_FIELD in alerts["both"].fields
    assert alerts["a"].status == alerts["b"].status == ACTIVE and "Merged into" not in alerts["a"].fields


def test_an_alert_judged_anew_below_the_level_after_an_update_stays_and_keeps_what_is_merged_into_it(
        app, monkeypatch):  # noqa: F811
    # the run of the rules after an update never lowers an alert (judged later, it is judged with less than the scans
    # had): the alert stays as the scans left it, what is merged into it stays merged, nothing is announced
    app.alerts.ingest("signin_threats", [bob()], now=NOW)
    app.alerts.ingest("signin_threats", [anna_and_bob(supersedes=["one"])], now=NOW)
    app.alerts.mark_seen([a.id for a in by_key(app.alerts).values()])
    was = {k: (a.status, a.score, a.seen, a.fields) for k, a in by_key(app.alerts).items()}
    assert was["one"][0] == MUTED
    plugin = app.plugins.get("signin_threats").plugin
    monkeypatch.setattr(type(plugin), "reevaluate", lambda self, ctx, hours: [anna_and_bob(10, supersedes=["one"])])
    app.cfg.set("general", "rules_settled_for", value="")
    app.shown.clear()
    assert app.settle_after_update() == 0
    assert {k: (a.status, a.score, a.seen, a.fields) for k, a in by_key(app.alerts).items()} == was
    assert app.shown == []


def test_a_merged_alert_whose_alert_the_rescore_command_judges_below_the_level_comes_back():
    # the rescore command lowers (the user asked for it): what was merged into an alert that falls below the level
    # comes back, marked new
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob()])
    told(ac, [anna_and_bob(supersedes=["one"])])
    ac.mark_seen([by_key(ac)["one"].id])
    assert by_key(ac)["one"].status == MUTED
    back = []
    ac.replace_assessment(anna_and_bob(10, supersedes=["one"]), Severity.LOW, back=back)
    alert = by_key(ac)["one"]
    assert alert.status == ACTIVE and not alert.seen and "Merged into" not in alert.fields
    assert [a.key for a in back] == ["one"]


def invite(**kw):
    """A guest invited by Anna - a signal: an alert only through an alert about Anna (its partner)."""
    return finding("guest|g1", 65, rule="guest_invites", fields={"Invited by": ANNA}, signal="guest_invite",
                   title=f"Guest invited by {ANNA}: jane.doe1@example.net", subjects=[ANNA, "jane.doe1@example.net"],
                   days_ago=2, **kw)


def session(score=60):
    return finding("session|anna", score, rule="session_theft", fields={"User": ANNA})


def test_an_alert_is_not_left_merged_into_a_signal_that_turns_back_into_context_when_radar_starts():
    # the invite is an alert through Anna's session alert and holds Bob's alert. The session alert is judged anew below
    # the level; at the next start the store correlates every signal again (App start) - the invite turns into context:
    # Bob's alert comes back then, marked new, and the scans after leave it
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("directory_audit", [invite()], now=NOW)
    told(ac, [session()])
    told(ac, [bob(key="x")])
    ac.ingest("directory_audit", [invite(supersedes=["x"])], now=NOW)
    assert by_key(ac)["x"].fields.get(MERGED_KEY_FIELD) == "guest|g1" and by_key(ac)["guest|g1"].status == ACTIVE
    ac.mark_seen([by_key(ac)["x"].id])
    ac.replace_assessment(session(30))                              # judged anew after an update: Low
    ac = AlertCenter(ac._store)                                     # RADAR starts again
    ac.correlate_all(Severity.LOW, [])
    assert by_key(ac)["guest|g1"].status == MUTED
    x = by_key(ac)["x"]
    assert x.status == ACTIVE and not x.seen and "Merged into" not in x.fields
    for _scan in range(2):
        told(ac, [session(30), finding("z", 50, rule="other", fields={"Account": "carol@contoso.com"},
                                       subjects=["carol@contoso.com"])], quiet=[])
        assert by_key(ac)["x"].status == ACTIVE and by_key(ac)["guest|g1"].status == MUTED


def test_at_start_an_alert_left_merged_into_one_nobody_sees_is_looked_at():
    # (whatever left it so - a build that turned the alert it is in into context without looking at what it holds -:
    # the start settles it once; what was hidden before the update stays so)
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(rule="password_spray")])
    told(ac, [anna_and_bob(supersedes=["one"])])
    ac._store.execute("UPDATE alerts SET status=?, signal=? WHERE key='both'", (MUTED, "campaign"))
    ac = AlertCenter(ac._store)
    ac.correlate_all(Severity.LOW, [])
    assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields


def test_what_comes_back_at_start_is_handed_back_to_be_announced():
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(rule="password_spray")])
    told(ac, [anna_and_bob(supersedes=["one"])])
    assert by_key(ac)["one"].status == MUTED
    ac._store.execute("UPDATE alerts SET status=?, signal=? WHERE key='both'", (MUTED, "campaign"))   # (context now)
    ac = AlertCenter(ac._store)
    back = []
    ac.correlate_all(Severity.LOW, [], back=back)
    assert by_key(ac)["one"].status == ACTIVE and [a.key for a in back] == ["one"]


def test_an_alert_left_in_one_that_turned_into_context_by_a_settle_that_failed_comes_back_at_the_next_start(
        monkeypatch):
    # to_signal writes its flips before the settle it then does together: a settle that fails partway (a full disk for a
    # moment) leaves the alert that turned into context holding what is merged into it - the next start's correlate_all
    # looks at a muted alert merged into none and hands back what comes out of it
    ac = AlertCenter(Store(":memory:"))
    told(ac, [bob(rule="password_spray")])
    told(ac, [anna_and_bob(supersedes=["one"])])

    def disk_full(*args, **kw):
        raise OSError("database or disk is full")

    with monkeypatch.context() as m:
        m.setattr(AlertCenter, "_settle_all", disk_full)
        with pytest.raises(OSError):
            ac.to_signal("distributed_attack", "campaign")
    assert (where(ac)["both"], where(ac)["one"]) == ((MUTED, None), (MUTED, "both"))
    ac = AlertCenter(ac._store)                                     # the next start
    back = []
    assert ac.to_signal("distributed_attack", "campaign", Severity.LOW, [], back=back) == 0
    ac.correlate_all(Severity.LOW, [], back=back)
    one_ = by_key(ac)["one"]
    assert one_.status == ACTIVE and "Merged into" not in one_.fields and [a.key for a in back] == ["one"]
