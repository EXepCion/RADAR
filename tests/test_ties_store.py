"""What the alert store does with ties (radar.ties): a finding's keys are kept with its alert for good, a tie is written
once on the later alert - also when the earlier step's log came later - and never taken back; the later alert's rating
follows from its ties, the same on every path that stores or judges it again and never twice; an alert a tie made
worse comes back. Purging an alert takes its keys and ties along; a database from before ties gets the two tables."""
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from earlier_version import HELPERS, earlier_version  # noqa: F401  (the release before, run side by side)
from radar import chains, ties
from radar import quiet as quiet_rules
from radar.alerts import ACTIVE, CHAINS_RETIRED, DISMISSED, MUTED, WORSE_BY, AlertCenter
from radar.plugin_api import Finding, ProofKey, Severity
from radar.store import Store

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
ANNA, BEN = "anna@contoso.com", "ben@contoso.com"
SESSION = "5f0c2a8e-1111-4a2b-9c3d-00000000000a"
HOTEL, OTHER = "198.51.100.23", "203.0.113.40"


def sev(score):
    return Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO


def finding(key, rule, score, hours_ago, user=ANNA, keys=(), **kw):
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=kw.pop("title", f"{rule}: {user}"),
                   occurred_at=NOW - timedelta(hours=hours_ago), fields=kw.pop("fields", {"User": user}),
                   subjects=kw.pop("subjects", [user]), factors=kw.pop("factors", [(score, f"rated {score}")]),
                   keys=list(keys), **kw)


def k(kind, value, own=False, source="sign-in", at=None):
    return ProofKey(kind, value, at, own, source)


def aitm(score=80):
    """An AiTM sign-in (stage 3), High, five hours ago."""
    return finding("aitm", "aitm_replay", score, 5, keys=[k("session", SESSION), k("address", HOTEL)],
                   title="AiTM sign-in: anna")


def later(score=35, keys=None):
    """Half an hour after it, in the same session: a sensitive application (stage 4) - Low on its own."""
    return finding("later", "sensitive_app", score, 4.5,
                   keys=[k("session", SESSION, source="matched")] if keys is None else keys)


def center():
    return AlertCenter(Store(":memory:"))


def by_key(ac):
    return {a.key: a for a in ac.recent()}


def tie_lines(alert):
    return [t for _p, t in alert.factors if t.startswith(ties.TIE_PREFIX)]


# ======================================================================== keys
def test_a_findings_keys_are_kept_with_its_alert_and_only_ever_added_to():
    ac = center()
    at = NOW - timedelta(hours=3)
    ac.ingest("signin_threats", [finding("x", "new_country", 40, 3, keys=[k("session", SESSION.upper()), k("address", HOTEL, at=at)])],
              now=NOW)
    kept = {(x.kind, x.value): x for x in ac.keys_of("x")}
    assert set(kept) == {("session", SESSION), ("address", HOTEL)} and kept[("address", HOTEL)].at == at
    # judged again: what is new is added, nothing is taken away, a key seen again stays as it was first written
    ac.ingest("signin_threats", [finding("x", "new_country", 50, 3, keys=[k("address", HOTEL, own=True, at=at),
                                                                          k("address", OTHER)])], now=NOW)
    ac.replace_assessment(finding("x", "new_country", 30, 3))
    kept = {(x.kind, x.value): x for x in ac.keys_of("x")}
    assert set(kept) == {("session", SESSION), ("address", HOTEL), ("address", OTHER)} and not kept[("address", HOTEL)].own


# ======================================================================== ties
def test_a_tie_is_written_once_on_the_later_alert_and_never_taken_back():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    [tie] = ac.ties_of("later")
    assert (tie.alert_key, tie.earlier_key, tie.kind, tie.value, tie.text) == ("later", "aitm", "session", SESSION, "same session")
    assert tie.made_at == NOW
    assert ac.ties_of("aitm") == [] and ac.followers_of("aitm") == [tie]
    # judged again without the key, the earlier step again, a reassessment: the tie stays as it was written
    ac.ingest("signin_threats", [later(keys=[]), aitm()], now=NOW + timedelta(hours=1))
    ac.replace_assessment(later(score=30, keys=[]))
    assert ac.ties_of("later") == [tie]


def test_the_earlier_step_read_late_ties_the_later_alert_raises_it_and_shows_it_again():
    ac = center()
    ac.ingest("signin_threats", [later()], now=NOW)
    ac.mark_seen([by_key(ac)["later"].id])
    popped = ac.ingest("signin_threats", [aitm()], now=NOW + timedelta(minutes=30))     # its log came later
    assert [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]
    step = by_key(ac)["later"]
    assert step.score == 90 and step.severity == Severity.HIGH and step.base_severity == Severity.LOW and not step.seen
    assert {a.key for a in popped} == {"aitm", "later"}


def test_the_raise_is_applied_once_and_survives_every_path_that_stores_or_judges_the_alert_again():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)

    def check(score):
        step = by_key(ac)["later"]
        assert step.score == score and tie_lines(step) == ["Follows on from AiTM sign-in: anna (same session)"], step.factors
        return step

    check(90)                                                   # max(35, 80) + 10
    ac.ingest("signin_threats", [later()], now=NOW)             # the same again
    check(90)
    ac.ingest("signin_threats", [later(score=20)], now=NOW)     # lower: the explanation stays
    check(90)
    ac.ingest("signin_threats", [later(score=85)], now=NOW)     # higher than the earlier step: from its own score
    check(95)
    ac.replace_assessment(later(score=40))                      # reassessed lower: raised all the same
    check(90)
    revoked = Finding(key="rev", rule_id="session_revocations", severity=Severity.INFO, score=0, signal="sessions_revoked",
                      subjects=[ANNA], title=f"Sessions revoked: {ANNA}", occurred_at=NOW - timedelta(hours=4),
                      fields={"Account": ANNA, "Initiated by": "helpdesk@contoso.com"})
    ac.ingest("directory_audit", [revoked], now=NOW)
    step = check(75)                                            # the response takes its points off the raised score
    assert [p for p, t in step.factors if t.startswith("Response: ")] == [-15]
    ac.ingest("signin_threats", [later(), aitm()], now=NOW)
    step = check(75)
    ac.dismiss([step.id])
    ac.reactivate([step.id])
    check(75)


def test_the_later_alert_follows_the_earlier_steps_own_score_but_does_not_come_back_for_it():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    ac.dismiss([by_key(ac)["later"].id])
    ac.ingest("signin_threats", [aitm(score=95)], now=NOW)      # the earlier step is worse now: its own reminder says so
    step = by_key(ac)["later"]
    assert step.score == 100 and step.status == DISMISSED


@pytest.mark.parametrize("how", ["dismissed", "snoozed", "closed by RADAR"])
def test_an_alert_that_left_the_reminders_comes_back_when_an_earlier_step_turns_up(how):
    ac = center()
    ac.ingest("signin_threats", [later(score=30)], now=NOW - timedelta(days=10))
    step = by_key(ac)["later"]
    ac.mark_seen([step.id])
    if how == "dismissed":
        ac.dismiss([step.id])
    elif how == "snoozed":
        ac.snooze([step.id], 60 * 24 * 7, now=NOW)
    else:
        assert ac.close_stale(7, NOW) == 1
    popped = ac.ingest("signin_threats", [aitm()], now=NOW)
    step = by_key(ac)["later"]
    assert step.status == ACTIVE and not step.seen and step.snooze_until is None and step.score == 90
    assert "later" in {a.key for a in popped} and "Closed" not in step.fields
    ac.dismiss([step.id])                                       # dismissed again, with the story in view
    for _scan in range(2):
        ac.ingest("signin_threats", [aitm(), later(score=30)], now=NOW)
        assert by_key(ac)["later"].status == DISMISSED


def test_a_new_tie_that_adds_nothing_to_the_rating_brings_nothing_back():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    ac.dismiss([by_key(ac)["later"].id])
    pw = finding("pw", "password_not_completed", 50, 6, keys=[k("address", OTHER)])     # in time, but weaker
    ac.ingest("signin_threats", [pw], now=NOW)
    assert {t.earlier_key for t in ac.ties_of("later")} == {"aitm", "pw"}
    step = by_key(ac)["later"]
    assert step.score == 90 and step.status == DISMISSED


# ------------------------------------------------------------------------ a new tie: worse by the store's one rule
# A new tie brings an alert back with attention by the rule a finding does (alerts.WORSE_BY): the level it shows with
# the new tie is higher than the level it showed without it - or it showed High already and the new tie adds at least
# WORSE_BY. Points that move within a level below that are written (the score, the tie line: the card shows them), and
# the alert is not announced again for them.
def tied_afresh(later_score, earlier_score, status=ACTIVE, min_severity=Severity.LOW, before=()):
    """Ben's alert "x" rated ``later_score`` (with the earlier steps ``before`` in the same scan), seen - and dismissed
    where ``status`` says so; then Anna's alert "e" from two days ago turns up, rated ``earlier_score``: the same known
    attacker address, "x" follows on from it. Returns what that scan announced, and "x"."""
    ac = center()
    ac.ingest("signin_threats", [attacked("x", "session_theft", BEN, later_score, 24), *before], min_severity, now=NOW)
    x = by_key(ac)["x"]
    ac.mark_seen([x.id])
    if status == DISMISSED:
        ac.dismiss([x.id])
    announced = ac.ingest("signin_threats", [attacked("e", "password_spray", ANNA, earlier_score, 48)], min_severity,
                          now=NOW)
    assert "e" in [t.earlier_key for t in ac.ties_of("x")]
    return [a.key for a in announced], by_key(ac)["x"]


@pytest.mark.parametrize("status", [ACTIVE, DISMISSED])
def test_a_new_tie_that_raises_a_high_alert_by_fewer_than_ten_points_is_written_and_not_announced(status):
    # Ben's alert is High 95; the earlier step that turns up raises it to 100 (it is cut there): five points more,
    # no level higher - written with its tie line, not brought back, not announced
    announced, x = tied_afresh(95, 60, status)
    assert (x.score, x.severity, tie_lines(x)) == (100, Severity.HIGH, ["Follows on from password_spray (e) (the same "
                                                                        "known attacker address)"])
    assert "x" not in announced and (x.status, x.seen) == (status, True)


@pytest.mark.parametrize("status", [ACTIVE, DISMISSED])
def test_a_new_tie_that_raises_a_high_alert_past_an_earlier_tie_by_fewer_than_ten_points_is_not_announced(status):
    # Ben's alert is High 80 by a tie to Carl's brute force (70 + 10); the earlier step that turns up raises it to 85
    carl = finding("d", "brute_force", 70, 36, user="carl@contoso.com", title="brute_force (d)",
                   keys=[k("attacker", ATTACKER, at=NOW - timedelta(hours=36))])
    announced, x = tied_afresh(50, 75, status, before=[carl])
    assert (x.score, x.severity) == (85, Severity.HIGH)
    assert "x" not in announced and (x.status, x.seen) == (status, True)


@pytest.mark.parametrize("status", [ACTIVE, DISMISSED])
def test_a_new_tie_that_raises_an_alert_within_medium_brings_nothing_back(status):
    announced, x = tied_afresh(45, 40, status)                          # Medium 45 -> Medium 55
    assert (x.score, x.severity, len(tie_lines(x))) == (55, Severity.MEDIUM, 1)
    assert "x" not in announced and (x.status, x.seen) == (status, True)


def test_a_new_tie_that_raises_a_dismissed_medium_alert_to_high_brings_it_back_announced():
    announced, x = tied_afresh(55, 75, DISMISSED)                       # Medium 55 -> High 85
    assert (x.score, x.severity) == (85, Severity.HIGH)
    assert "x" in announced and (x.status, x.seen) == (ACTIVE, False)


@pytest.mark.parametrize("status", [ACTIVE, DISMISSED])
def test_a_new_tie_that_raises_a_high_alert_by_ten_points_brings_it_back_announced(status):
    announced, x = tied_afresh(80, 70, status)                          # High 80 -> High 90
    assert x.score == 80 + WORSE_BY
    assert "x" in announced and (x.status, x.seen) == (ACTIVE, False)


@pytest.mark.parametrize("min_severity, back", [(Severity.LOW, True), (Severity.MEDIUM, True), (Severity.HIGH, False)])
def test_a_new_tie_that_raises_a_low_alert_to_medium_brings_it_back_where_medium_is_announced(min_severity, back):
    announced, x = tied_afresh(30, 40, min_severity=min_severity)       # Low 30 -> Medium 50
    assert (x.score, x.severity) == (50, Severity.MEDIUM)
    assert ("x" in announced, x.status == ACTIVE and not x.seen) == (back, back)
    if not back:
        assert x.status == MUTED


def test_an_alert_a_new_tie_brings_back_is_not_hidden_in_an_alert_the_user_dismissed_in_the_same_scan():
    # the scan that brings it back (a tie made it worse) also reports a campaign - dismissed - that takes its place: it
    # is announced and stays, as one its own rule rates worse is merged only into an alert the scan announces too
    ac = center()
    ac.ingest("signin_threats", [later(score=30)], now=NOW - timedelta(days=10))
    ac.ingest("signin_threats", [finding("camp", "distributed_attack", 60, 4, title="campaign")], now=NOW - timedelta(days=1))
    step = by_key(ac)["later"]
    ac.mark_seen([step.id])
    ac.dismiss([step.id, by_key(ac)["camp"].id])

    def scan():
        return [aitm(), finding("camp", "distributed_attack", 60, 4, title="campaign", supersedes=["later"])]

    assert sorted(a.key for a in ac.ingest("signin_threats", scan(), now=NOW)) == ["aitm", "later"]
    step = by_key(ac)["later"]
    assert step.score == 90 and step.status == ACTIVE and not step.seen and "Merged into" not in step.fields
    assert ac.ingest("signin_threats", scan(), now=NOW) == [] and by_key(ac)["later"].status == ACTIVE


def test_dismissing_the_earlier_step_never_lowers_or_clears_the_later_one():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    ac.dismiss([by_key(ac)["aitm"].id])
    ac.ingest("signin_threats", [later(), aitm()], now=NOW + timedelta(hours=1))
    step = by_key(ac)["later"]
    assert step.score == 90 and step.status == ACTIVE and [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]


def test_a_rule_switched_off_for_the_account_keeps_a_raised_alert_quiet_up_to_the_severity_it_covers():
    covers = lambda level: quiet_rules.Quiet("sensitive_app", ANNA, NOW + timedelta(days=30), int(level), NOW)  # noqa: E731
    ac = center()
    ac.ingest("signin_threats", [later()], now=NOW, quiet=[covers(Severity.HIGH)])
    ac.ingest("signin_threats", [aitm()], now=NOW, quiet=[covers(Severity.HIGH)])
    step = by_key(ac)["later"]
    assert step.status == MUTED and step.score == 90
    ac = center()                                               # switched off up to Medium: High is worse, it comes up
    ac.ingest("signin_threats", [later()], now=NOW, quiet=[covers(Severity.MEDIUM)])
    assert by_key(ac)["later"].status == MUTED
    ac.ingest("signin_threats", [aitm()], now=NOW, quiet=[covers(Severity.MEDIUM)])
    step = by_key(ac)["later"]
    assert step.status == ACTIVE and quiet_rules.NOTE_FIELD not in step.fields


ATTACKER = "203.0.113.7"


def attacked(key, rule, user, score, hours_ago):
    """A finding that saw the same known attacker address as the others: the later follows on from the earlier."""
    return finding(key, rule, score, hours_ago, user=user, title=f"{rule} ({key})",
                   keys=[k("attacker", ATTACKER, at=NOW - timedelta(hours=hours_ago))])


@pytest.mark.parametrize("order", ["later-first", "earlier-first"])
def test_an_alert_switched_off_up_to_the_level_its_tie_gave_it_ends_the_same_whatever_the_order_and_the_same_scan_twice(
        order):
    # "x" (Ben) follows on from "e" (Anna): the same known attacker address. Its rule is switched off for Ben up to
    # Medium. Then "e" rises to 65: "x" follows to High, past what the entry covers - it is judged with "e" as the scan
    # stores it, whichever the scan reports first, and comes back announced once
    entry = quiet_rules.Quiet("session_theft", BEN, NOW + timedelta(days=30), int(Severity.MEDIUM), NOW - timedelta(days=1))
    ac = center()
    ac.ingest("signin_threats", [attacked("e", "password_spray", ANNA, 50, 72), attacked("x", "session_theft", BEN, 50, 48)],
              now=NOW, quiet=[entry])
    assert by_key(ac)["x"].status == MUTED and by_key(ac)["x"].score == 60
    found = [attacked("e", "password_spray", ANNA, 65, 72), attacked("x", "session_theft", BEN, 50, 48)]
    if order == "later-first":
        found.reverse()
    first = [a.key for a in ac.ingest("signin_threats", found, now=NOW, quiet=[entry])]
    x = by_key(ac)["x"]
    assert (first, x.status, x.severity, quiet_rules.NOTE_FIELD in x.fields) == (["x"], ACTIVE, Severity.HIGH, False)
    assert [a.key for a in ac.ingest("signin_threats", found, now=NOW, quiet=[entry])] == []


def test_the_last_of_three_steps_reported_first_is_judged_with_the_middle_one_as_the_scan_stores_it():
    # e -> x -> y: x shares one attacker address with e, y another with x only; y's rule is switched off for Carl up to
    # Medium. The scan rates x High and reports y first: y is judged with x's new rating - High, past the entry - and
    # comes back in this scan, as when the scan reports them in time order (every step after the first is put after
    # the one it follows on from, not only the first)
    carl, first, second = "carl@contoso.com", "203.0.113.7", "203.0.113.8"

    def step(key, rule, user, score, hours_ago, addresses):
        return finding(key, rule, score, hours_ago, user=user, title=f"{rule} ({key})",
                       keys=[k("attacker", a, at=NOW - timedelta(hours=hours_ago)) for a in addresses])

    entry = quiet_rules.Quiet("session_theft", carl, NOW + timedelta(days=30), int(Severity.MEDIUM), NOW - timedelta(days=5))
    for in_time_order in (True, False):
        ac = center()
        scan = [step("e", "password_spray", ANNA, 50, 72, [first]), step("x", "brute_force", BEN, 50, 48, [first, second]),
                step("y", "session_theft", carl, 40, 24, [second])]
        ac.ingest("signin_threats", scan, now=NOW, quiet=[entry])
        assert [t.earlier_key for t in ac.ties_of("y")] == ["x"] and by_key(ac)["y"].status == MUTED
        scan[1] = step("x", "brute_force", BEN, 75, 48, [first, second])
        announced = [a.key for a in ac.ingest("signin_threats", scan if in_time_order else scan[::-1], now=NOW,
                                              quiet=[entry])]
        y = by_key(ac)["y"]
        assert ("y" in announced, y.status, y.severity) == (True, ACTIVE, Severity.HIGH), in_time_order


@pytest.mark.parametrize("earlier", [30, 85], ids=["tie-raises-it", "tie-adds-nothing"])
def test_the_same_scan_twice_judges_an_alert_read_lower_than_its_rule_rated_it_as_it_shows(earlier):
    # "a" (Ben) is High - its rule rated it 85 (100: no tie can raise it). "Don't remind me again" for its rule and Ben,
    # up to Low. The scan reads "a" at 30 (it keeps its rating of 85: the higher one) and the step it follows on from
    # (the same known attacker address): the tie is made in the first run, read in the second. Both judge "a" as it
    # shows - High, not switched off: no note, the second run changes nothing
    own = 85 if earlier == 30 else 100
    entry = quiet_rules.Quiet("password_spray", BEN, NOW + timedelta(days=30), int(Severity.LOW), NOW - timedelta(days=1))
    ac = center()
    ac.ingest("signin_threats", [attacked("a", "password_spray", BEN, own, 24)], now=NOW, quiet=[])
    found = [attacked("a", "password_spray", BEN, 30, 24), attacked("e", "distributed_attack", ANNA, earlier, 48)]
    ac.ingest("signin_threats", found, now=NOW, quiet=[entry])
    first = by_key(ac)["a"]
    assert [t.earlier_key for t in ac.ties_of("a")] == ["e"]
    assert (first.severity, quiet_rules.NOTE_FIELD in first.fields) == (Severity.HIGH, False)
    ac.ingest("signin_threats", found, now=NOW, quiet=[entry])
    again = by_key(ac)["a"]
    assert (again.status, again.fields, again.score) == (first.status, first.fields, first.score)


def test_an_alert_read_lower_than_its_rule_rated_it_is_judged_by_the_rating_it_keeps():
    # High (80) on record; the rule is switched off for Anna up to Medium (an entry made from a Medium alert of the
    # rule). A finding at 50 changes nothing of its rating: it is no more switched off than it was - no note
    entry = quiet_rules.Quiet("sensitive_app", ANNA, NOW + timedelta(days=30), int(Severity.MEDIUM), NOW - timedelta(days=1))
    ac = center()
    ac.ingest("signin_threats", [finding("s", "sensitive_app", 80, 5)], now=NOW, quiet=[entry])
    for _scan in range(2):
        ac.ingest("signin_threats", [finding("s", "sensitive_app", 50, 5)], now=NOW, quiet=[entry])
        s = by_key(ac)["s"]
        assert (s.status, s.severity, quiet_rules.NOTE_FIELD in s.fields) == (ACTIVE, Severity.HIGH, False)


def test_a_new_tie_is_judged_against_an_entry_at_the_level_the_ties_give_not_what_a_response_made_of_it():
    # Anna's spray (Medium) was answered - her account disabled: it shows Low, and the user dismissed it. Its rule is
    # switched off for Anna up to Medium. Ben's earlier session theft turns up (the same known attacker address): the
    # tie raises the spray to High - judged as a scan judges it, without what the response took off: past what the
    # entry covers, it comes back
    entry = quiet_rules.Quiet("password_spray", ANNA, NOW + timedelta(days=30), int(Severity.MEDIUM), NOW - timedelta(days=1))
    disabled = Finding(key="disabled|anna", rule_id="account_changes", severity=Severity.INFO, score=0,
                       title=f"Account disabled: {ANNA}", signal="account_disabled", subjects=[ANNA],
                       fields={"User": ANNA, "Initiated by": "admin@contoso.com"}, occurred_at=NOW - timedelta(hours=12))
    ac = center()
    ac.ingest("signin_threats", [attacked("e", "password_spray", ANNA, 55, 48)], now=NOW, quiet=[])
    ac.ingest("directory_audit", [disabled], now=NOW, quiet=[])
    e = by_key(ac)["e"]
    assert (e.severity, e.base_severity) == (Severity.LOW, Severity.MEDIUM)             # (the response lowered it)
    ac.dismiss([e.id])
    announced = [a.key for a in ac.ingest("signin_threats", [attacked("b", "session_theft", BEN, 60, 72)], now=NOW,
                                          quiet=[entry])]
    e = by_key(ac)["e"]
    assert [t.earlier_key for t in ac.ties_of("e")] == ["b"]
    assert "e" in announced and e.status == ACTIVE and quiet_rules.NOTE_FIELD not in e.fields


class Settings:
    """The settings file, as far as radar.quiet reads and writes it."""

    def __init__(self):
        self.values = {}

    def get(self, *key, default=None):
        return self.values.get(key, default)

    def set(self, *key, value):
        self.values[key] = value


def disabled(user=ANNA):
    """The account disabled twelve hours ago: a response on record to what it did since the day before."""
    return Finding(key=f"disabled|{user}", rule_id="account_changes", severity=Severity.INFO, score=0,
                   title=f"Account disabled: {user}", signal="account_disabled", subjects=[user],
                   fields={"User": user, "Initiated by": "admin@contoso.com"}, occurred_at=NOW - timedelta(hours=12))


def answered_spray(score=45):
    """Anna's spray (its rule rates it Medium), answered - her account disabled: it shows Low."""
    ac = center()
    ac.ingest("signin_threats", [attacked("e", "password_spray", ANNA, score, 48)], now=NOW, quiet=[])
    ac.ingest("directory_audit", [disabled()], now=NOW, quiet=[])
    return ac


def test_an_alert_switched_off_from_its_own_card_does_not_come_back_for_a_tie_that_leaves_it_at_the_level_it_showed():
    # Anna's spray shows Low (a response took off what its rule gave it). The user clicks "Don't remind again" on it:
    # the entry covers what the store judges it at (radar.quiet.add: Alert.quiet_level - Medium, its rule's level, not
    # the Low the response made of it), the alert is dismissed. Then Ben's earlier session theft turns up - the same
    # attacker address: the tie raises the spray, but no further than Medium (it still shows Low). Not worse than the
    # level it was switched off at: it stays dismissed. (Made at the level shown - Low - and judged at Medium, the entry
    # let it come back, at Low.)
    ac = answered_spray()
    e = by_key(ac)["e"]
    assert (e.severity, e.base_severity) == (Severity.LOW, Severity.MEDIUM)
    cfg = Settings()
    entry = quiet_rules.add(cfg, e, ANNA, 30, now=NOW - timedelta(minutes=5))
    assert (entry.severity, entry.shown) == (int(Severity.MEDIUM), False)
    ac.dismiss_shown([e])
    announced = [a.key for a in ac.ingest("signin_threats", [attacked("b", "session_theft", BEN, 40, 72)], now=NOW,
                                          quiet=quiet_rules.active(cfg, NOW))]
    e = by_key(ac)["e"]
    assert [t.earlier_key for t in ac.ties_of("e")] == ["b"] and e.severity == Severity.LOW   # (tied; still Low)
    assert "e" not in announced and e.status == DISMISSED


# the release before and this version, side by side: an answered alert switched off from its card there
ANSWERED = '''
from radar import quiet as quiet_rules
from radar.plugin_api import ProofKey

THEN = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


class Settings:
    def __init__(self):
        self.values = {}

    def get(self, *key, default=None):
        return self.values.get(key, default)

    def set(self, *key, value):
        self.values[key] = value


def attacked(key, rule, user, score, hours_ago):
    """A finding that saw the known attacker address 203.0.113.7."""
    at = THEN - timedelta(hours=hours_ago)
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=f"{rule} ({key})", occurred_at=at,
                   fields={"User": user}, subjects=[user], factors=[(score, f"rated {score}")],
                   keys=[ProofKey("attacker", "203.0.113.7", at, False, "sign-in")])


def switched_off_answered(ac):
    """Anna's spray, answered (her account disabled: it shows Low), switched off from its card (App.quiet_alert: the
    entry - as the settings file keeps it - and the alert dismissed)."""
    ac.ingest("signin_threats", [attacked("e", "password_spray", ANNA, 45, 48)], Severity.LOW, now=THEN)
    ac.ingest("directory_audit", [Finding(key="disabled|anna", rule_id="account_changes", severity=Severity.INFO,
                                          score=0, title="Account disabled: anna", signal="account_disabled",
                                          subjects=[ANNA], fields={"User": ANNA, "Initiated by": "admin@contoso.com"},
                                          occurred_at=THEN - timedelta(hours=12))], Severity.LOW, now=THEN)
    e = by_key(ac)["e"]
    assert (e.severity, e.base_severity) == (Severity.LOW, Severity.MEDIUM), (e.severity, e.base_severity)
    entry = quiet_rules.add(Settings(), e, ANNA, 30, now=THEN - timedelta(minutes=5))
    ac.dismiss_shown([e])
    return entry.to_dict()


def ben_scan(ac, entry):
    """The next scan: Bob's session theft, before Anna's spray, from the same address. What it announces, and the spray."""
    told = [a.key for a in ac.ingest("signin_threats", [attacked("b", "session_theft", BOB, 40, 72)], Severity.LOW,
                                     now=THEN + timedelta(hours=1), quiet=[Quiet.from_dict(entry)])]
    e = by_key(ac)["e"]
    return [told, e.status, int(e.severity), [t.earlier_key for t in ac.ties_of("e")]]
'''
answered: dict = {}
exec(HELPERS + ANSWERED, answered)  # noqa: S102  (the same definitions as the release before is run with)


def test_an_entry_the_release_before_made_from_an_answered_alert_keeps_it_dismissed_for_a_tie_after_the_update(
        earlier_version, tmp_path):  # noqa: F811
    # 1.0.15: Anna's spray (Medium by its rule) shows Low - her account was disabled. "Don't remind again" on its card
    # made the entry at the level shown: Low. A new tie that leaves the spray at Low did not bring it back there (1.0.15
    # judged a new tie at the level shown). After the update the entry is the same text in the settings file: the first
    # start and the same scan on the same store keep the spray dismissed here too - nothing comes back for the update
    db = tmp_path / "radar.db"
    made = earlier_version(ANSWERED + "\nprint(json.dumps(switched_off_answered(AlertCenter(Store(sys.argv[1])))))\n", db)
    assert made["severity"] == int(Severity.LOW) and quiet_rules.LEVEL_KEY not in made    # (made at the level shown)
    copy = tmp_path / "copy.db"
    copy.write_bytes(db.read_bytes())
    was = earlier_version(ANSWERED + f"\nprint(json.dumps(ben_scan(AlertCenter(Store(sys.argv[1])), {made!r})))\n", copy)
    assert was == [["b"], DISMISSED, int(Severity.LOW), ["b"]]
    entry = quiet_rules.Quiet.from_dict(made)                            # (read from the settings file)
    assert entry.shown and entry.severity == int(Severity.LOW)
    ac = AlertCenter(Store(str(db)))                                     # the update: the first start of this version
    back = []
    ac.relink_responses()
    ac.correlate_all(Severity.LOW, [entry], back=back)
    assert back == [] and by_key(ac)["e"].status == DISMISSED
    assert answered["ben_scan"](ac, made) == was                         # ... and its first scan
    # (the same entry made by this version - at the level the store judges it at - keeps it dismissed as well)
    ac = AlertCenter(Store(":memory:"))
    entry = answered["switched_off_answered"](ac)
    assert (entry["severity"], entry[quiet_rules.LEVEL_KEY]) == (int(Severity.MEDIUM), quiet_rules.RATED)
    assert answered["ben_scan"](ac, entry) == was


def test_a_low_alert_a_tie_raised_is_not_closed_as_a_low_one():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later(), finding("plain", "legacy_auth", 30, 4, user=BEN)],
              now=NOW - timedelta(days=10))
    ac.mark_seen([a.id for a in ac.recent()])
    assert ac.close_stale(7, NOW) == 1
    assert by_key(ac)["plain"].status == DISMISSED and by_key(ac)["later"].status == ACTIVE


def test_a_consent_that_follows_on_and_has_a_partner_keeps_one_rating_whose_points_add_up():
    theft = finding("theft", "session_theft", 75, 5, keys=[k("session", SESSION)], title="Session theft: anna")
    consent = finding("consent", "consent_grant", 30, 4, keys=[k("session", SESSION, source="matched")],
                      signal="app_consent", title="Consent: anna")
    ac = center()
    popped = ac.ingest("signin_threats", [theft, consent], now=NOW)
    first = by_key(ac)["consent"]
    assert "consent" in [a.key for a in popped] and first.status == ACTIVE
    # 75 + 10 - the alert it follows on from is no partner as well: it would raise it twice
    assert first.score == 85 and sum(p for p, _t in first.factors) == 85
    assert [p for p, t in first.factors if t.startswith(ties.TIE_PREFIX)] == [55] and not first.fields.get("Correlated with")
    assert ties.own_score(first.score, first.factors) == 30 and first.severity == Severity.HIGH
    for _scan in range(3):                                                             # the next scans: the same
        ac.ingest("signin_threats", [theft, consent], now=NOW)
        again = by_key(ac)["consent"]
        assert (again.score, again.factors, again.status) == (first.score, first.factors, ACTIVE)


# ======================================================================== removing
def test_purging_an_alert_removes_its_keys_and_its_ties():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW - timedelta(days=100))
    ac.dismiss([by_key(ac)["aitm"].id])
    # the open reminder "later" stands on it: its story keeps its first step
    assert ac.purge(90, now=NOW) == 0
    assert ac.keys_of("aitm") and [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]
    ac.dismiss([by_key(ac)["later"].id])
    assert ac.purge(90, now=NOW) == 2
    assert ac.keys_of("aitm") == [] and ac.keys_of("later") == [] and ac.ties_of("later") == []
    count = lambda table: ac._store.query_one(f"SELECT COUNT(*) AS n FROM {table}")["n"]  # noqa: E731
    assert count("alert_keys") == 0 and count("alert_ties") == 0


def test_a_database_from_before_ties_gets_the_two_tables(tmp_path):
    path = tmp_path / "radar.db"
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, plugin_id TEXT NOT NULL,
            rule_id TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL, title TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '', fields TEXT NOT NULL DEFAULT '{}',
            evidence TEXT NOT NULL DEFAULT '[]', links TEXT NOT NULL DEFAULT '[]', occurred_at TEXT,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL, snooze_until TEXT, dismissed_at TEXT);
        CREATE TABLE kv (namespace TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (namespace, key));
    """)
    old = (NOW - timedelta(hours=8)).isoformat()
    con.execute("INSERT INTO alerts(key, plugin_id, rule_id, severity, title, occurred_at, first_seen, last_seen, status) "
                "VALUES('old', 'signin_threats', 'password_not_completed', 2, 'Password known: anna', ?, ?, ?, 'active')",
                (old, old, old))
    con.commit()
    con.close()
    store = Store(path)
    try:
        tables = {r["name"] for r in store.query("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"alert_keys", "alert_ties"} <= tables
        assert [r["name"] for r in store.query("PRAGMA table_info(alert_keys)")] == ["alert_key", "kind", "value", "at", "own", "source"]
        assert [r["name"] for r in store.query("PRAGMA table_info(alert_ties)")] == \
            ["alert_key", "earlier_key", "kind", "value", "text", "made_at"]
        ac = AlertCenter(store)
        ac.ingest("signin_threats", [aitm(), later()], now=NOW)
        assert [t.earlier_key for t in ac.ties_of("later")] == ["aitm"] and by_key(ac)["old"].status == ACTIVE
    finally:
        store.close()


# ======================================================================== reading
def test_the_story_is_the_alert_and_what_it_follows_on_from_oldest_first_with_the_ties_of_each():
    ac = center()
    pw = finding("pw", "password_not_completed", 50, 8, keys=[k("address", OTHER)])
    ac.ingest("signin_threats", [pw, aitm(), later()], now=NOW)
    story = ac.story(by_key(ac)["later"])
    assert [s.alert.key for s in story] == ["pw", "aitm", "later"]
    assert story[0].ties == [] and [(t.earlier_key, t.kind) for t in story[1].ties] == [("pw", ties.IN_TIME)]
    assert {(t.earlier_key, t.kind) for t in story[2].ties} == {("aitm", "session"), ("pw", ties.IN_TIME)}
    assert by_key(ac)["later"].score == 90                      # the strongest tie rates it
    # a tie the other way round (written by hand: the store never makes one) does not send it round in circles
    ac._store.execute("INSERT INTO alert_ties(alert_key, earlier_key, kind, value, text, made_at) VALUES(?,?,?,?,?,?)",
                      ("pw", "later", "session", SESSION, "same session", NOW.isoformat()))
    assert [s.alert.key for s in ac.story(by_key(ac)["later"])] == ["pw", "aitm", "later"]
    assert {s.alert.key for s in ac.story(by_key(ac)["aitm"])} == {"pw", "aitm", "later"}


def test_a_story_has_at_most_ten_steps():
    ac = center()
    people = [f"user{i}@contoso.com" for i in range(12)]
    ac.ingest("signin_threats", [finding(f"s{i}", "new_country", 40, 12 - i, user=p) for i, p in enumerate(people)], now=NOW)
    for i in range(1, 12):
        ac._store.execute("INSERT INTO alert_ties(alert_key, earlier_key, kind, value, text, made_at) VALUES(?,?,?,?,?,?)",
                          (f"s{i}", f"s{i - 1}", "address", HOTEL, "same address, new to the account", NOW.isoformat()))
    story = ac.story(by_key(ac)["s11"])
    assert len(story) == 10 and [s.alert.key for s in story] == [f"s{i}" for i in range(2, 12)]


def test_repeated_finds_earlier_alerts_of_the_same_rule_about_the_same_account_within_30_days():
    ac = center()
    ac.ingest("signin_threats", [finding("nc40", "new_country", 40, 24 * 40), finding("nc20", "new_country", 40, 24 * 20),
                                 finding("nc5", "new_country", 40, 24 * 5), finding("now", "new_country", 40, 1),
                                 finding("ben", "new_country", 40, 24 * 3, user=BEN),
                                 finding("other", "risky_signin", 40, 24 * 2)], now=NOW)
    current = by_key(ac)["now"]
    assert [a.key for a in ac.earlier_same(current)] == ["nc20", "nc5"]
    assert [a.key for a in ac.earlier_same(current, days=10)] == ["nc5"]
    assert ac.earlier_same(by_key(ac)["nc40"]) == []


# ======================================================================== attack chains are no more
def test_attack_chain_alerts_still_open_are_dismissed_once_with_a_note_the_rest_stays_as_it_is():
    ac = center()
    chain = lambda key: Finding(key=key, rule_id="attack_chain", severity=Severity.HIGH, score=80,  # noqa: E731
                                title=f"Possible attack chain: {ANNA} ({key})", occurred_at=NOW - timedelta(days=1),
                                fields={"Account": ANNA})
    ac.ingest(chains.CHAIN_PLUGIN, [chain("open"), chain("snoozed"), chain("dismissed")], now=NOW)
    ac.snooze([by_key(ac)["snoozed"].id], 60)
    ac.dismiss([by_key(ac)["dismissed"].id])
    before = by_key(ac)["dismissed"]
    assert ac.retire_chains(now=NOW) == 2
    after = by_key(ac)
    for key in ("open", "snoozed"):
        assert after[key].status == DISMISSED and after[key].fields["Closed"] == CHAINS_RETIRED
        assert after[key].dismissed_at == NOW and after[key].snooze_until is None
    assert (after["dismissed"].fields, after["dismissed"].dismissed_at) == (before.fields, before.dismissed_at)
    assert ac.retire_chains(now=NOW) == 0


# ------------------------------------------------------------------ the update to the version with ties
def old_database(path, *rows):
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, plugin_id TEXT NOT NULL,
            rule_id TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL, title TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '', fields TEXT NOT NULL DEFAULT '{}',
            evidence TEXT NOT NULL DEFAULT '[]', links TEXT NOT NULL DEFAULT '[]', occurred_at TEXT,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL, snooze_until TEXT, dismissed_at TEXT,
            score INTEGER NOT NULL DEFAULT 0, factors TEXT NOT NULL DEFAULT '[]', seen_at TEXT,
            subjects TEXT NOT NULL DEFAULT '[]', signal TEXT NOT NULL DEFAULT '');
        CREATE TABLE kv (namespace TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (namespace, key));
    """)
    for key, rule, score, hours_ago in rows:
        when = (NOW - timedelta(hours=hours_ago)).isoformat()
        con.execute("INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, occurred_at, first_seen, last_seen, "
                    "status, dismissed_at, score, factors, seen_at, subjects) VALUES(?, 'signin_threats', ?, ?, ?, ?, ?, ?, ?, "
                    "'dismissed', ?, ?, ?, ?, ?)",
                    (key, rule, int(sev(score)), f"{rule}: anna", '{"User": "anna@contoso.com"}', when, when, when, when,
                     score, f'[[{score}, "rated {score}"]]', when, '["anna@contoso.com"]'))
    con.commit()
    con.close()


def test_an_alert_from_before_the_update_is_tied_and_rated_but_not_brought_back(tmp_path):
    """The first scans after the update judge the last days again and find ties among alerts that were dismissed long
    ago: they are written down and rated - a reminder comes back only for what happened after the update."""
    path = tmp_path / "radar.db"
    old_database(path, ("later", "sensitive_app", 35, 4.5))
    store = Store(path)
    try:
        since = store.kv_get("core", "ties_since")
        assert since is not None and datetime.fromisoformat(since) > NOW        # the moment of the update, written once
        ac = AlertCenter(store)
        assert [a.key for a in ac.ingest("signin_threats", [later(), aitm()], now=NOW)] == ["aitm"]  # only the new one
        a = by_key(ac)
        assert [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]
        assert a["later"].score == 90 and a["later"].status == DISMISSED          # rated, and left where it was
        # what happens after the update comes back as always
        store.kv_set("core", "ties_since", (NOW - timedelta(hours=10)).isoformat())
        ac.ingest("signin_threats", [finding("pw", "password_not_completed", 60, 6, keys=[k("session", SESSION)])], now=NOW)
        ac.dismiss([by_key(ac)["aitm"].id])
        assert Store(path).kv_get("core", "ties_since") == (NOW - timedelta(hours=10)).isoformat()   # never moved
    finally:
        store.close()


def test_what_happened_before_the_update_but_is_read_after_it_comes_up(tmp_path):
    """RADAR was off for days and is updated: the backlog it then reads happened before the update - its alerts are
    new all the same, and one that follows on from another is a reminder."""
    path = tmp_path / "radar.db"
    old_database(path, ("old", "new_country", 40, 300))
    store = Store(path)
    try:
        store.kv_set("core", "ties_since", (NOW - timedelta(minutes=5)).isoformat())   # updated five minutes ago
        ac = AlertCenter(store)
        ac.ingest("signin_threats", [aitm()], now=NOW)                                # (five hours ago)
        ac.ingest("signin_threats", [later(score=20)], now=NOW)                       # on its own: logged only
        a = by_key(ac)["later"]
        assert a.score == 90 and a.status == ACTIVE and tie_lines(a)
    finally:
        store.close()


def test_a_new_database_has_no_such_moment_and_brings_back_as_always():
    ac = center()
    assert ac._store.kv_get("core", "ties_since") is None
    ac.ingest("signin_threats", [later()], now=NOW)
    ac.dismiss([by_key(ac)["later"].id])
    ac.ingest("signin_threats", [aitm()], now=NOW)
    assert by_key(ac)["later"].status == ACTIVE


# ======================================================================== a device the organisation enrolled
DEVICE = "0a1b2c3d-2222-4e5f-8a9b-00000000000d"


def registered():
    """The audit log's "device registered" (stage 5 would be persistence - here: Low, a day ago)."""
    return finding("devreg", "device_registration", 30, 24, keys=[k("device", DEVICE, source="registered")],
                   title="Device registered by anna: LAPTOP-NEW")


def from_the_device():
    return finding("abroad", "new_country", 50, 2, keys=[k("device", DEVICE), k("address", OTHER)])


def test_a_sign_in_from_a_device_registered_then_follows_on_from_its_registration():
    ac = center()
    ac.ingest("directory_audit", [registered()], now=NOW)
    ac.ingest("signin_threats", [from_the_device()], now=NOW)
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("abroad")] == [("devreg", "device")]


def test_a_device_the_organisation_enrolled_ties_nothing_whichever_alert_says_so():
    """The audit log's registration does not know the device was enrolled; the enrolment's own record does."""
    ac = center()
    ac.ingest("directory_audit", [registered()], now=NOW)
    ac.ingest("signin_threats", [finding("enrol", "device_enrolment", 0, 23, keys=[k("device", DEVICE, own=True, source="registered")],
                                         title="Device enrolled by anna: LAPTOP-NEW")], now=NOW)
    ac.ingest("signin_threats", [from_the_device()], now=NOW)
    assert ac.ties_of("abroad") == [] and tie_lines(by_key(ac)["abroad"]) == []

