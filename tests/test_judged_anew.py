"""An open alert judged anew (after an update, or by the command line's rescore): what it takes the place of goes where
a scan would send it - with the ties the new verdict brings, and with what the user switched off since the last scan.
Example data only."""
import json
from datetime import datetime, timedelta, timezone

from radar.alerts import ACTIVE, MERGED_KEY_FIELD, MUTED, AlertCenter
from radar.plugin_api import Severity
from radar.quiet import Quiet
from radar.store import Store
from test_read_again import ANNA, BOB, NOW, attacker, by_key, finding, invite, told


def test_a_reassessment_does_not_release_what_stays_in_an_alert_its_new_tie_keeps_on_screen():
    # c is merged into e (e takes its place); both seen. e is judged anew: its rule now rates it 10, but the new verdict
    # carries the known attacker address that ties it to Bob's earlier session theft - the tie raises it to High and
    # brings it back (announced). e is on screen at the end: c stays merged into it
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("b", 60, "session_theft", BOB, 3, keys=[attacker(3)])], quiet=[])
    told(ac, "signin_threats", [finding("c", 50, "distributed_attack", ANNA, 2)], quiet=[])
    told(ac, "signin_threats", [finding("e", 60, "password_spray", ANNA, 2, supersedes=["c"])], quiet=[])
    assert by_key(ac)["c"].fields.get(MERGED_KEY_FIELD) == "e"
    ac.mark_seen([a.id for a in by_key(ac).values()])
    back = []
    ac.replace_assessment(finding("e", 10, "password_spray", ANNA, 2, keys=[attacker(2)]), Severity.LOW, quiet=[],
                          back=back)
    after = by_key(ac)
    assert after["e"].status == ACTIVE and not after["e"].seen       # the tie brought it back
    assert after["c"].status == MUTED and after["c"].fields.get(MERGED_KEY_FIELD) == "e"
    assert [a.key for a in back] == ["e"]


def switched_off_since():
    """b and c open and seen; then the user switches b's rule off for Anna ("Don't remind me again"): no scan since."""
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("b", 69, "password_spray", ANNA, 2),
                                finding("c", 50, "distributed_attack", ANNA, 2)], quiet=[])
    ac.mark_seen([a.id for a in by_key(ac).values()])
    return ac, Quiet("password_spray", ANNA, NOW + timedelta(days=30), int(Severity.MEDIUM), datetime.now(timezone.utc))


def test_a_reassessment_handed_the_entries_does_not_merge_an_open_alert_into_one_switched_off_since():
    # b judged anew takes c's place - b is switched off now: c stays in the reminders as it was (not hidden in b, nor
    # brought back by the next scan)
    ac, entry = switched_off_since()
    ac.replace_assessment(finding("b", 69, "password_spray", ANNA, 2, supersedes=["c"]), Severity.LOW, quiet=[entry])
    c = by_key(ac)["c"]
    assert (c.status, c.seen, MERGED_KEY_FIELD in c.fields) == (ACTIVE, True, False)
    told(ac, "signin_threats", [], quiet=[entry])                   # the next scan
    c = by_key(ac)["c"]
    assert (c.status, c.seen, MERGED_KEY_FIELD in c.fields) == (ACTIVE, True, False)


def test_the_command_line_rescore_judges_with_what_the_user_switched_off(tmp_path, monkeypatch):
    # the same, by `RADAR rescore`: it hands the entries in the settings to the store, as a scan does
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import paths
    from radar.__main__ import cmd_rescore
    from radar.plugins.signin_threats.plugin import SignInThreatsPlugin

    paths.db_path().parent.mkdir(parents=True, exist_ok=True)
    ac = AlertCenter(Store(paths.db_path()))
    told(ac, "signin_threats", [finding("b", 69, "password_spray", ANNA, 2),
                                finding("c", 50, "distributed_attack", ANNA, 2)], quiet=[])
    ac.mark_seen([a.id for a in by_key(ac).values()])
    ac._store.close()
    entry = Quiet("password_spray", ANNA, NOW + timedelta(days=30), int(Severity.MEDIUM), datetime.now(timezone.utc))
    paths.config_path().write_text(json.dumps({"general": {"setup_done": True, "quiet_reminders": [entry.to_dict()]}}),
                                   encoding="utf-8")
    monkeypatch.setattr(SignInThreatsPlugin, "reevaluate", lambda self, ctx, hours: [
        finding("b", 69, "password_spray", ANNA, 2, supersedes=["c"])])
    assert cmd_rescore(72) == 0
    store = Store(paths.db_path())
    try:
        c = by_key(AlertCenter(store))["c"]
        assert (c.status, c.seen, MERGED_KEY_FIELD in c.fields) == (ACTIVE, True, False)
    finally:
        store.close()


def test_a_reassessment_not_handed_the_entries_judges_by_those_the_last_scan_was_handed():
    # h is switched off since x was merged into it: the scan that was handed the entry brought x back. Judged anew
    # without the entries (none handed: the store takes those the last scan was handed), h - switched off by them,
    # though no note says so yet - takes nothing in
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("x", 50, "distributed_attack", BOB, 1)], quiet=[])
    told(ac, "signin_threats", [finding("h", 60, "session_theft", ANNA, 1, supersedes=["x"])], quiet=[])
    assert by_key(ac)["x"].status == MUTED
    entry = Quiet("session_theft", ANNA, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(minutes=1))
    told(ac, "signin_threats", [finding("z", 50, "other", "carol@contoso.com", 1)], quiet=[entry])
    assert by_key(ac)["x"].status == ACTIVE                         # h is switched off: x is back
    ac.replace_assessment(finding("h", 65, "session_theft", ANNA, 1, supersedes=["x"]))
    assert by_key(ac)["x"].status == ACTIVE and MERGED_KEY_FIELD not in by_key(ac)["x"].fields


def test_a_signal_a_reassessment_brings_up_and_takes_in_at_once_is_not_handed_back_to_be_announced():
    # Anna's invite is context (her alert is Low). Judged anew, her alert is Medium - the invite's partner - and takes
    # the invite's place: the invite comes up and goes into it in one go. What a reassessment hands back to be
    # announced is what is in the reminders: not the invite
    ac = AlertCenter(Store(":memory:"))
    told(ac, "signin_threats", [finding("a", 30, "session_theft", ANNA, 1)])
    told(ac, "directory_audit", [invite("j", 30, ANNA)])
    assert by_key(ac)["j"].status == MUTED
    back = []
    ac.replace_assessment(finding("a", 60, "session_theft", ANNA, 1, supersedes=["j"]), Severity.LOW, back=back)
    j = by_key(ac)["j"]
    assert j.status == MUTED and j.fields.get(MERGED_KEY_FIELD) == "a"
    assert back == []
