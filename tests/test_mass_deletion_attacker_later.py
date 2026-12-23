"""A mass deletion is the alert of an actor's day (docs/DETECTION.md: "Many objects deleted at once (mass_deletion, per
actor and day)"), and an alert of a day counts a known attacker address its actor acted from that day also when the
address is proven an attacker's only afterwards, from the next scan on (docs/DETECTION.md, audit watch, "From where").
Where the day's deletions were read by scans before the proof, the day is made again from what those scans kept
(state "deletions") and rated as one scan of the whole day after the proof rates it: the same score, level, reasons and
named address, however the scans fell - the points once, also when a scan reads a further deletion of that day. Made-up
data only (contoso.com, documentation addresses)."""
import logging
from datetime import timedelta

import pytest

from radar.alerts import ACTIVE, DISMISSED
from radar.plugin_api import PluginState, Severity
from radar.plugins.directory_audit import DirectoryAuditPlugin
from scan_cuts_audit import Runner, World, differences, every, local, make, one_scan, role, run, user
from test_scan_cuts_audit import check

DAY = (2026, 11, 3)
CLEANER = "cleanup@contoso.com"
EVIL = "203.0.113.66"        # an address the sign-in checks prove an attacker's
EVIL_TOO = "203.0.113.7"     # ... and another one (sorts after EVIL as text)
OFFICE = "198.51.100.10"
KEY = f"diraudit|mass_deletion|{CLEANER}|2026-11-03"
KEPT = f"{CLEANER}|2026-11-03"   # the day in the state "deletions"
#: what an alert of one actor's day says, as delivered: all of it but the evidence rows (a day made again from what was
#: kept brings none: it brings back nothing the alert holds)
TOLD = ("rule", "severity", "score", "title", "summary", "fields", "factors", "signal", "occurred", "subjects")


def t(hour, minute=0):
    return local(*DAY, hour, minute)


def deleted(i, at, name, ip=EVIL):
    return make(i, "Delete user", at=at, who=CLEANER, ip=ip, category="UserManagement",
                targets=[user(f"{name}@contoso.com")])


def five(ip=EVIL, count=5):
    """Five accounts deleted by one actor at 12:00-12:16 (the limit: 5 accounts a day - Medium, 50)."""
    return [deleted(10 + k, t(12, 0) + timedelta(minutes=4 * k), f"leaver{k}", ip) for k in range(count)]


def attacker_lines(factors) -> int:
    return sum("known attacker address" in str(text) for _points, text in factors)


def proven(at, address=EVIL):
    return [(address, at, "a stolen session")]


def alert_id(runner: Runner) -> int:
    return runner.store.query_one("SELECT id FROM alerts WHERE key=?", (KEY,))["id"]


# ------------------------------------------------------------------- proven afterwards: as one scan after the proof
def test_a_mass_deletion_counts_an_attacker_address_proven_afterwards_however_the_scans_fell(tmp_path):
    # The deletions made from an address the sign-in checks prove an attacker's three hours later: one scan after the
    # proof names the address (+30) - so do scans every 15 minutes, which read the deletions before the proof
    world = World(five(), busy=True, hostile=proven(t(15, 0)))
    end = world.end() + timedelta(hours=2)
    one = run(world, one_scan(world, end), tmp_path / "one")
    cut = run(world, every(world, 15, 3, end), tmp_path / "cut")
    said = [r.end["alerts"][KEY]["fields"].get("Known attacker address", "") for r in (one, cut)]
    scores = [r.end["alerts"][KEY]["score"] for r in (one, cut)]
    assert said[0].startswith(EVIL)                       # one scan after the proof: named, +30
    assert said[1].startswith(EVIL), (said, scores)       # scans every 15 minutes: named too


@pytest.mark.parametrize("busy", [False, True], ids=["quiet tenant", "busy tenant"])
def test_one_scan_and_many_scans_end_with_the_same_mass_deletion_alert(tmp_path, busy):
    # every cut of test_scan_cuts_audit (every 15 minutes at three phases, a scan right after each listing, seeded):
    # the end state is the one-scan run's, an alert is announced again only rated worse, a scan that reads nothing new
    # changes nothing. In a quiet tenant the scan after the proof reads no entry at all.
    world = World(five(), busy=busy, hostile=proven(t(15, 0)))
    one = check(world, tmp_path)
    alert = one.end["alerts"][KEY]
    assert (alert["score"], alert["severity"]) == (80, Severity.HIGH)
    assert alert["fields"]["Known attacker address"].startswith(f"{EVIL} - a stolen session")
    assert attacker_lines(alert["factors"]) == 1


def test_radar_closed_and_started_again_between_the_scans_changes_nothing(tmp_path):
    # (what the day is made again from is what the scans kept - nothing of the running plug-in)
    world = World(five(), busy=True, hostile=proven(t(15, 0)))
    end = world.end() + timedelta(hours=2)
    scans = every(world, 15, 8, end)
    one = run(world, one_scan(world, end), tmp_path / "one")
    kept = run(world, scans, tmp_path / "kept")
    restarted = run(world, scans, tmp_path / "restarted", restarts=set(range(len(scans))))
    assert differences(one.end, restarted.end) == [] and differences(kept.end, restarted.end) == []
    assert [s.announced for s in kept.scans] == [s.announced for s in restarted.scans]


def test_the_day_made_again_tells_what_one_scan_of_the_whole_day_tells(tmp_path):
    # the finding as delivered: score, level, reasons, the fields that name the address, title, summary, when it began -
    # all but the evidence rows, of which the day made again has none (the alert holds them from the scans before)
    world = World(five(), busy=True, hostile=proven(t(15, 0)))
    end = world.end() + timedelta(hours=2)
    one = run(world, one_scan(world, end), tmp_path / "one")
    cut = run(world, every(world, 15, 3, end), tmp_path / "cut")
    whole = one.scans[-1].found[KEY]
    made = [s for s in cut.scans if KEY in s.found and s.at > t(15, 0)]
    assert len(made) == 1, [s.at for s in made]                           # once: the scans after it bring nothing
    assert {k: made[0].found[KEY][k] for k in TOLD} == {k: whole[k] for k in TOLD}
    assert made[0].found[KEY]["evidence"] == [] and not made[0].found[KEY]["reopen"]
    assert len(cut.end["alerts"][KEY]["evidence"]) == len(one.end["alerts"][KEY]["evidence"]) == 5
    assert cut.state["deletions"][KEPT]["attacker"] == {EVIL: whole["fields"]["Known attacker address"].split(" - ", 1)[1]}


def test_a_second_address_proven_later_is_named_too_and_the_points_count_once(tmp_path):
    # deletions from two addresses; one proven at 15:00, the other at 16:00: the day is made again after each proof -
    # it names both, as one scan after both proofs does, and is 80 (the points once), not 110
    world = World(five(EVIL, 3) + [deleted(20 + k, t(12, 30) + timedelta(minutes=3 * k), f"mover{k}", EVIL_TOO)
                                   for k in range(2)],
                  busy=True, hostile=proven(t(15, 0)) + proven(t(16, 0), EVIL_TOO))
    one = check(world, tmp_path)
    alert = one.end["alerts"][KEY]
    assert alert["score"] == 80 and attacker_lines(alert["factors"]) == 1
    assert alert["fields"]["Known attacker address"].startswith(EVIL) and EVIL_TOO in alert["fields"][
        "Known attacker address"]


def test_four_deletions_from_an_address_proven_afterwards_are_no_alert(tmp_path):
    # one below the limit: the address proven an attacker's afterwards makes no alert of it - nor does one scan
    one = check(World(five(count=4), busy=True, hostile=proven(t(15, 0))), tmp_path)
    assert not [k for k in one.end["alerts"] if "mass_deletion" in k]


# ------------------------------------------------------------ a further deletion of that day: the points once
@pytest.mark.parametrize("at", [(15, 30), (14, 58)], ids=["read after the day was made again",
                                                          "read by the scan that reads the proof"])
def test_a_further_deletion_of_the_day_read_after_the_proof_counts_the_address_once(tmp_path, at):
    # a sixth account deleted - from the office - after the proof (half an hour later: the scan after the day was made
    # again reads it), or just before it (listed at 15:00: the scan that takes the proof reads it too). The day is 80:
    # 50 for six accounts and +30 once, whatever the cut
    world = World(five() + [deleted(30, t(*at), "leaver5", OFFICE)], busy=True, hostile=proven(t(15, 0)))
    one = check(world, tmp_path)
    alert = one.end["alerts"][KEY]
    assert alert["score"] == 80 and attacker_lines(alert["factors"]) == 1 and alert["fields"]["Deleted"] == "6 users"
    cut = run(world, every(world, 15, 3, world.end() + timedelta(hours=2)), tmp_path / "every15")
    told = [s.found[KEY] for s in cut.scans if KEY in s.found]
    assert all(f["score"] <= 80 and attacker_lines(f["factors"]) <= 1 for f in told), [f["factors"] for f in told]
    assert told[-1]["score"] == 80 and told[-1]["evidence"]                 # (the last: the sixth deletion read)


# ------------------------------------------------------------------ proven before the deletions: as before
def test_an_address_proven_before_the_deletions_rates_the_day_as_before_and_nothing_is_made_again(tmp_path):
    world = World(five(), busy=True, hostile=proven(t(9, 0)))
    one = check(world, tmp_path)
    alert = one.end["alerts"][KEY]
    assert alert["score"] == 80 and attacker_lines(alert["factors"]) == 1
    cut = run(world, every(world, 15, 3, world.end() + timedelta(hours=2)), tmp_path / "every15")
    # every finding of the day was made from deletions a scan read (none from what was kept): the scans that read
    # none of them deliver nothing
    told = [s.found[KEY] for s in cut.scans if KEY in s.found]
    assert told and all(f["evidence"] for f in told)
    assert cut.end["alerts"][KEY]["score"] == 80
    assert cut.state["deletions"][KEPT]["attacker"].keys() == {EVIL}


# ---------------------------------------------------------------------------------------- the rule switched off
def test_the_rule_switched_off_makes_nothing_again(tmp_path):
    # read while the rule is on (Medium, 50); switched off before the proof: the day is not made again
    world = World(five(), busy=True, hostile=proven(t(15, 0)))
    runner = Runner(world, tmp_path)
    try:
        for at in every(world, 15, 3, t(14, 45)):
            runner.scan(at)
        assert runner.statuses()[KEY][2] == 50
        runner.rules = frozenset(r.id for r in DirectoryAuditPlugin.rules
                                 if r.default_enabled and r.id != "mass_deletion")
        later = [runner.scan(t(15, 3) + timedelta(minutes=15 * k)) for k in range(4)]
        assert not [s for s in later if KEY in s.found]
        assert runner.statuses()[KEY][2] == 50
    finally:
        runner.close()


def test_the_rule_switched_off_throughout_raises_nothing(tmp_path):
    rules = frozenset(r.id for r in DirectoryAuditPlugin.rules if r.default_enabled and r.id != "mass_deletion")
    world = World(five(), busy=True, hostile=proven(t(15, 0)))
    cut = run(world, every(world, 15, 3, world.end() + timedelta(hours=2)), tmp_path, rules=rules)
    assert not [k for s in cut.scans for k in s.found if "mass_deletion" in k]
    assert "deletions" not in cut.state


# ----------------------------------------------------- what was kept cannot be used: let go, said, the scan goes on
def test_a_kept_day_that_cannot_be_made_again_is_let_go_said_once_and_the_scan_goes_on(tmp_path, caplog):
    # the day kept without when it began (a part an earlier build may not have kept): it cannot be made again. The scan
    # after the proof lets it go - said in the log - and goes on: the same actor's role day of that day is made again
    # and rated for the address (High). The scans after it do not try again.
    given = make(40, "Add member to role", at=t(12, 30), who=CLEANER, ip=OFFICE,
                 targets=[role("Global Administrator"), user("eve@contoso.com")])
    world = World(five() + [given], busy=True, hostile=proven(t(15, 0)))
    role_key = f"diraudit|role_assignment|{CLEANER}|2026-11-03"
    runner = Runner(world, tmp_path)
    try:
        for at in every(world, 15, 3, t(14, 45)):
            runner.scan(at)
        state = PluginState(runner.store, "directory_audit")
        kept = state.get("deletions")
        del kept[KEPT]["first"]
        state.set("deletions", kept)
        with caplog.at_level(logging.ERROR, logger="scan_cuts_audit"):
            after = runner.scan(t(15, 3))
        assert KEY not in after.found
        assert [r for r in caplog.records if "cannot be used; it is let go" in r.getMessage() and KEPT in r.getMessage()]
        assert KEPT not in (state.get("deletions") or {})
        assert role_key in after.found and after.found[role_key]["fields"]["Known attacker address"].startswith(EVIL)
        assert runner.statuses()[KEY][2] == 50                              # (the alert stays as it was told)
        caplog.clear()
        with caplog.at_level(logging.ERROR, logger="scan_cuts_audit"):
            runner.scan(t(15, 18))
            runner.scan(t(15, 33))
        assert not [r for r in caplog.records if "cannot be used" in r.getMessage()]
    finally:
        runner.close()


# ------------------------------------------------------------- dismissed: back once, rated High from Medium
def test_a_dismissed_mass_deletion_comes_back_once_when_the_day_made_again_rates_it_high(tmp_path):
    world = World(five(), busy=True, hostile=proven(t(15, 0)))
    runner = Runner(world, tmp_path)
    try:
        told = [runner.scan(at) for at in every(world, 15, 3, t(14, 45))]
        assert KEY in {k for s in told for k in s.announced}
        assert runner.statuses()[KEY][:3] == (ACTIVE, Severity.MEDIUM, 50)
        runner.center.dismiss([alert_id(runner)])
        back = runner.scan(t(15, 3))
        assert KEY in back.announced                                         # back: rated worse
        assert runner.statuses()[KEY][:3] == (ACTIVE, Severity.HIGH, 80)
        runner.center.dismiss([alert_id(runner)])
        later = [runner.scan(t(15, 18) + timedelta(minutes=15 * k)) for k in range(4)]
        assert not [s for s in later if KEY in s.announced or KEY in s.found]
        assert runner.statuses()[KEY][:3] == (DISMISSED, Severity.HIGH, 80)
    finally:
        runner.close()
