"""The sign-in plug-in reaches the same end, whatever scans the same events fall into.

Each scenario is a handful of sign-ins and audit entries (tests/scan_cuts_signins.py builds them, serves them as a fake
Graph would and runs the real plug-in into a real alert store). It is read once by ONE scan at the end, and again cut
into scans: every N-1/1 split (a scan in each gap between two listings), seeded random cuts and scans every 10
minutes. What must not differ: the alerts as stored (keys, level, score, factors, title,
summary, fields, evidence, status, merges, ties); what one scan announces is announced by every cut, again only when
worse; a scan that reads nothing new changes nothing; a restart changes nothing; what is listed late within the
re-read window counts; the order of the two plug-ins' scans in the same minute; small limits reach the same end.

Only scenarios that hold are here. Deterministic (seeded
cuts, fixed clock). ``RADAR_CUT_SWEEP`` (default 0) is the number of seeded random cuts per scenario; above 10 it
is the big run - every N-1/1 split, scans every 5, 10 and 15 minutes as well: ``RADAR_CUT_SWEEP=40``. Example data
only."""
import os
from datetime import timedelta

import pytest

from radar.plugins.signin_threats import rules as rules_module
from radar.plugins.signin_threats import netintel
from scan_cuts_signins import (AMSTERDAM, BASE, CARRIED, LAGOS, MONTREAL, PASSWORD_ONLY, PEOPLE, PUSH, SAO_PAULO,
                               VPS_CA, World, account_event, base_world, compare_cuts, cut_run, differences,
                               failed_password, local, mfa_change, one_scan, pim, regular_cuts, registered,
                               reread_problems, report, seeded_cuts, single_cuts)

SWEEP = int(os.environ.get("RADAR_CUT_SWEEP", "0") or 0)
BIG = SWEEP > 10
T = BASE + timedelta(hours=1)   # Tuesday 10.11.2026 10:00 local
A, B, C, D = PEOPLE[:4]
ATTACKER = dict(os_="Linux", browser="Firefox 140.0")
DEVICE = "33333333-0000-4000-8000-000000000001"


def at(minutes: float, start=T):
    return start + timedelta(minutes=minutes)


def denials(w, when, who, ip, n=3, step=3, session="fat"):
    for k in range(n):
        w.signin(when + timedelta(minutes=step * k), who, ip=ip, place=MONTREAL, code=500121, steps=("Password",),
                 failed_step="Mobile app notification", session=session, **ATTACKER)


def brute(n, success_after=None, start=T, people=1):
    w = base_world(max(people, 1), start=start - timedelta(hours=1))
    for k in range(n):
        failed_password(w, at(2 * k, start), A, "203.0.113.90")
    if success_after is not None:
        w.signin(at(2 * (n - 1) + success_after, start), A, ip="203.0.113.90", place=AMSTERDAM, steps=PUSH)
    return w


def spray(n):
    w = base_world(6)
    for k in range(n):
        failed_password(w, at(2 * k), PEOPLE[k], "203.0.113.80", browser="Python Requests 2.31")
    return w


def fatigue(n=3, start=T):
    w = base_world(2, start=start - timedelta(hours=1))
    denials(w, start, A, "203.0.113.21", n=n)
    return w


def risky():
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.44", place=SAO_PAULO, steps=PUSH, risk="medium", risk_events=("unfamiliarFeatures",))
    return w


def travel(home_after=None):
    w = base_world(2)
    w.signin(T, A, ip=A.home_ip, device=A.laptop, managed=True, steps=CARRIED)
    w.signin(at(60), A, ip="203.0.113.31", place=AMSTERDAM, steps=PUSH, **ATTACKER)
    if home_after:
        w.signin(at(60 + home_after), A, ip=A.home_ip, device=A.laptop, managed=True, steps=CARRIED)
    return w


def country():
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.41", place=SAO_PAULO, steps=PUSH, os_="Android 14", browser="Chrome Mobile 140.0")
    return w


def device_code(approver=False):
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.71", place=AMSTERDAM, steps=PUSH, authenticationProtocol="deviceCode",
             app="Microsoft Office", os_="", browser="")
    if approver:
        w.signin(at(10), A, ip=A.home_ip, device=A.laptop, managed=True, steps=CARRIED)
    return w


def theft(second_late=0.5):
    w = base_world(2)
    w.signin(T, A, ip=A.home_ip, device=A.laptop, managed=True, steps=PUSH, session="ST")
    w.signin(at(25), A, ip="203.0.113.81", place=SAO_PAULO, steps=CARRIED, session="ST", late=second_late, **ATTACKER)
    return w


def replay_and_reuse(gap=40):
    """A brute force that got in, then another account signs in from the same address (hostile_reuse)."""
    w = brute(10, success_after=2, people=2)
    w.signin(at(20 + gap), B, ip="203.0.113.90", place=AMSTERDAM, steps=PUSH)
    return w


def password_not_completed():
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.91", place=LAGOS, code=50074, steps=("Password",),
             failure="Strong Authentication is required.", **ATTACKER)
    return w.finish(after=timedelta(minutes=30))


def tooling(n):
    w = base_world(4)
    for k in range(n):
        w.signin(at(10 * k), PEOPLE[k % 4], ip="203.0.113.101", place=AMSTERDAM, code=50126, steps=(),
                 failed_step="Password", user_agent="python-requests/2.31.0", os_="", browser="")
    return w


def unfamiliar():
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.121", place=MONTREAL, steps=PUSH, os_="MacOs", browser="Safari 17")
    return w


def admin_tool():
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.131", place=AMSTERDAM, steps=PUSH, app="Microsoft Azure CLI",
             app_id="04b07795-8ddb-461a-bbee-02f9e1bf7b46", os_="Linux", browser="")
    return w


def wave(n, start=T):
    w = base_world(6, start=start - timedelta(hours=1))
    for k in range(n):
        w.signin(at(40 * k, start), PEOPLE[k], ip=f"203.0.113.{141 + k}", place=VPS_CA, steps=PUSH,
                 browser="Chrome 140.0")
    return w


def mfa_changed(after=None):
    w = base_world(2)
    mfa_change(w, T, A, "203.0.113.151")
    w.signin(at(-2), A, ip="203.0.113.151", place=LAGOS, steps=PUSH, app="My Signins", **ATTACKER)
    if after:
        w.signin(at(after), A, ip="203.0.113.152", place=LAGOS, steps=PUSH, **ATTACKER)
    return w


def role_no_signin():
    w = base_world(2)
    pim(w, T, B, ip="203.0.113.161")
    return w.finish(after=timedelta(minutes=65))   # (judged once its sign-in can no longer be on the way: wait_minutes)


def reported(prompt=True):
    w = base_world(4)
    report(w, T, C)
    if prompt:
        w.signin(T - timedelta(seconds=20), C, ip="203.0.113.171", place=LAGOS, code=500121, steps=("Password",),
                 failed_step="Mobile app notification", late=10, **ATTACKER)
    for k in range(8):   # somebody else signs in meanwhile: the bookmark moves on
        w.signin(at(10 * k), D, ip=D.home_ip, device=D.laptop, managed=True, steps=CARRIED)
    return w


def rotating(n, start=T, step=20):
    w = base_world(2, start=start - timedelta(hours=1))
    for k in range(n):
        failed_password(w, at(step * k, start), A, f"203.0.113.{180 + k % 6}", os_="Windows10", browser="Chrome 140.0")
    return w


def slow(n):
    w = base_world(12)
    for k in range(n):
        failed_password(w, at(6 * k), PEOPLE[k], f"192.0.2.{10 + k}", place=LAGOS)
    return w.finish(after=timedelta(minutes=35))   # (a wrong password counts once it can no longer be put right)


def disabled(attempts=0, success=True, enabled_event=None):
    w = base_world(4)
    w.accounts = [a for a in w.accounts if a.user_id != D.user_id] + [D.info(enabled=False)]
    if success:
        w.signin(T, D, ip=D.home_ip, device=D.laptop, managed=True, steps=CARRIED)
    for k in range(attempts):
        w.signin(at(5 * k), D, ip="203.0.113.201", place=LAGOS, code=50057, steps=())
    if enabled_event is not None:
        account_event(w, T - timedelta(minutes=enabled_event), D, True)
        w.enabled_now[D.user_id] = [(T - timedelta(minutes=enabled_event), True)]
    return w


def enrolment(listed_late=2.0):
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.211", place=VPS_CA, steps=PASSWORD_ONLY, app="Intune Enrollment",
             resource="Intune Enrollment", resourceId=netintel.ENROLMENT_RESOURCE, os_="iOS", browser="")
    registered(w, at(4), A, DEVICE, name="iPad", late=listed_late)
    w.devices[DEVICE] = {"id": "obj-1", "deviceId": DEVICE, "displayName": "iPad", "isManaged": True,
                         "deviceOwnership": "Company", "enrollmentType": "AppleBulkWithUser",
                         "physicalIds": ["[ZTDID]:1"], "operatingSystem": "iOS"}
    return w.finish(after=timedelta(minutes=45))


def registration(listed_late=2.0):
    w = base_world(2)
    w.signin(T, A, ip=A.home_ip, steps=PUSH, app="Device Registration Service", resource="Device Registration Service",
             resourceId=netintel.DEVICE_REGISTRATION_RESOURCE)
    registered(w, at(1), A, DEVICE, name="DESKTOP-NEW", late=listed_late)
    w.devices[DEVICE] = {"id": "obj-2", "deviceId": DEVICE, "displayName": "DESKTOP-NEW", "isManaged": False,
                         "operatingSystem": "Windows"}
    return w.finish(after=timedelta(minutes=45))


MIDNIGHT = local(2026, 11, 10, 23, 55)        # five minutes before local midnight (Tuesday -> Wednesday)
SUNDAY = local(2026, 11, 15, 22, 0)           # Sunday 22:00 local: an attack running into the next ISO week

# name -> (scenario, the alert keys the one-scan run must hold: the scenario reaches its rule)
SCENARIOS = {
    "brute_force 10": (lambda: brute(10), ["brute|"]),
    "brute_force 9 (near miss)": (lambda: brute(9), []),
    "brute_force 10 + success 30 min later": (lambda: brute(10, success_after=30), ["brute-success|"]),
    "brute_force across local midnight": (lambda: brute(10, start=MIDNIGHT - timedelta(minutes=10)), ["brute|"]),
    "password_spray 4 (near miss)": (lambda: spray(4), []),
    "password_spray 5": (lambda: spray(5), ["spray|"]),
    "mfa_fatigue 3": (lambda: fatigue(), ["mfa-fatigue|"]),
    "mfa_fatigue 2 (near miss)": (lambda: fatigue(2), []),
    "mfa_fatigue across local midnight": (lambda: fatigue(start=MIDNIGHT - timedelta(minutes=2)), ["mfa-fatigue|"]),
    "risky_signin": (risky, ["risky|"]),
    "impossible_travel + aitm_replay + new_country": (travel, ["travel|", "aitm|", "country|"]),
    "impossible_travel, then home again": (lambda: travel(home_after=30), ["travel|"]),
    "new_country": (country, ["country|"]),
    "device_code": (device_code, ["devicecode|"]),
    "device_code, approver at home": (lambda: device_code(True), ["devicecode|"]),
    "session_theft": (theft, ["session|"]),
    "hostile_reuse": (replay_and_reuse, ["brute-success|"]),
    "password_not_completed": (password_not_completed, ["pwok|"]),
    "attack_tooling 3": (lambda: tooling(3), ["tool-fail|"]),
    "attack_tooling 2 (near miss)": (lambda: tooling(2), []),
    "unfamiliar_signin": (unfamiliar, ["unfamiliar|"]),
    "sensitive_app (Azure CLI)": (admin_tool, ["sensitive|"]),
    "sensitive_app (device registration, audit entry 25 min late)": (lambda: registration(25), ["sensitive|"]),
    "device_enrolment (proof 25 min late)": (lambda: enrolment(25), ["enrol|"]),
    "signin_wave 4": (lambda: wave(4), ["wave|"]),
    "signin_wave 3 (near miss)": (lambda: wave(3), []),
    "signin_wave across local midnight": (lambda: wave(4, start=MIDNIGHT - timedelta(minutes=95)), ["wave|"]),
    "mfa_change": (mfa_changed, ["mfachg|"]),
    "mfa_change + sign-in an hour later": (lambda: mfa_changed(60), ["mfachg|"]),
    "role_activation without a sign-in": (role_no_signin, ["roleact-foreign|"]),
    "mfa_report with its prompt": (reported, ["mfa-report|"]),
    "mfa_report without its prompt": (lambda: reported(False), ["mfa-report|"]),
    "distributed_attack 8 from 6 addresses": (lambda: rotating(8), ["dpa|"]),
    "distributed_attack 7 (near miss)": (lambda: rotating(7), []),
    "distributed_attack across the ISO week": (lambda: rotating(8, start=SUNDAY, step=25), ["dpa|"]),
    "slow_spray 9 networks": (lambda: slow(9), ["slowspray|"]),
    "account_state: disabled account signs in": (lambda: disabled(), ["acctstate|dis|"]),
    "account_state: 10 attempts on a disabled account": (lambda: disabled(10, success=False), ["acctstate|dis-tried|"]),
    "account_state: enabled again before": (lambda: disabled(enabled_event=30), []),
}


def cuts_for(world):
    """The big run: every N-1/1 split, the finest cut and SWEEP seeded random cuts, scans every 5, 10 and 15 minutes
    (two phases each). By default: the 1/N-1 and N-1/1 splits, the finest cut, scans every 10 minutes."""
    singles = single_cuts(world)
    if not BIG:
        singles = [singles[i] for i in sorted({0, len(singles) - 1})] if singles else []
    return singles + seeded_cuts(world, SWEEP, seed=11) + (regular_cuts(world) if BIG else regular_cuts(world, (10,))[:1])


def check(radar, wanted):
    keys = list(radar.end_state()["alerts"])
    for prefix in wanted:
        assert any(k.startswith(prefix) for k in keys), f"the scenario no longer reaches its rule: {prefix} not in {keys}"
    if not wanted:
        assert not any(k.split("|")[0] in ("brute", "spray", "mfa-fatigue", "tool-fail", "wave", "dpa") for k in keys), keys


# ---------------------------------------------------------------- end state and announcements
@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_end_state_and_announcements_do_not_depend_on_the_cuts(tmp_path, name):
    build, wanted = SCENARIOS[name]
    world = build().finish()
    reference = one_scan(tmp_path / "one", world)
    check(reference, wanted)
    verdict = compare_cuts(tmp_path, world, cuts_for(world), reference=reference)
    print(f"\n{name}: {verdict.tried} cuts")
    assert not verdict.failures, verdict.report()


# ---------------------------------------------------------------- re-read, restart
@pytest.mark.parametrize("name", ["brute_force 10 + success 30 min later", "impossible_travel + aitm_replay + new_country",
                                  "mfa_report with its prompt", "signin_wave 4",
                                  "account_state: 10 attempts on a disabled account"])
def test_a_reread_and_a_restart_change_nothing(tmp_path, name):
    world = SCENARIOS[name][0]().finish()
    times = regular_cuts(world, (5,))[0]
    plain = cut_run(tmp_path / "plain", world, times)
    restarted = cut_run(tmp_path / "restarted", world, times, restart_before=range(len(times)))
    assert differences(plain.end_state(), restarted.end_state()) == []
    assert reread_problems(plain, world.end + timedelta(minutes=2)) == []
    reference = one_scan(tmp_path / "one", world)
    assert reread_problems(reference, world.end + timedelta(minutes=2)) == []


# ---------------------------------------------------------------- listed late within the window
def late_world(kind):
    w = base_world(4)
    if kind == "MFA prompts listed 48-50 min late":
        for k in range(3):
            w.signin(at(3 * k), A, ip="203.0.113.21", place=MONTREAL, code=500121, steps=("Password",),
                     failed_step="Mobile app notification", late=50 - 3 * k, **ATTACKER)
        wanted = ["mfa-fatigue|"]
    elif kind == "second side of a stolen session listed 45 min late":
        w.signin(T, A, ip=A.home_ip, device=A.laptop, managed=True, steps=PUSH, session="ST")
        w.signin(at(25), A, ip="203.0.113.81", place=SAO_PAULO, steps=CARRIED, session="ST", late=45, **ATTACKER)
        wanted = ["session|"]
    else:  # a 50074 first listed as Entra's preliminary record, completed 150 min later (within the 6 h)
        row = w.signin(T, A, ip="203.0.113.91", place=LAGOS, code=50074, steps=("Password",),
                       failure="Strong Authentication is required.", upn="", autonomousSystemNumber=0,
                       location={"city": "", "countryOrRegion": "", "geoCoordinates": {}}, **ATTACKER)
        w.relist(row, at(150), userPrincipalName=A.upn, autonomousSystemNumber=LAGOS["asn"],
                 location={"city": "Lagos", "countryOrRegion": "NG",
                           "geoCoordinates": {"latitude": LAGOS["lat"], "longitude": LAGOS["lon"]}})
        wanted = ["pwok|"]
    for k in range(16):   # somebody else signs in all the while: the bookmark moves on
        w.signin(at(10 * k), D, ip=D.home_ip, device=D.laptop, managed=True, steps=CARRIED)
    return w.finish(), wanted


@pytest.mark.parametrize("kind", ["MFA prompts listed 48-50 min late", "second side of a stolen session listed 45 min late",
                                  "preliminary 50074 completed 150 min later"])
def test_what_is_listed_late_within_the_window_counts(tmp_path, kind):
    world, wanted = late_world(kind)
    reference = one_scan(tmp_path / "one", world)
    check(reference, wanted)
    verdict = compare_cuts(tmp_path, world, regular_cuts(world, (5, 10) if BIG else (10,))
                           + seeded_cuts(world, SWEEP, seed=12)[1:],
                           reference=reference)
    print(f"\n{kind}: {verdict.tried} cuts")
    assert not verdict.failures, verdict.report()


# ---------------------------------------------------------------- order of the two plug-ins
def test_order_of_the_two_plugins_in_the_same_minute_changes_nothing(tmp_path):
    """The audit watch writes "Account enabled" to its account events file; its scan of the same minute ran before
    the sign-in scan or after it."""
    world = disabled(attempts=10, success=True, enabled_event=30).finish()
    for times in regular_cuts(world, (5, 10) if BIG else (10,)):
        first = cut_run(tmp_path / f"first{len(times)}-{times[0]:%M}", world, times, audit_first=True)
        after = cut_run(tmp_path / f"after{len(times)}-{times[0]:%M}", world, times, audit_first=False)
        assert differences(first.end_state(), after.end_state()) == []


# ---------------------------------------------------------------- limits reach the same end
LIMITS = {
    "judge_per_scan 1": dict(settings={"judge_per_scan": 1}),
    "judge_per_scan 3": dict(settings={"judge_per_scan": 3}),
    "download_seconds_per_scan 8 (1 s a page of 5)": dict(settings={"download_seconds_per_scan": 8},
                                                          download_per_page=1.0, page_size=5),
}


@pytest.mark.parametrize("limit", sorted(LIMITS))
@pytest.mark.parametrize("name", ["brute_force 10 + success 30 min later", "impossible_travel + aitm_replay + new_country"])
def test_small_limits_reach_the_same_end_state(tmp_path, name, limit):
    world = SCENARIOS[name][0]().finish()
    reference = one_scan(tmp_path / "one", world)
    limited = one_scan(tmp_path / "limited", world, **LIMITS[limit])
    assert differences(reference.end_state(), limited.end_state()) == []
    times = regular_cuts(world, (10,))[0]
    plain = cut_run(tmp_path / "plain", world, times)
    cut = cut_run(tmp_path / "cut", world, times, **LIMITS[limit])
    assert differences(plain.end_state(), cut.end_state()) == []


# ---------------------------------------------------------------- the harness can fail
def test_the_harness_sees_a_rule_that_counts_only_what_its_scan_read(tmp_path, monkeypatch):
    """Broken on purpose: the span a rule counts in (RuleContext.span) begins at the oldest sign-in the scan itself
    read, not a window before - a brute force cut in two is no longer found. The comparison must say so."""
    world = brute(10).finish()

    def portion_only(self, items, before):
        return min(s.created for s in [*self.new, *items]), max(s.created for s in items)

    monkeypatch.setattr(rules_module.RuleContext, "span", portion_only)
    verdict = compare_cuts(tmp_path, world, single_cuts(world)[4:6])
    assert len(verdict.failures) == 2
    assert any("only in the first: brute|" in d for d in verdict.failures[0][1])


# ---------------------------------------------------------------- what the sign-in check remembers
# An attacker address counts from its proof - the alert's latest sign-in, whichever scan read which part of it; a
# network that only guessed is no such network once somebody signed in from it; the audit log is read again 90
# minutes back from the newest entry read, the sign-ins by hand two hours; a preliminary record is judged as completed;
# a first run's baseline is the baseline whichever scan reads it.
def replay_twice():
    w = base_world(1)
    t14 = BASE + timedelta(hours=5)
    w.signin(t14, A, ip=A.home_ip, device=A.laptop, managed=True, steps=PUSH, session="S1")
    for m in (20, 30):
        w.signin(t14 + timedelta(minutes=m), A, ip="203.0.113.57", place=VPS_CA, steps=CARRIED, session="S1",
                 browser="Chrome 140.0")
    return w


def fatigue_two_rounds():
    w = base_world(1)
    denials(w, T, A, "203.0.113.21")
    denials(w, at(120), A, "203.0.113.21", session="fat2")
    return w


def spray_then_success():
    w = base_world(5)
    for k in range(5):
        failed_password(w, at(2 * k), PEOPLE[k], "203.0.113.80", browser="Python Requests 2.31")
    w.signin(at(28), A, ip="203.0.113.80", place=AMSTERDAM, steps=PASSWORD_ONLY)
    return w


def preliminary_success(completed_after=3):
    w = base_world(1)
    w.signin(T, A, ip=A.home_ip, device=A.laptop, managed=True, steps=CARRIED)
    row = w.signin(at(60), A, ip="203.0.113.31", place=AMSTERDAM, steps=PUSH, upn="", autonomousSystemNumber=0,
                   location={"city": "", "countryOrRegion": "", "geoCoordinates": {}}, **ATTACKER)
    w.relist(row, at(60 + completed_after), userPrincipalName=A.upn, autonomousSystemNumber=AMSTERDAM["asn"],
             location={"city": "Amsterdam", "countryOrRegion": "NL",
                       "geoCoordinates": {"latitude": AMSTERDAM["lat"], "longitude": AMSTERDAM["lon"]}})
    return w


MEMORY = {
    "two rounds of MFA prompts": (fatigue_two_rounds, ["mfa-fatigue|"]),
    "spray, then a success from its address": (spray_then_success, ["spray|", "country|"]),
    "preliminary record of a success completed 3 min later": (preliminary_success, ["aitm|", "country|"]),
}


def but_proof_keys(verdict):
    """What differs but the proof keys an alert's earlier portion left in the store ("keys: ..."): those follow what
    the scan that judged a portion saw (radar.plugins.signin_threats.proofkeys and the alert store), not what the sign-in
    check remembers."""
    return [(cut, [d for d in diffs if not d.startswith("keys:")]) for cut, diffs in verdict.failures
            if any(not d.startswith("keys:") for d in diffs)]


@pytest.mark.parametrize("name", sorted(MEMORY))
def test_what_the_check_remembers_does_not_depend_on_the_cuts(tmp_path, name):
    build, wanted = MEMORY[name]
    world = build().finish()
    reference = one_scan(tmp_path / "one", world)
    check(reference, wanted)
    verdict = compare_cuts(tmp_path, world, single_cuts(world) + seeded_cuts(world, max(SWEEP, 3), seed=13),
                           reference=reference)
    assert not but_proof_keys(verdict), verdict.report()


def test_a_session_replayed_in_two_portions_is_one_alert_rated_as_in_one_scan(tmp_path):
    """The address and its rating: as one scan. (What the replay alert says of itself - "20 / 30 min later" - and the
    proof keys of its first portion still follow the scan that judged it last: the rule and the alert store, not what
    the check remembers.)"""
    world = replay_twice().finish()
    reference = one_scan(tmp_path / "one", world)
    check(reference, ["replay|"])
    verdict = compare_cuts(tmp_path, world, single_cuts(world) + seeded_cuts(world, max(SWEEP, 3), seed=13),
                           ignore=("summary", "factors"), reference=reference)
    assert not but_proof_keys(verdict), verdict.report()


def late_audit_and_prompt(kind):
    if kind == "MFA change listed 80 min late":
        w = base_world(1)
        mfa_change(w, T, A, "203.0.113.151", late=80)
        w.signin(at(-2), A, ip="203.0.113.151", place=LAGOS, steps=PUSH, app="My Signins", **ATTACKER)
        return w.finish(), ["mfachg|"], 5
    w = base_world(4)
    report(w, T, C)
    w.signin(T - timedelta(seconds=20), C, ip="203.0.113.171", place=LAGOS, code=500121, steps=("Password",),
             failed_step="Mobile app notification", late=90, **ATTACKER)
    for k in range(16):
        w.signin(at(10 * k), D, ip=D.home_ip, device=D.laptop, managed=True, steps=CARRIED)
    return w.finish(), ["mfa-report|"], 10


@pytest.mark.parametrize("kind", ["MFA change listed 80 min late", "the prompt's sign-in listed 90 min late"])
def test_what_is_listed_late_within_the_new_windows_counts(tmp_path, kind):
    world, wanted, every = late_audit_and_prompt(kind)
    reference = one_scan(tmp_path / "one", world)
    check(reference, wanted)
    verdict = compare_cuts(tmp_path, world, regular_cuts(world, (every,)), reference=reference)
    assert not verdict.failures, verdict.report()


def test_a_first_run_cut_short_by_the_page_limit_reaches_the_same_end(tmp_path):
    for name in ("new_country", "impossible_travel + aitm_replay + new_country", "session_theft", "unfamiliar_signin"):
        world = SCENARIOS[name][0]().finish()
        plain = one_scan(tmp_path / f"one-{len(name)}", world)
        limited = one_scan(tmp_path / f"limited-{len(name)}", world, settings={"max_pages_per_run": 2}, page_size=2)
        assert differences(plain.end_state(), limited.end_state()) == [], name


# ---------------------------------------------------------------- what a later event changes (the sign-in rules)
# Each rule's verdict about an episode is what the events of its time say as the history holds them - judged again
# whenever one that changes it is read, whichever scan reads which, and said once it can no longer change where an
# alert said too early would stay. One scenario for each such event.
def spray_then_success():
    w = base_world(5)
    for k in range(5):
        failed_password(w, at(2 * k), PEOPLE[k], "203.0.113.80", browser="Python Requests 2.31")
    w.signin(at(28), A, ip="203.0.113.80", place=AMSTERDAM, steps=PASSWORD_ONLY)
    return w.finish(after=timedelta(minutes=35))


def two_sprays():
    w = base_world(5)
    for start in (0, 90):
        for k in range(5):
            failed_password(w, at(start + 2 * k), PEOPLE[k], "203.0.113.80", browser="Python Requests 2.31")
    return w


def rotating_then_in():
    w = rotating(8)
    w.signin(at(160), A, ip="203.0.113.199", place=AMSTERDAM, steps=PUSH)
    return w


def fatigue_then_completed():
    w = fatigue()
    w.signin(at(26), A, ip="203.0.113.21", place=MONTREAL, session="fat", **ATTACKER)
    return w


def twice_a_day(**kw):
    """Two sign-ins of one account of one kind, 20 minutes apart, from two addresses."""
    w = base_world(2)
    for m, ip in ((0, "203.0.113.51"), (20, "203.0.113.52")):
        w.signin(at(m), A, ip=ip, **kw)
    return w


def shared_address():
    w = base_world(2)
    for k in range(2):
        w.signin(at(30 * k), PEOPLE[k], ip="203.0.113.111", place=MONTREAL, steps=PUSH, device=PEOPLE[k].laptop)
    return w


def background_abroad(by_hand_after=None, late=0.5):
    """Three background sign-ins of the phone in Sao Paulo, five minutes apart - and a sign-in by hand there
    ``by_hand_after`` minutes after the first of them (before it, when negative), listed ``late`` minutes later."""
    from scan_cuts_signins import BG
    w = base_world(1)
    for k in range(3):
        w.signin(at(5 * k), A, BG, ip="203.0.113.41", place=SAO_PAULO, device=A.phone, os_="Android 14", browser="",
                 app="Microsoft Outlook", client="Mobile Apps and Desktop clients", late=3)
    if by_hand_after is not None:
        w.signin(at(by_hand_after), A, ip="203.0.113.41", place=SAO_PAULO, steps=PUSH, os_="Android 14",
                 browser="Chrome Mobile 140.0", late=late)
    return w.finish(after=timedelta(minutes=70))


def role_with_late_signin():
    w = base_world(2)
    pim(w, T, B, ip="203.0.113.161")
    w.signin(at(-5), B, ip="203.0.113.161", place=LAGOS, steps=PUSH, late=40, **ATTACKER)
    return w.finish(after=timedelta(minutes=65))


def stopped_then_completed(after=10):
    """The right password stopped by MFA, the person completes it from there ``after`` minutes later."""
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.91", place=LAGOS, code=50074, steps=("Password",),
             failure="Strong Authentication is required.", **ATTACKER)
    w.signin(at(after), A, ip="203.0.113.91", place=LAGOS, steps=PUSH, **ATTACKER)
    return w.finish(after=timedelta(minutes=40))


def stopped_twice():
    """The right password stopped by MFA twice in one day, four hours apart."""
    w = base_world(2)
    for m, ip in ((0, "203.0.113.91"), (240, "203.0.113.92")):
        w.signin(at(m), A, ip=ip, place=LAGOS, code=50074, steps=("Password",),
                 failure="Strong Authentication is required.", **ATTACKER)
    return w.finish(after=timedelta(minutes=40))


def session_abroad_twice():
    w = theft()
    w.signin(at(70), A, ip="203.0.113.82", place=SAO_PAULO, steps=CARRIED, session="ST", **ATTACKER)
    return w


def disabled_twice():
    w = disabled()
    w.signin(at(120), D, ip=D.home_ip, device=D.laptop, managed=True, steps=CARRIED)
    return w


def password_only_account():
    """An account excluded from MFA used from a new address twice in a day, and its right password stopped there."""
    w = base_world(2)
    w.accounts = [a for a in w.accounts if a.user_id != A.user_id] + [A.info(mfa_excluded=["MFA exceptions"])]
    # (the weekly MFA exposure record lists the account as each scan finds it - a report, not a verdict: left out)
    w.rules_off.add("mfa_exposure_report")
    for m, ip in ((0, "203.0.113.61"), (40, "203.0.113.62")):
        w.signin(at(m), A, ip=ip, place=MONTREAL, steps=PASSWORD_ONLY, client="Mobile Apps and Desktop clients",
                 app="Example Sync", os_="Linux", browser="")
    w.signin(at(60), A, ip="203.0.113.63", place=LAGOS, code=50074, steps=("Password",),
             failure="Strong Authentication is required.", **ATTACKER)
    return w


LATER = {
    "brute_force: success 55 min after the attack": (lambda: brute(10, success_after=55), ["brute-success|"]),
    "password_spray: success from the address 20 min later": (spray_then_success, ["spray|"]),
    "password_spray: two sprays 90 min apart": (two_sprays, ["spray|"]),
    "distributed_attack: success after the attack": (rotating_then_in, ["dpa|"]),
    "mfa_fatigue: completed 20 min later": (fatigue_then_completed, ["mfa-fatigue|"]),
    "legacy_auth: two IMAP sign-ins 20 min apart": (
        lambda: twice_a_day(place=LAGOS, steps=PASSWORD_ONLY, client="IMAP4", browser="", user_agent=""), ["legacy|"]),
    "device_code: two in a day": (lambda: twice_a_day(place=AMSTERDAM, steps=PUSH, authenticationProtocol="deviceCode",
                                                      app="Microsoft Office", os_="", browser=""), ["devicecode|"]),
    "risky_signin: two in a day": (lambda: twice_a_day(place=SAO_PAULO, steps=PUSH, risk="medium",
                                                       risk_events=("unfamiliarFeatures",)), ["risky|"]),
    "unfamiliar_signin: two in a day": (lambda: twice_a_day(place=MONTREAL, steps=PUSH, os_="MacOs", browser="Safari 17"),
                                        ["unfamiliar|"]),
    "attack_tooling: two sign-ins by a tool in a day": (
        lambda: twice_a_day(place=MONTREAL, steps=PUSH, user_agent="python-requests/2.31.0", os_="", browser=""),
        ["tool-ok|"]),
    "aitm_replay: MFA through a server twice in a day": (lambda: twice_a_day(place=VPS_CA, steps=PUSH, **ATTACKER),
                                                         ["aitm|"]),
    "new_shared_ip: two accounts 30 min apart": (shared_address, ["sharedip|"]),
    "new_country_background: nothing by hand there": (background_abroad, ["country-bg|"]),
    "new_country_background: by hand there 30 min later": (lambda: background_abroad(30), ["country|"]),
    "new_country_background: by hand there before, listed 50 min late": (lambda: background_abroad(-10, late=50),
                                                                          ["country|"]),
    "new_country_background: by hand there 75 min later": (lambda: background_abroad(75), ["country-bg|", "country|"]),
    "role_activation: its sign-in listed 40 min late": (role_with_late_signin, ["roleact-foreign|"]),
    "password_not_completed: completed 10 min later": (stopped_then_completed, []),
    "password_not_completed: twice in a day": (stopped_twice, ["pwok|"]),
    "session_theft: used from abroad again later": (session_abroad_twice, ["session|"]),
    "account_state: a disabled account signs in twice in a day": (disabled_twice, ["acctstate|dis|"]),
    "mfa_exempt_watch: new addresses and its password stopped": (password_only_account, ["nomfa|", "nomfa-pwok|"]),
}


# A scan that reads the background activity before the sign-in by hand there tells its alert; the New country alert
# takes its place when that sign-in is read (merged): what the user sees is compared - the one-scan run never had it.
MERGED_ON_THE_WAY = {"new_country_background: by hand there 30 min later",
                     "new_country_background: by hand there before, listed 50 min late"}


@pytest.mark.parametrize("name", sorted(LATER))
def test_what_a_later_event_changes_does_not_depend_on_the_cuts(tmp_path, name):
    build, wanted = LATER[name]
    world = build().finish()
    reference = one_scan(tmp_path / "one", world)
    check(reference, wanted)
    verdict = compare_cuts(tmp_path, world, cuts_for(world) + single_cuts(world), reference=reference,
                           merged_ok=name in MERGED_ON_THE_WAY)
    print(f"\n{name}: {verdict.tried} cuts")
    assert not but_proof_keys(verdict), verdict.report()


@pytest.mark.parametrize("name", sorted(MERGED_ON_THE_WAY))
def test_a_background_alert_told_before_the_sign_in_by_hand_there_ends_merged_into_the_new_country_alert(tmp_path, name):
    """The way there differs, the end the user sees does not: a scan right after the first background sign-in is
    listed tells the background alert (it does not wait); the scan that reads the sign-in by hand there merges it into
    the New country alert it raises. Nothing else differs from the one-scan run, which never had the background alert."""
    world = LATER[name][0]().finish()
    reference = one_scan(tmp_path / "one", world)
    cut = cut_run(tmp_path / "cut", world, single_cuts(world)[0])
    want, got = reference.end_state(), cut.end_state()
    [bg] = [k for k in got["alerts"] if k.startswith("country-bg|")]
    [host] = [k for k in got["alerts"] if k.startswith("country|")]
    assert bg not in want["alerts"] and got["alerts"][bg]["status"] == "muted"
    assert got["alerts"][bg]["fields"]["_Merged into (key)"] == host
    assert [key for _at, key, _s, _p in cut.announced() if key.startswith("country")] == [bg, host]
    # (what differs: the merged alert and its proof keys - nothing of what the user sees)
    diffs = differences(want, got)
    assert diffs[0] == (f"only in the second: {bg} (muted, level {got['alerts'][bg]['severity']}, "
                        f"{got['alerts'][bg]['score']}): {got['alerts'][bg]['title']}")
    assert len(diffs) == 2 and diffs[1].startswith("keys: only first []  only second [") and diffs[1].count(bg) >= 1
    assert all(row[0] == bg for row in set(map(tuple, got["keys"])) - set(map(tuple, want["keys"])))
    assert differences(want, got, merged_ok=True) == []


def test_limit_a_completion_between_minute_15_and_30_leaves_a_told_alert_standing(tmp_path):
    """LIMIT, pinned (judged after settle_minutes, 15 - by design since 1.0.16): the right password stopped by
    MFA from Lagos, completed from there 20 minutes later. One scan reading both raises no "Correct password used"
    alert - the completion clears the attempt. A scan between minute 15 and the completion raises it, told once, and it
    stands: RADAR never takes an alert back, and no later scan says it again. While it stands, its address counts as an
    attacker's (indicators: "a sign-in with the right password that MFA stopped") - but not against the person's own
    sign-in that completed it (RuleContext.own_completion): the New country alert about that sign-in is rated as one
    scan rates it, Medium, with no "Known attacker address" among its reasons (was: High, with it). What still differs
    there until indicators.annotate, proofkeys and ties ask own_completion too (test_own_completion_mark.py): its field
    names the address, and it is tied to the told alert. A scan before minute 15 or after the completion: as one scan."""
    world = stopped_then_completed(20).finish()
    reference = one_scan(tmp_path / "one", world)
    pwok, country = f"pwok|{A.user_id}|2026-11-10", f"country|{A.user_id}|NG"
    want = reference.end_state()
    assert not any(k.startswith("pwok|") for k in want["alerts"]) and want["alerts"][country]["severity"] == 2
    between = cut_run(tmp_path / "between", world, [at(17)])
    got = between.end_state()
    assert got["alerts"][pwok]["status"] == "active"
    assert [key for _at, key, _s, _p in between.announced() if key == pwok] == [pwok]                   # told once
    assert got["alerts"][country]["severity"] == 2 and not any(
        str(t).startswith("Known attacker address") for _p, t in got["alerts"][country]["factors"])
    assert all(d.startswith((f"only in the second: {pwok} ", f"{country}: ", "keys: ", "ties: "))
               for d in differences(want, got)), differences(want, got)
    for n, times in enumerate(([at(14)], [at(21)], [at(10), at(30)])):
        assert differences(want, cut_run(tmp_path / f"cut{n}", world, times).end_state()) == [], times


# ---------------------------------------------------------------- ties: the alerts of one attack, in either order
def stopped_listed_after_the_way_in():
    """The right password stopped by MFA listed an hour late, the sign-in from the same address 40 minutes later on
    time: a scan in between stores the sign-in's alert first, the stopped attempt's after it - one scan both at once."""
    w = base_world(2)
    w.signin(T, A, ip="203.0.113.91", place=LAGOS, code=50074, steps=("Password",),
             failure="Strong Authentication is required.", late=60, **ATTACKER)
    w.signin(at(40), A, ip="203.0.113.91", place=LAGOS, steps=PUSH, **ATTACKER)
    return w.finish(after=timedelta(minutes=70))


def role_before_its_signin():
    """The role activation's sign-in from a new country listed 40 minutes late: the audit's role alert is judged
    before or after the sign-in's country alert."""
    return role_with_late_signin()


ARRIVALS = {
    "a role activation listed before its sign-in": (role_before_its_signin, ["roleact-foreign|", "country|"]),
}


def test_limit_a_stopped_password_listed_after_the_sign_in_it_led_to_is_tied_to_it_but_its_mark_does_not_reach_back(
        tmp_path):
    """LIMIT, pinned: the right password stopped by MFA from Lagos at 10:00, listed an hour late; the sign-in from there
    at 10:40, on time. The attempt is judged as on time - at minute 15, before that sign-in: Medium, and its address is
    an attacker's from 10:00 on. One scan reading both counts that mark against the sign-in at 10:40 (40 minutes later:
    no completion of the attempt): its New country alert is High, "Known attacker address" among its reasons, and it
    follows on from the attempt's alert. A scan at 10:41 judged that sign-in before the attempt was listed: the attempt's
    alert is as one scan rates it, and the New country alert follows on from it all the same (the alert store ties them
    in either order: "same address, new to the account") - but what a later scan proves does not reach back to a sign-in
    an earlier scan judged (the checks judge again only the sign-ins of the scan that proved it): Medium, without the
    mark. A scan after the attempt is listed: as one scan."""
    world = stopped_listed_after_the_way_in().finish()
    reference = one_scan(tmp_path / "one", world)
    pwok, country = f"pwok|{A.user_id}|2026-11-10", f"country|{A.user_id}|NG"
    want = reference.end_state()
    assert want["alerts"][pwok]["severity"] == 3 and want["alerts"][pwok]["score"] == 70
    assert (want["alerts"][country]["severity"], want["alerts"][country]["score"]) == (3, 85)
    assert any(str(t).startswith("Known attacker address") for _p, t in want["alerts"][country]["factors"])
    assert [(row[0], row[1]) for row in want["ties"]] == [(country, pwok)]
    between = cut_run(tmp_path / "between", world, [at(40) + timedelta(seconds=50)]).end_state()
    assert between["alerts"][pwok] == want["alerts"][pwok]
    assert (between["alerts"][country]["severity"], between["alerts"][country]["score"]) == (2, 80)
    assert not any(str(t).startswith("Known attacker address") for _p, t in between["alerts"][country]["factors"])
    assert [(row[0], row[1]) for row in between["ties"]] == [(country, pwok)]
    assert all(d.startswith((f"{country}: ", "keys: ", "ties: ")) for d in differences(want, between)), \
        differences(want, between)
    for n, times in enumerate(([at(30)], [at(61)], [at(30), at(65)])):
        assert differences(want, cut_run(tmp_path / f"cut{n}", world, times).end_state()) == [], times


@pytest.mark.parametrize("name", sorted(ARRIVALS))
def test_the_ties_between_alerts_do_not_depend_on_which_arrived_first(tmp_path, name):
    build, wanted = ARRIVALS[name]
    world = build().finish()
    reference = one_scan(tmp_path / "one", world)
    check(reference, wanted)
    assert reference.end_state()["ties"], "the scenario no longer ties its alerts"
    verdict = compare_cuts(tmp_path, world, cuts_for(world) + single_cuts(world), reference=reference)
    assert not but_proof_keys(verdict), verdict.report()


def first_from_a_country_listed_late():
    """The account's first sign-in from a country listed 40 minutes late, its second there 20 minutes after it on time:
    a scan in between takes the second for the first (new_country's) - once the first is read, the second is one from a
    country the account knows, from an address and device it never used (unfamiliar_signin's)."""
    w = base_world(2)
    w.signin(at(30), A, ip="203.0.113.31", place=SAO_PAULO, steps=PUSH, **ATTACKER)
    w.signin(at(10), A, ip="203.0.113.32", place=SAO_PAULO, steps=PUSH, late=40, **ATTACKER)
    return w.finish(after=timedelta(minutes=55))


def test_a_country_whose_first_sign_in_is_read_late_is_judged_as_in_one_scan(tmp_path):
    """Both alerts as one scan raises them. (The new-country alert a scan in between raised for the second sign-in
    keeps that sign-in among its evidence when it is told again for the first: the alert store adds evidence, it never
    takes any away - left out here.)"""
    world = first_from_a_country_listed_late().finish()
    reference = one_scan(tmp_path / "one", world)
    check(reference, ["country|", "unfamiliar|"])
    verdict = compare_cuts(tmp_path, world, cuts_for(world) + single_cuts(world), ignore=("evidence",),
                           reference=reference)
    assert not but_proof_keys(verdict), verdict.report()


def test_the_harness_sees_a_background_alert_left_standing_beside_the_new_country_alert(tmp_path, monkeypatch):
    """Broken on purpose: new_country's alert takes the place of nothing - the background alert a scan told before the
    sign-in by hand there was read stays a reminder beside it. Comparing what the user sees (merged_ok) must say so."""
    world = LATER["new_country_background: by hand there 30 min later"][0]().finish()
    monkeypatch.setattr(rules_module, "_background_handed_over", lambda rc, s: [])
    verdict = compare_cuts(tmp_path, world, single_cuts(world)[:1], merged_ok=True)
    assert len(verdict.failures) == 1
    assert any(d.startswith("only in the second: country-bg|") and "(active, " in d for d in verdict.failures[0][1])
