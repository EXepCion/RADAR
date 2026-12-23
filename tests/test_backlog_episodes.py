"""Rules that count within an hour or a day - a brute force on one account, a password spray from one address, MFA
prompts on one account (60 min), a slow spray across the tenant (24 h) - and a backlog of days read in one scan (the
PC was off): every attack in it is found, not only the busiest. What lies further apart than the window is two
attacks, each judged with its own sign-ins; an attack that goes on for hours is one; two in the period of one alert
(the same day) are that one alert, which shows each with its own count - never the two added up. Read on time,
every alert keeps the key, score and figures it had."""
from datetime import datetime, timedelta

from conftest import T0, make_signin
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext
from test_signin_review import ELSEWHERE, guess, person, read_late, staff

EPISODES = "Separate episodes"      # the field that names each episode of an alert, with its own count
TUESDAY = datetime(2026, 11, 10, 18, 0).astimezone()      # (local times: the day of an alert is the local day)
FRIDAY = datetime(2026, 11, 13, 18, 0).astimezone()
NOW = datetime(2026, 11, 16, 9, 0).astimezone()           # Monday: RADAR was off since Tuesday morning
ATTACKER = dict(ip="203.0.113.50", asn=64500, country="US", city="Ashburn")
SPRAYER = dict(ip="203.0.113.9", asn=64501, country="US", city="Ashburn")


def at(when, **kw):
    return make_signin((when - T0).total_seconds() / 60, **kw)


def day(when):
    return rules._day(when)


def ids(f):
    return {r["Sign-in ID"] for r in f.evidence}


def late(history, signins, settings=None, now=NOW, **kw):
    return RuleContext.build(read_late(history, signins), history, settings or {}, now, **kw)


# ============================================================ brute force: one account, 60 min
def wrong(who, when, n, every=3):
    """``n`` wrong passwords for one account from one address, ``every`` minutes apart."""
    return [at(when + timedelta(minutes=every * k), **who, **ATTACKER, error_code=50126) for k in range(n)]


def test_an_account_brute_forced_on_tuesday_and_on_friday_read_late_is_two_alerts(history):
    alice = person(history, 1)
    tuesday, friday = wrong(alice, TUESDAY, 12), wrong(alice, FRIDAY, 15)
    out = {f.key: f for f in rules.brute_force(late(history, tuesday + friday))}
    assert sorted(out) == sorted([f"brute|u1|{day(TUESDAY)}", f"brute|u1|{day(FRIDAY)}"])
    assert out[f"brute|u1|{day(TUESDAY)}"].fields["Failed attempts"] == "12"
    assert out[f"brute|u1|{day(FRIDAY)}"].fields["Failed attempts"] == "15"
    assert ids(out[f"brute|u1|{day(TUESDAY)}"]) == {s.id for s in tuesday}
    assert not any(EPISODES in f.fields for f in out.values())


def test_each_brute_force_read_late_is_judged_by_what_followed_it(history):
    alice = person(history, 1)
    tuesday, friday = wrong(alice, TUESDAY, 12), wrong(alice, FRIDAY, 15)
    got_in = at(TUESDAY + timedelta(minutes=45), **alice, **ATTACKER)       # Tuesday's guessing worked
    out = {f.key: f for f in rules.brute_force(late(history, tuesday + [got_in] + friday))}
    assert sorted(out) == sorted([f"brute|u1|{day(TUESDAY)}", f"brute-success|u1|{day(TUESDAY)}",
                                  f"brute|u1|{day(FRIDAY)}"])
    hit = out[f"brute-success|u1|{day(TUESDAY)}"]
    assert hit.severity == Severity.HIGH and hit.fields["Failed attempts"] == "12" and got_in.id in ids(hit)


def test_two_brute_forces_on_one_day_are_one_alert_that_shows_each_without_adding_them_up(history):
    alice = person(history, 1)
    morning, evening = wrong(alice, TUESDAY - timedelta(hours=8), 12), wrong(alice, TUESDAY, 15)
    got_in = at(TUESDAY - timedelta(hours=7, minutes=15), **alice, **ATTACKER)  # the morning's guessing worked
    out = {f.key: f for f in rules.brute_force(late(history, morning + [got_in] + evening))}
    assert sorted(out) == sorted([f"brute|u1|{day(TUESDAY)}", f"brute-success|u1|{day(TUESDAY)}"])
    f = out[f"brute|u1|{day(TUESDAY)}"]
    assert f.fields["Failed attempts"] == "15" and f.summary.startswith("15 failed password attempts")   # not 27
    lines = f.fields[EPISODES].splitlines()
    assert len(lines) == 2 and "12 failed password attempts" in lines[0] and "15 failed password attempts" in lines[1]
    assert ids(f) == {s.id for s in morning + evening} and f.occurred_at == morning[0].created
    # the break-in is the morning's: its alert stands for that attack alone, with its own count
    hit = out[f"brute-success|u1|{day(TUESDAY)}"]
    assert hit.fields["Failed attempts"] == "12" and EPISODES not in hit.fields and got_in.id in ids(hit)


def test_a_brute_force_read_on_time_is_reported_as_before(history):
    alice = person(history, 1)
    fails = wrong(alice, T0 - timedelta(minutes=20), 12, every=1)
    got_in = at(T0 - timedelta(minutes=5), **alice, **ATTACKER)
    history.add(fails + [got_in])
    out = rules.brute_force(RuleContext.build(fails + [got_in], history, {}, T0))
    assert [(f.key, f.score, f.fields["Failed attempts"]) for f in out] == [
        (f"brute|u1|{day(fails[0].created)}", 55, "12"), (f"brute-success|u1|{day(fails[0].created)}", 85, "12")]
    assert ids(out[0]) == {s.id for s in fails} and ids(out[1]) == {s.id for s in fails} | {got_in.id}
    assert out[0].occurred_at == fails[0].created and out[1].occurred_at == got_in.created
    assert not any(EPISODES in f.fields for f in out)


def test_a_brute_force_that_goes_on_for_hours_is_one_attack(history):
    alice = person(history, 1)
    steady = wrong(alice, datetime(2026, 11, 10, 10, 0).astimezone(), 60, every=5)    # 10:00 to 14:55
    out = rules.brute_force(late(history, steady))
    assert [f.key for f in out] == [f"brute|u1|{day(TUESDAY)}"]
    assert out[0].fields["Failed attempts"] == "13" and EPISODES not in out[0].fields  # the busiest hour, as always


def test_a_brute_force_that_goes_on_for_days_is_an_alert_for_each_day_as_on_time(history):
    alice = person(history, 1)
    steady = wrong(alice, datetime(2026, 11, 10, 12, 0).astimezone(), 12 * 48, every=5)   # Tuesday noon to Thursday
    out = rules.brute_force(late(history, steady))
    assert sorted(f.key for f in out) == sorted(f"brute|u1|{d}" for d in {day(s.created) for s in steady})
    assert len(out) == 3 and all(f.fields["Failed attempts"] == "13" for f in out)
    assert not any(ids(a) & ids(b) for a in out for b in out if a is not b)             # no attempt in two alerts


# ============================================================ password spray: one address, 60 min
def sprayed(when, n, accounts=0, first=1, every=2):
    """``n`` wrong passwords from one address, each for another account (or rotating over ``accounts``)."""
    return [at(when + timedelta(minutes=every * k), user_id=f"v{first + (k % accounts if accounts else k)}",
               upn=f"victim{first + (k % accounts if accounts else k)}@contoso.com", **SPRAYER, error_code=50126)
            for k in range(n)]


def test_an_address_spraying_on_tuesday_and_on_friday_read_late_is_two_alerts(history):
    tuesday, friday = sprayed(TUESDAY, 6), sprayed(FRIDAY, 7, first=20)
    out = {f.key: f for f in rules.password_spray(late(history, tuesday + friday))}
    ip = SPRAYER["ip"]
    assert sorted(out) == sorted([f"spray|{ip}|{day(TUESDAY)}", f"spray|{ip}|{day(FRIDAY)}"])
    assert out[f"spray|{ip}|{day(TUESDAY)}"].fields["Targeted accounts"] == "6"
    assert out[f"spray|{ip}|{day(FRIDAY)}"].fields["Targeted accounts"] == "7"
    assert not any(EPISODES in f.fields for f in out.values())


def test_two_sprays_on_one_day_are_one_alert_that_shows_each_without_adding_them_up(history):
    morning, evening = sprayed(TUESDAY - timedelta(hours=8), 6), sprayed(TUESDAY, 7, first=20)
    out = rules.password_spray(late(history, morning + evening))
    assert [f.key for f in out] == [f"spray|{SPRAYER['ip']}|{day(TUESDAY)}"]
    f = out[0]
    assert f.fields["Targeted accounts"] == "7" and f.fields["Failed attempts"] == "7"            # not 13
    lines = f.fields[EPISODES].splitlines()
    assert len(lines) == 2 and "6 failed sign-ins against 6 accounts" in lines[0] and "7 failed" in lines[1]
    assert ids(f) == {s.id for s in morning + evening}


def test_a_spray_read_late_is_not_hidden_by_what_the_address_carried_days_later(history):
    tuesday = sprayed(TUESDAY, 6)
    # from Saturday on the address is somebody's shared exit: twenty accounts the spray never tried sign in there -
    # and somebody else mistypes a password on Sunday (the scan reads up to then)
    busy = [at(FRIDAY + timedelta(days=1, minutes=k), user_id=f"w{k}", upn=f"walker{k}@contoso.com", **SPRAYER)
            for k in range(20)]
    typo = at(FRIDAY + timedelta(days=2), user_id="v99", upn="typo@contoso.com", ip="198.51.100.99", error_code=50126)
    out = rules.password_spray(late(history, tuesday + busy + [typo]))
    assert [f.key for f in out] == [f"spray|{SPRAYER['ip']}|{day(TUESDAY)}"]
    assert out[0].fields["Successful sign-ins from IP"] == "none" and out[0].score == 80


def test_a_spray_read_on_time_is_reported_as_before(history):
    rows = sprayed(T0 - timedelta(minutes=12), 6)
    history.add(rows)
    out = rules.password_spray(RuleContext.build(rows, history, {}, T0))
    assert [(f.key, f.score, f.fields["Targeted accounts"], f.fields["Failed attempts"]) for f in out] == [
        (f"spray|{SPRAYER['ip']}|{day(rows[0].created)}", 80, "6", "6")]
    assert ids(out[0]) == {s.id for s in rows} and out[0].occurred_at == rows[0].created
    assert EPISODES not in out[0].fields


def test_a_spray_that_goes_on_for_hours_is_one_attack(history):
    steady = sprayed(datetime(2026, 11, 10, 10, 0).astimezone(), 48, accounts=8, every=5)       # four hours
    out = rules.password_spray(late(history, steady))
    assert [f.key for f in out] == [f"spray|{SPRAYER['ip']}|{day(TUESDAY)}"]
    assert out[0].fields["Targeted accounts"] == "8" and EPISODES not in out[0].fields


# ============================================================ MFA prompts on one account, 60 min
def prompts(who, when, n, every=4):
    """``n`` MFA prompts denied or not answered, from an address the account never used."""
    return [at(when + timedelta(minutes=every * k), **who, **ELSEWHERE, error_code=500121) for k in range(n)]


def test_prompts_on_tuesday_and_on_friday_read_late_are_two_alerts_each_judged_by_itself(history):
    bob = person(history, 2)
    tuesday, friday = prompts(bob, TUESDAY, 4), prompts(bob, FRIDAY, 5)
    approved = at(TUESDAY + timedelta(minutes=20), **bob, **ELSEWHERE)     # on Tuesday somebody got in
    out = {f.key: f for f in rules.mfa_fatigue(late(history, tuesday + [approved] + friday))}
    assert sorted(out) == sorted([f"mfa-fatigue|u2|{day(TUESDAY)}", f"mfa-fatigue|u2|{day(FRIDAY)}"])
    first, second = out[f"mfa-fatigue|u2|{day(TUESDAY)}"], out[f"mfa-fatigue|u2|{day(FRIDAY)}"]
    assert first.fields["Denials"] == "4" and second.fields["Denials"] == "5"
    assert "somebody got in" in first.summary and "somebody got in" not in second.summary
    assert not any(EPISODES in f.fields for f in out.values())


def test_two_rounds_of_prompts_on_one_day_are_one_alert_that_shows_each_without_adding_them_up(history):
    bob = person(history, 2)
    morning, evening = prompts(bob, TUESDAY - timedelta(hours=8), 4), prompts(bob, TUESDAY, 5)
    out = rules.mfa_fatigue(late(history, morning + evening))
    assert [f.key for f in out] == [f"mfa-fatigue|u2|{day(TUESDAY)}"]
    f = out[0]
    assert f.fields["Denials"] == "5" and f.summary.startswith("5 MFA requests")                    # not 9
    lines = f.fields[EPISODES].splitlines()
    assert len(lines) == 2 and "4 MFA requests" in lines[0] and "5 MFA requests" in lines[1]
    assert ids(f) == {s.id for s in morning + evening}


def test_prompts_read_on_time_are_reported_as_before(history):
    bob = person(history, 2)
    rows = prompts(bob, T0 - timedelta(minutes=12), 3)
    history.add(rows)
    out = rules.mfa_fatigue(RuleContext.build(rows, history, {}, T0))
    assert [(f.key, f.score, f.severity, f.fields["Denials"]) for f in out] == [
        (f"mfa-fatigue|u2|{day(rows[0].created)}", 85, Severity.HIGH, "3")]                # (what it was before)
    assert ids(out[0]) == {s.id for s in rows} and out[0].occurred_at == rows[0].created
    assert EPISODES not in out[0].fields


def test_prompts_that_go_on_for_hours_are_one_round(history):
    bob = person(history, 2)
    steady = prompts(bob, datetime(2026, 11, 10, 10, 0).astimezone(), 18, every=10)          # three hours
    out = rules.mfa_fatigue(late(history, steady))
    assert [f.key for f in out] == [f"mfa-fatigue|u2|{day(TUESDAY)}"]
    assert out[0].fields["Denials"] == "7" and EPISODES not in out[0].fields


# ============================================================ slow spray across the tenant, 24 h
def guess_at(when, who, i, **kw):
    return guess((when - T0).total_seconds() / 60, who, i, **kw)


def campaign(people, when, first_ip, every=60, **kw):
    """One wrong password for each account, ``every`` minutes apart, each from another address and network."""
    return [guess_at(when + timedelta(minutes=every * n), who, first_ip + n, **kw) for n, who in enumerate(people)]


def test_a_slow_spray_on_tuesday_and_another_on_friday_read_late_are_two_alerts(history):
    people = staff(history, 23)
    tuesday = campaign(people[:12], datetime(2026, 11, 10, 6, 0).astimezone(), 1)
    friday = campaign(people[12:], datetime(2026, 11, 13, 6, 0).astimezone(), 30)
    out = {f.key: f for f in rules.slow_spray(late(history, tuesday + friday))}
    assert sorted(out) == sorted([f"slowspray|tenant|{day(TUESDAY)}", f"slowspray|tenant|{day(FRIDAY)}"])
    assert "12 accounts" in out[f"slowspray|tenant|{day(TUESDAY)}"].title
    assert "11 accounts" in out[f"slowspray|tenant|{day(FRIDAY)}"].title
    assert out[f"slowspray|tenant|{day(FRIDAY)}"].fields["Failed attempts"] == "11"
    assert not any(EPISODES in f.fields for f in out.values())


def test_two_slow_sprays_on_one_day_are_one_alert_that_shows_each_without_adding_them_up(history):
    people = staff(history, 11)
    settings = {"slow_spray": {"window_hours": 2, "min_accounts": 5}}
    morning = campaign(people[:5], datetime(2026, 11, 10, 8, 0).astimezone(), 1, every=10)
    evening = campaign(people[5:], datetime(2026, 11, 10, 18, 0).astimezone(), 30, every=10)
    out = rules.slow_spray(late(history, morning + evening, settings))
    assert [f.key for f in out] == [f"slowspray|tenant|{day(TUESDAY)}"]
    f = out[0]
    assert "6 accounts" in f.title and f.fields["Failed attempts"] == "6"                        # not 11
    lines = f.fields[EPISODES].splitlines()
    assert len(lines) == 2 and "5 accounts" in lines[0] and "6 accounts" in lines[1]


def test_a_slow_spray_read_on_time_is_reported_as_before(history):
    people = staff(history, 12)
    rows = campaign(people, T0 - timedelta(hours=12), 1)
    history.add(rows)
    # (the scan once the last wrong password can no longer be put right: rules.TYPO_PUT_RIGHT)
    out = rules.slow_spray(RuleContext.build(rows, history, {}, rows[-1].created + timedelta(minutes=35)))
    assert [(f.key, f.score, f.fields["Failed attempts"]) for f in out] == [
        (f"slowspray|tenant|{day(rows[-1].created)}", 45 + 2 + 5, "12")]
    assert ids(out[0]) == {s.id for s in rows} and out[0].occurred_at == rows[0].created
    assert EPISODES not in out[0].fields


def test_a_slow_spray_that_goes_on_for_five_days_is_about_an_alert_a_day(history):
    people = staff(history, 60)
    steady = campaign(people, datetime(2026, 11, 10, 0, 30).astimezone(), 1, every=120)     # one every 2 h, 5 days
    out = rules.slow_spray(late(history, steady))
    assert len({f.key for f in out}) >= 4 and all(f.key.startswith("slowspray|tenant|") for f in out)
    # each the attempts of the window that made it one and what followed on its day - two days' at most, never more
    # (the campaign that becomes one at 00:30 on Saturday takes the rest of Saturday: 21 attempts within 40 h)
    assert all(int(f.fields["Failed attempts"]) <= 25 for f in out)


def test_a_network_spraying_at_another_time_than_the_tenant_wide_campaign_is_its_own_alert(history):
    people = staff(history, 17)
    tuesday = campaign(people[:12], datetime(2026, 11, 10, 6, 0).astimezone(), 1)
    hoster = campaign(people[12:], datetime(2026, 11, 13, 6, 0).astimezone(), 30, asn=64999)    # five on Friday
    out = {f.key: f for f in rules.slow_spray(late(history, tuesday + hoster))}
    assert sorted(out) == sorted([f"slowspray|tenant|{day(TUESDAY)}", f"slowspray|AS64999|{day(FRIDAY)}"])
    assert "5 accounts" in out[f"slowspray|AS64999|{day(FRIDAY)}"].title


def test_a_network_spraying_within_the_tenant_wide_campaign_is_part_of_it(history):
    people = staff(history, 12)
    rows = campaign(people[:7], datetime(2026, 11, 10, 6, 0).astimezone(), 1) + campaign(
        people[7:], datetime(2026, 11, 10, 14, 0).astimezone(), 30, asn=64999)
    out = rules.slow_spray(late(history, rows))
    assert [f.key for f in out] == [f"slowspray|tenant|{day(TUESDAY)}"] and "12 accounts" in out[0].title


# A wrong password is judged with what the account used up to a window (24 h) before it - as the scan that read it on
# time knew the account -, also when it is read days later: not with what was known before the whole backlog
def test_an_address_first_used_on_wednesday_is_the_accounts_own_for_a_typo_on_friday_read_on_monday(history):
    people = staff(history, 11)
    moved = dict(ip="198.51.100.200", asn=64520, country="CA", city="Toronto")      # a new line at home since Wednesday
    wednesday = [at(datetime(2026, 11, 11, 8 + h, 0).astimezone(), **people[10], **moved) for h in range(0, 10, 2)]
    friday = campaign(people[:10], datetime(2026, 11, 13, 6, 0).astimezone(), 1)
    typo = at(datetime(2026, 11, 13, 7, 30).astimezone(), **people[10], **moved, error_code=50126)
    out = rules.slow_spray(late(history, wednesday + friday + [typo]))
    assert [f.key for f in out] == [f"slowspray|tenant|{day(FRIDAY)}"]
    assert "10 accounts" in out[0].title and "user11@contoso.com" not in out[0].subjects     # was: 11, the typo counted


def test_an_attackers_success_shortly_before_does_not_make_the_campaigns_address_the_accounts_own(history):
    people = staff(history, 10)
    friday = campaign(people[:9], datetime(2026, 11, 13, 6, 0).astimezone(), 1)
    stolen = dict(ip="192.0.2.150", asn=64650, country="US", city="Ashburn")
    got_in = at(datetime(2026, 11, 13, 9, 0).astimezone(), **people[9], **stolen)           # the guess worked ...
    again = at(datetime(2026, 11, 13, 10, 0).astimezone(), **people[9], **stolen, error_code=50126)   # an hour later
    out = rules.slow_spray(late(history, friday + [got_in, again]))
    assert [f.key for f in out] == [f"slowspray|tenant|{day(FRIDAY)}"] and "10 accounts" in out[0].title
    # (nothing but its own wrong password ties that address to the campaign, and no MFA was done: the person whose typo
    # that was, or a guess that worked - named and weighed, no break-in: test_slow_spray_got_in. Was: High, "Got in")
    assert "user10@contoso.com" in out[0].subjects and (out[0].score, out[0].severity) == (65, Severity.MEDIUM)
    assert out[0].fields[rules.OWN_RETRY_FIELD] == "user10@contoso.com (without MFA)" and "Got in" not in out[0].fields


HOTEL = dict(ip="192.0.2.210", asn=64620, country="US", city="Boston")


def test_the_persons_laptop_on_a_network_days_after_a_wrong_password_from_there_does_not_make_it_theirs(history):
    people = staff(history, 10)
    tuesday = campaign(people[:9], datetime(2026, 11, 10, 6, 0).astimezone(), 1)
    wrong = at(datetime(2026, 11, 10, 8, 30).astimezone(), **people[9], **HOTEL, error_code=50126)
    sunday = at(datetime(2026, 11, 15, 9, 0).astimezone(), **people[9], **HOTEL, device_id="lap10")   # its own laptop
    out = rules.slow_spray(late(history, tuesday + [wrong, sunday]))
    # on time, on Tuesday, nothing tied that network to the account (was: Sunday's sign-in did, five days later)
    assert [f.key for f in out] == [f"slowspray|tenant|{day(TUESDAY)}"] and "10 accounts" in out[0].title


def test_the_persons_laptop_on_that_network_the_same_morning_makes_it_theirs_as_on_time(history):
    people = staff(history, 10)
    tuesday = campaign(people[:9], datetime(2026, 11, 10, 6, 0).astimezone(), 1)
    morning = at(datetime(2026, 11, 10, 7, 0).astimezone(), **people[9], **HOTEL, device_id="lap10")
    wrong = at(datetime(2026, 11, 10, 8, 30).astimezone(), **people[9], **HOTEL, error_code=50126)
    assert rules.slow_spray(late(history, tuesday + [morning, wrong])) == []            # nine accounts: below the count


def test_a_slow_spray_read_on_time_judges_an_address_of_the_last_hours_as_before(history):
    people = staff(history, 11)
    moved = dict(ip="198.51.100.200", asn=64520, country="CA", city="Toronto")
    history.add([make_signin(-60 * 14, **people[10], **moved)])                       # 14 hours before: still new
    rows = campaign(people[:10], T0 - timedelta(hours=12), 1) + [make_signin(0, **people[10], **moved, error_code=50126)]
    history.add(rows)
    out = rules.slow_spray(RuleContext.build(rows, history, {}, T0 + timedelta(minutes=35)))   # (settled: TYPO_PUT_RIGHT)
    assert [(f.key, f.score, f.fields["Failed attempts"]) for f in out] == [(f"slowspray|tenant|{day(T0)}", 45 + 1 + 5, "11")]
    assert "user11@contoso.com" in out[0].subjects


# ============================================================ a wave of unusual sign-ins (6 h): already one per wave
HOSTING = {"scoring": {"extra_asns": {"64777": ["Example Hosting", "hosting"]}, "lookup_asn_names": False}}


def test_two_waves_days_apart_read_late_are_two_alerts(history):
    people = [person(history, i) for i in range(1, 9)]
    waves = [at(when + timedelta(minutes=20 * n), **who, **dict(ELSEWHERE, ip=f"203.0.113.{80 + i * 4 + n}"))
             for i, (when, group) in enumerate(((TUESDAY, people[:4]), (FRIDAY, people[4:])))
             for n, who in enumerate(group)]
    out = rules.signin_wave(late(history, waves, HOSTING))
    assert sorted(f.key for f in out) == sorted([f"wave|network|64777|{day(TUESDAY)}", f"wave|network|64777|{day(FRIDAY)}"])
    assert all(f.title.startswith("Wave of unusual sign-ins: 4 accounts") for f in out)
