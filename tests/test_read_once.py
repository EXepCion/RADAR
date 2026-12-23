"""A large made-up tenant is judged in the time a scan has: what the checks need about an account - its countries,
its 30-day profile - is read once per run of the rules, not once for each of its sign-ins, and gives exactly what the
history gives when it is asked each time. (Measured with tests/bench_scale.py on 3,000 accounts with three days to
catch up on: new_country took over three minutes, signin_wave half a minute - each sign-in asked the history again.)

Also here: a check that now works in memory can still be stopped by its time limit (it asks rc.check_time once per
account or sign-in it goes through)."""
import random
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest

from radar.plugins.signin_threats import presence, rules, scoring
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.rules import RuleContext

from conftest import T0, make_signin

DAY, HOUR = 24 * 60, 60
NOW = T0 + timedelta(hours=1)
PLACES = [("CA", "Toronto", 43.65, -79.38), ("US", "Chicago", 41.88, -87.63), ("DK", "Copenhagen", 55.68, 12.57),
          ("BR", "Sao Paulo", -23.55, -46.63), ("KR", "Seoul", 37.57, 126.98)]
KINDS = ("asn", "device", "client", "anonday", "ip", "app", "proto", "country", "mfadev", "appnet")


@contextmanager
def traced(history):
    """The statements the history runs meanwhile."""
    statements: list[str] = []
    history.conn.set_trace_callback(statements.append)
    try:
        yield statements
    finally:
        history.conn.set_trace_callback(None)


def varied(history, accounts=6, days=12, seed=3):
    """Made-up sign-ins of several accounts over days: by hand and in the background, at home and abroad, some failed,
    some without a country, several devices, networks and addresses (IPv6 among them), anonymizer days, twins (one id
    for a sign-in by hand and its background record)."""
    rng = random.Random(seed)
    rows = []
    for a in range(accounts):
        for k in range(days * 8):
            cc, city, lat, lon = rng.choice(PLACES[:2]) if rng.random() < .8 else rng.choice(PLACES)
            rows.append(make_signin(
                -rng.uniform(0, days * DAY), user_id=f"u{a}", upn=f"user{a}@contoso.com", country="" if rng.random() < .05 else cc,
                city=city, lat=lat, lon=lon, interactive=rng.random() < .6,
                ip=rng.choice([f"198.51.100.{a + 1}", f"203.0.113.{rng.randrange(1, 250)}", f"2001:db8:{a}:{rng.randrange(3)}::{rng.randrange(1, 9)}"]),
                asn=rng.choice([64500, 64501, 64510 + a, None]), error_code=0 if rng.random() < .85 else rng.choice([50126, 50074, 500121]),
                device_id=rng.choice(["", f"dev-{a}-1", f"dev-{a}-2", f"dev-{a}-{k % 7}"]), os=rng.choice(["Windows10", "Ios 18.1"]),
                browser=rng.choice(["Edge 131.0", "Chrome 131.0"]), mfa_device_id=rng.choice(["", f"mfa-{a}"]),
                risk_events=["anonymizedIPAddress"] if rng.random() < .1 else [], app=rng.choice(["Office 365", "Microsoft Teams"])))
    for k in range(4):  # twins
        rows += [make_signin(-k * DAY - 7, id=f"twin{k}", user_id="u1", upn="user1@contoso.com", country="KR", interactive=True),
                 make_signin(-k * DAY - 7, id=f"twin{k}", user_id="u1", upn="user1@contoso.com", country="KR", interactive=False)]
    history.add(rows)
    return rows


def moments(history, rows, user=None):
    """Times to ask at: before and after everything, at sign-ins (one at that very time is not before it), just after
    them, and at the very times the account's profile entries began."""
    stamps = sorted({s.created for s in rows})
    out = [T0 - timedelta(days=60), T0 + timedelta(days=1), *stamps[::5], *(t + timedelta(microseconds=1) for t in stamps[::7])]
    if user:
        out += [datetime.fromtimestamp(f, timezone.utc) for (f,) in
                history.conn.execute("SELECT first_ts FROM profile WHERE user_id=?", (user,))]
    return out


def users(rows):
    return sorted({s.user_id for s in rows}) + ["nobody"]


# ================================================================================ 1. the countries of an account
def test_the_countries_counted_in_memory_are_those_the_history_counts_and_in_its_order(history):
    rows = varied(history)
    for user in users(rows):
        known = history.country_times(user)
        for before in moments(history, rows):
            for by_hand in (False, True):
                assert list(known.before(before, by_hand).items()) == list(history.user_countries(user, before, by_hand).items())


def test_the_same_without_the_sign_ins_the_rules_must_not_see(history):
    rows = varied(history)
    hidden = frozenset({s.id for s in rows[::9]} | {"twin1", "twin2"})
    without = rules._Without(history, hidden)
    for user in users(rows):
        known = without.country_times(user)
        for before in moments(history, rows):
            for by_hand in (False, True):
                assert list(known.before(before, by_hand).items()) == list(without.user_countries(user, before, by_hand).items())


def test_the_rules_countries_are_what_they_were_less_the_machines(history):
    rows = varied(history)
    rc = RuleContext.build([], history, {}, NOW)
    for user in users(rows):
        for before in moments(history, rows)[::3]:
            for by_hand in (False, True):
                expected = history.user_countries(user, before, by_hand)
                expected.subtract(rc.machines.signins(user, before, by_hand))
                assert list(rc.countries(user, before, by_hand).items()) == list((+expected).items())


def test_what_was_read_once_is_read_again_after_a_check_was_stopped(history):
    """(RuleContext.forget_reads: a check that ran out of time may have left a read half done.)"""
    varied(history, accounts=2, days=3)
    rc = RuleContext.build([], history, {}, NOW)
    rc.countries("u1", NOW, False), rc.profile("u1")
    assert rc._countries and rc._profiles
    rc.forget_reads()
    assert rc._countries == {} and rc._profiles == {}


def baseline(history, accounts=3, days=9):
    history.add([make_signin(-d * DAY - m, user_id=f"u{a}", upn=f"user{a}@contoso.com", ip=f"198.51.100.{a + 1}", asn=64500)
                 for a in range(accounts) for d in range(1, days) for m in range(3)])


def countries_asked(statements):
    return [s for s in statements if "FROM signins" in s and "country<>''" in s]


def test_new_country_asks_for_an_accounts_countries_once_however_many_of_its_sign_ins_are_new(history):
    baseline(history)
    new = [make_signin(-m, user_id=f"u{a}", upn=f"user{a}@contoso.com", ip=f"198.51.100.{a + 1}", asn=64500,
                       **({"country": "DK", "city": "Copenhagen", "lat": 55.68, "lon": 12.57} if m % 10 == 0 else {}))
           for a in range(3) for m in range(40)]
    history.add(new)
    rc = RuleContext.build(new, history, {}, NOW)
    with traced(history) as statements:
        found = rules.new_country(rc)
    assert sorted(f.key for f in found) == [f"country|u{a}|DK" for a in range(3)]
    assert len(countries_asked(statements)) == 3


def test_the_background_rule_asks_for_them_once_per_account_too(history):
    baseline(history)
    new = [make_signin(-h * HOUR - m, user_id=f"u{a}", upn=f"user{a}@contoso.com", interactive=False, asn=64999,
                       ip=f"203.0.113.{10 * a + h}", country=cc, city=city, lat=lat, lon=lon)
           for a in range(3) for h, (cc, city, lat, lon) in enumerate(PLACES[2:]) for m in range(5)]
    history.add(new)
    rc = RuleContext.build(new, history, {}, NOW)
    with traced(history) as statements:
        rules.new_country_background(rc)
    assert len(countries_asked(statements)) == 3


# ================================================================================ 2. the profile of an account
def test_an_accounts_profile_read_once_answers_what_the_history_answers(history):
    rows = varied(history)
    for user in users(rows):
        p = history.account_profile(user)
        assert p.first_seen() == history.user_first_seen(user)
        for before in moments(history, rows, user):
            assert p.devices(before) == history.user_devices(user, before)
            assert p.asns(before) == history.user_asns(user, before)
            assert p.clients(before) == history.user_clients(user, before)
            assert p.anon_days(before) == history.user_anon_days(user, before)
            for kind in KINDS:
                assert p.values(kind, before) == history.user_profile(user, kind, before)
        known = list(history.conn.execute("SELECT kind, value FROM profile WHERE user_id=?", (user,)))
        for kind, value in known + [("device", "nothing"), ("ip", "192.0.2.1"), ("country", "ZZ"), ("asn", 64500)]:
            assert p.first_use(kind, value) == history.first_use(user, kind, value)
        for asn in (64500, 64501, 64511, 1, None, "64500"):
            assert p.network_stats(asn) == history.user_network_stats(user, asn)


def profile_asked(statements):
    return [s for s in statements if "FROM profile WHERE user_id=" in s]


def test_the_assessor_reads_an_accounts_profile_once_however_many_of_its_sign_ins_it_judges(history):
    rows = varied(history)
    new = [s for s in rows if s.user_id == "u2"][:80]
    rc = RuleContext.build(new, history, {}, NOW)
    with traced(history) as statements:
        for s in new:
            rc.assessor.assess(s, 30, "an example")
            rc.assessor.own_place(s)
            rc.assessor.asns(s)
            rc.assessor.authenticators(s)
    assert len(profile_asked(statements)) == 1


def test_signin_wave_asks_about_devices_only_for_sign_ins_from_an_address_the_account_does_not_know(history, monkeypatch):
    home = dict(ip="198.51.100.10", asn=64500, device_id="dev-1", os="Windows10", browser="Edge 131.0")
    history.add([make_signin(-d * DAY, user_id=f"u{a}", upn=f"user{a}@contoso.com", **home) for a in range(5) for d in range(1, 9)])
    new = [make_signin(-m, user_id=f"u{a}", upn=f"user{a}@contoso.com", **home) for a in range(5) for m in range(30)]
    history.add(new)
    asked = []
    known_device = scoring.Assessor.known_device
    monkeypatch.setattr(scoring.Assessor, "known_device", lambda self, s: asked.append(s.id) or known_device(self, s))
    rc = RuleContext.build(new, history, {}, NOW)
    assert rules.signin_wave(rc) == [] and asked == []


def test_what_is_foreign_to_an_account_is_judged_as_before(history):
    rows = varied(history)
    rc = RuleContext.build([], history, {}, NOW)
    for s in rows[::3]:
        for networks in (True, False):
            h = rc.history
            expected = not (rc.trusted(s) or rc.assessor.known_device(s)) and (
                not rules._own_place(rc, s) if not networks else not (
                    (s.asn and s.asn in rc.assessor.asns(s))
                    or s.ip in (known := h.user_profile(s.user_id, "ip", s.created))
                    or rules._ip_net(s.ip) in {rules._ip_net(i) for i in known}))
            assert rules._foreign_to_user(rc, s, networks) == expected


# ================================================================================ 3. background activity abroad
def test_background_activity_in_a_country_the_account_knows_reads_no_activity_record(history):
    baseline(history)
    new = [make_signin(-m, user_id=f"u{a}", upn=f"user{a}@contoso.com", interactive=False, ip="203.0.113.9", asn=64999)
           for a in range(3) for m in range(20)]
    history.add(new)
    rc = RuleContext.build(new, history, {}, NOW)
    with traced(history) as statements:
        assert rules.new_country_background(rc) == []
    assert [s for s in statements if "FROM activity" in s and "user_id=" in s] == []


def test_whether_a_device_is_elsewhere_reads_only_that_devices_runs_and_finds_what_it_found(history, monkeypatch):
    rows = varied(history)
    rc = RuleContext.build([], history, {}, NOW)
    asked = []
    activity = type(history).activity
    monkeypatch.setattr(type(history), "activity", lambda self, *a, **kw: asked.append(kw.get("device")) or activity(self, *a, **kw))
    pairs = [(s, s.created, s.created + timedelta(hours=k % 3)) for k, s in enumerate(rows) if s.device_id and s.country][::4]
    found = [rules._device_elsewhere(rc, s, first, last) for s, first, last in pairs]
    assert asked and all(device for device in asked)
    monkeypatch.setattr(type(history), "activity", lambda self, *a, device=None, **kw: activity(self, *a, **kw))
    assert found == [rules._device_elsewhere(rc, s, first, last) for s, first, last in pairs]   # all runs, as before
    assert any(found)


# ================================================================================ 4. smaller things
def attempts_read(statements, user):
    return [s for s in statements if "FROM signins" in s and f"user_id='{user}'" in s]


def test_a_password_attack_on_an_account_needs_enough_wrong_passwords_from_enough_addresses_before_it_is_read(history):
    one_address = [make_signin(-m * 7, user_id="u1", upn="user1@contoso.com", error_code=50126, ip="203.0.113.5", asn=64999)
                   for m in range(12)]
    too_few = [make_signin(-m * 7, user_id="u2", upn="user2@contoso.com", error_code=50126, ip=f"203.0.113.{20 + m}",
                           asn=64990 + m) for m in range(7)]
    spread = [make_signin(-d * DAY - m, user_id="u3", upn="user3@contoso.com", error_code=50126, ip=f"203.0.113.{40 + 4 * d + m}",
                          asn=64980 + m) for d in (0, 5) for m in range(4)]   # 8 from 8 addresses - never 8 in 72 h
    new = one_address + too_few + spread
    history.add(new)
    rc = RuleContext.build(new, history, {}, NOW)
    with traced(history) as statements:
        assert rules.distributed_attack(rc) == []
    assert attempts_read(statements, "u1") == [] and attempts_read(statements, "u2") == []
    assert attempts_read(statements, "u3") and all("error_code IN" in s for s in attempts_read(statements, "u3"))


def test_a_disabled_account_is_read_for_its_refused_attempts_only(history):
    history.add([make_signin(-m, user_id="u5", upn="left@contoso.com", interactive=False) for m in range(30)])
    new = [make_signin(-m * 3, user_id="u5", upn="left@contoso.com", error_code=rules.DISABLED_CODE, interactive=False)
           for m in range(15)]
    history.add(new)
    rc = RuleContext.build(new, history, {}, NOW,
                           accounts=AccountDirectory({"u5": AccountInfo(user_id="u5", upn="left@contoso.com", enabled=False)}))
    with traced(history) as statements:
        (found,) = rules.account_state(rc)
    assert found.fields["Attempts"] == "15"
    read = attempts_read(statements, "u5")
    assert read and all(f"error_code IN ({rules.DISABLED_CODE})" in s for s in read)


ADDRESSES = ["198.51.100.7", "198.51.100.200", "2001:db8:1:2::5", "2001:db8:1:2:ffff::9", "2001:db8:9::1", "", "nonsense",
             "10.0.0.1", "::1", None]


@pytest.mark.parametrize("fn", [presence.prefix, rules._ip_net], ids=["prefix", "_ip_net"])
def test_an_addresss_network_is_worked_out_once(fn):
    plain = fn.__wrapped__
    for ip in ADDRESSES * 2:
        assert fn(ip) == plain(ip)
    hits = fn.cache_info().hits
    fn("198.51.100.7")
    assert fn.cache_info().hits == hits + 1


def spray(history, accounts=6, successes=100, failures=4):
    """Wrong passwords from foreign addresses on several accounts, each account busy at home meanwhile."""
    rows = []
    for a in range(accounts):
        rows += [make_signin(-m * 5, user_id=f"u{a}", upn=f"user{a}@contoso.com", ip=f"198.51.100.{a + 1}", asn=64500)
                 for m in range(successes)]
        rows += [make_signin(-m * 61 - a, user_id=f"u{a}", upn=f"user{a}@contoso.com", error_code=50126,
                             ip=f"203.0.113.{40 * (m % 4) + a}", asn=64990 + m) for m in range(failures)]
    history.add(rows)
    return RuleContext.build(rows, history, {"slow_spray": {"min_accounts": 5}}, NOW)


def test_a_wrong_password_put_right_is_looked_up_by_its_address_not_against_every_sign_in(history, monkeypatch):
    rc = spray(history)
    calls = []
    plain = rules._ip_net
    monkeypatch.setattr(rules, "_ip_net", lambda ip: calls.append(ip) or plain(ip))
    assert rules.slow_spray(rc)
    assert len(calls) < 3 * 6 * (100 + 4) + 100      # (each wrong password against each sign-in: 4,800 and more)


@pytest.mark.parametrize("minutes, put_right", [(-5, True), (30, True), (-5.02, False), (30.02, False), (0, True)])
def test_a_typo_is_put_right_within_the_same_minutes_as_before(history, minutes, put_right):
    rows = []
    for a in range(6):
        rows += [make_signin(-a, user_id=f"u{a}", upn=f"user{a}@contoso.com", error_code=50126, ip=f"203.0.113.{a + 1}",
                             asn=64990 + a)]
    rows.append(make_signin(-0 + minutes, user_id="u0", upn="user0@contoso.com", ip="203.0.113.1", asn=64990))
    history.add(rows)
    found = rules.slow_spray(RuleContext.build(rows, history, {"slow_spray": {"min_accounts": 5}}, NOW + timedelta(hours=1)))
    counted = {e.get("User") or e.get("Account") for f in found for e in f.evidence}
    assert bool(found) and (("user0@contoso.com" not in str(found[0].evidence)) == put_right), found[0].evidence if found else counted


# ================================================================================ 5. stopped in time all the same
LOOPS = ["signin_wave", "impossible_travel", "slow_spray", "new_country", "new_country_background", "mfa_fatigue",
         "account_state", "password_not_completed", "distributed_attack"]


def busy(history):
    """Something for each of those checks to go through."""
    rows = varied(history, accounts=6, days=10)
    rows += [make_signin(-m, user_id=f"u{a}", upn=f"user{a}@contoso.com", error_code=rules.MFA_DENIED_CODE)
             for a in (1, 3, 5) for m in range(4)]
    rows += [make_signin(-m, user_id=f"u{a}", upn=f"user{a}@contoso.com", error_code=rules.DISABLED_CODE, interactive=False)
             for a in (0, 2, 4) for m in range(12)]
    rows += [make_signin(-m * 3 - a, user_id=f"u{a}", upn=f"user{a}@contoso.com", error_code=50126, ip=f"203.0.113.{m + 1}",
                         asn=64900 + m) for a in range(6) for m in range(9)]
    rows += [make_signin(-30 - a, user_id=f"u{a}", upn=f"user{a}@contoso.com", error_code=50074, password_ok=True,
                         auth_methods=["Password"], ip="203.0.113.99", asn=64899, country="BR") for a in range(3)]
    history.add(rows)
    new = [s for s in rows if s.created >= T0 - timedelta(days=1)]
    accounts = AccountDirectory({f"u{a}": AccountInfo(user_id=f"u{a}", upn=f"user{a}@contoso.com", enabled=False)
                                 for a in (0, 2, 4)})
    return RuleContext.build(new, history, {"slow_spray": {"min_accounts": 5}}, NOW + timedelta(hours=1), accounts=accounts)


@pytest.mark.parametrize("rule_id", LOOPS)
def test_a_check_that_works_in_memory_still_looks_at_the_clock_as_it_goes(history, monkeypatch, rule_id):
    rc = busy(history)
    looked = []
    monkeypatch.setattr(RuleContext, "check_time", lambda self: looked.append(1))
    rule = next(r for r in rules.RULES if r.meta.id == rule_id)
    rule.evaluate(rc)
    assert len(looked) >= 3
