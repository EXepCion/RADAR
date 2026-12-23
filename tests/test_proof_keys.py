"""What a finding of the sign-in checks saw - the session, the address, the device, a known attacker address - is
recorded on the finding when it is made (Finding.keys), each with whether it was the account's own at the time: an
address or device it used before the event, an office, an address many people share. What became known only after
the first event of the finding makes nothing the account's own. (radar.ties builds "follows on from" from these.)"""
import sqlite3
from datetime import timedelta

from conftest import T0, make_signin
from radar import linkify, ties
from radar.plugin_api import KEY_KINDS, KEY_SOURCES, Finding, Severity
from radar.plugins.signin_threats import indicators, overview, proofkeys, rules
from radar.plugins.signin_threats.apps import AppStore, app_findings
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.registrations import REGISTERED, Match
from radar.plugins.signin_threats.rules import RuleContext
from test_account_enabled_again import KEPT_AS_LONG, kept_as_long
from test_apps_audit import sp
from test_attacker_discounts import (ABROAD, AWS, COPIED, DAY, FRESH, HOME, LAPTOP, USER, at_home, build,
                                     proxied_by_cloud)
from test_registrations import DEVICE_ID, baseline, drs
from test_registrations_rejudged import (AUTOPILOT, OTHER_ID, Graph, home, noon, plugin_setup, raw, registration_findings,
                                         rejudge, scan)

RISK = dict(risk_during="high", risk_state="atRisk")


def keys(f, kind, source=None):
    """The finding's keys of one kind (and source), by value."""
    return {k.value: k for k in f.keys if k.kind == kind and (source is None or k.source == source)}


def judged(rc, findings):
    proofkeys.attach(rc, findings)
    return findings


def risky(history, minutes=30, settings=None, **kw):
    """A sign-in Entra ID Protection rated risky (any rule would do: this one reports every such sign-in)."""
    s = make_signin(minutes, **{**USER, **RISK, **kw})
    rc = build(history, [s], minutes=minutes + 30, settings=settings)
    out = judged(rc, rules.risky_signin(rc))
    assert len(out) == 1
    return s, out[0]


# ------------------------------------------------------------------ the address, the session, the device
def test_a_new_address_is_not_the_accounts_own(history):
    at_home(history)
    proxy = make_signin(60, **USER, ip="203.0.113.60", asn=64505, country="CA", city="Montreal", session_id="S-new",
                        **COPIED, **FRESH)
    rc = build(history, [proxy])
    f = judged(rc, rules.unfamiliar_signin(rc))[0]
    address = keys(f, "address")["203.0.113.60"]
    assert (address.own, address.source, address.at) == (False, "sign-in", proxy.created)
    assert keys(f, "session")["S-new"].own is False
    assert keys(f, "device") == {}                                               # (no device id: no device key)
    assert all(k.kind in KEY_KINDS and k.source in KEY_SOURCES for k in f.keys)


def test_the_accounts_own_place_and_laptop_are_its_own(history):
    at_home(history)
    s, f = risky(history, **HOME, **LAPTOP, session_id="S-home")
    assert keys(f, "address")[HOME["ip"]].own is True
    assert keys(f, "device")[LAPTOP["device_id"]].own is True
    assert keys(f, "session")["S-home"].own is True


def test_a_new_device_is_not_the_accounts_own_and_neither_is_its_session(history):
    at_home(history)
    _s, f = risky(history, ip="203.0.113.61", asn=64505, device_id="dev-new-1", device_name="DESKTOP-NEW",
                  session_id="S-dev")
    assert keys(f, "device")["dev-new-1"].own is False
    assert keys(f, "session")["S-dev"].own is False and keys(f, "address")["203.0.113.61"].own is False


def test_the_laptop_on_a_new_address_makes_the_session_its_own_not_the_address(history):
    at_home(history)
    _s, f = risky(history, **{**HOME, **LAPTOP, "ip": "203.0.113.62", "asn": 64505}, session_id="S-lap")
    assert keys(f, "device")[LAPTOP["device_id"]].own is True
    assert keys(f, "session")["S-lap"].own is True                               # from a device of the account's own
    # (the laptop signs in from that address at that very time: the account's own device makes it its place)
    assert keys(f, "address")["203.0.113.62"].own is True


def test_both_sides_of_a_stolen_session(history):
    at_home(history)
    history.add([make_signin(0, session_id="S1", **USER, **HOME, **LAPTOP)])
    far = make_signin(3, session_id="S1", **USER, **ABROAD, **COPIED)
    rc = build(history, [far])
    f = judged(rc, rules.session_theft(rc))[0]
    assert keys(f, "address")[HOME["ip"]].own is True and keys(f, "address")[ABROAD["ip"]].own is False
    session = keys(f, "session")["S1"]
    assert session.own is False and session.at == far.created                   # one side is not the account's own
    assert len([k for k in f.keys if k.kind == "session"]) == 1                 # one key for the session (the newest use)


def test_an_office_address_is_own_for_everybody(history):
    at_home(history)
    _s, f = risky(history, ip="192.0.2.10", asn=64509, session_id="S-office",
                  settings={"trusted_ips": {"192.0.2.10": "HQ"}})
    assert keys(f, "address")["192.0.2.10"].own is True
    assert keys(f, "session")["S-office"].own is True


def shared_by(history, ip, accounts):
    history.add([make_signin(-DAY * 5 - i, user_id=f"u{10 + i}", upn=f"user{10 + i}@contoso.com", ip=ip)
                 for i in range(accounts)])


def test_an_address_three_accounts_regularly_use_is_own(history):
    at_home(history)
    shared_by(history, "192.0.2.77", 3)
    _s, f = risky(history, ip="192.0.2.77", asn=64511)
    assert keys(f, "address")["192.0.2.77"].own is True


def test_an_address_two_other_accounts_use_is_not(history):
    at_home(history)
    shared_by(history, "192.0.2.78", 2)
    _s, f = risky(history, ip="192.0.2.78", asn=64511)
    assert keys(f, "address")["192.0.2.78"].own is False


# ------------------------------------------------------------------ what became known after the first event
def finding_about(rc, *signins, rule_id="unfamiliar_signin"):
    f = Finding(key="test|1", title="test", severity=Severity.MEDIUM, rule_id=rule_id,
                occurred_at=min(s.created for s in signins), evidence=rules._evidence(signins))
    return judged(rc, [f])[0]


def test_a_named_location_made_after_the_first_event_makes_nothing_own(history):
    at_home(history)
    first = make_signin(0, **USER, ip="203.0.113.30", asn=64512, session_id="S-nl")
    later = make_signin(30, **USER, ip="203.0.113.31", asn=64512, session_id="S-nl", trusted_network=True,
                        network_names=["Branch"])
    history.add([first, later])
    rc = build(history, minutes=60)
    assert rc.trusted(later)                                                     # (the rules take it for trusted now)
    f = finding_about(rc, first, later)
    assert keys(f, "address")["203.0.113.31"].own is False
    assert keys(f, "session")["S-nl"].own is False


def test_a_named_location_that_was_trusted_before_the_first_event_is_own(history):
    at_home(history)
    history.add([make_signin(-DAY, user_id="u20", upn="carol@contoso.com", ip="203.0.113.31", trusted_network=True)])
    first = make_signin(0, **USER, ip="203.0.113.30", asn=64512)
    later = make_signin(30, **USER, ip="203.0.113.31", asn=64512, trusted_network=True, network_names=["Branch"])
    history.add([first, later])
    f = finding_about(build(history, minutes=60), first, later)
    assert keys(f, "address")["203.0.113.31"].own is True
    assert keys(f, "address")["203.0.113.30"].own is False


def test_a_named_location_at_the_first_event_itself_is_own(history):
    at_home(history)
    s = make_signin(0, **USER, ip="203.0.113.32", asn=64512, trusted_network=True, network_names=["Branch"])
    history.add([s])
    assert keys(finding_about(build(history, minutes=60), s), "address")["203.0.113.32"].own is True


def test_named_locations_count_for_nothing_when_the_settings_say_so(history):
    at_home(history)
    s = make_signin(0, **USER, ip="203.0.113.32", asn=64512, trusted_network=True, network_names=["Branch"])
    history.add([s])
    rc = build(history, minutes=60, settings={"trust_named_locations": False})
    assert keys(finding_about(rc, s), "address")["203.0.113.32"].own is False


def test_a_device_that_became_the_accounts_own_after_the_first_event_is_not(history):
    # a new account whose first device appeared an hour before the finding began: two days later the assessor
    # counts it as the account's own (its first device needs nobody to vouch for it) - at the first event it was not
    account = dict(user_id="u30", upn="erin@contoso.com")
    device = dict(device_id="dev-x", device_name="DESKTOP-X")
    history.add([make_signin(-60, **account, ip="203.0.113.44", asn=64513, **device)])
    first = make_signin(0, **account, ip="203.0.113.45", asn=64513, session_id="S-x1")
    later = make_signin(DAY * 2, **account, ip="203.0.113.44", asn=64513, session_id="S-x2", **device)
    history.add([first, later])
    rc = build(history, minutes=DAY * 2 + 30)
    assert rc.assessor.known_device(later)                                       # (its own by now)
    f = finding_about(rc, first, later)
    assert keys(f, "device")["dev-x"].own is False
    assert keys(f, "session")["S-x2"].own is False
    assert keys(f, "address")["203.0.113.44"].own is False


def test_an_address_first_used_hours_before_the_event_is_not_yet_own(history):
    at_home(history)
    history.add([make_signin(-120, **USER, ip="203.0.113.46", asn=64514)])       # the attacker's own first sign-in
    s = make_signin(0, **USER, ip="203.0.113.46", asn=64514)
    history.add([s])
    assert keys(finding_about(build(history, minutes=30), s), "address")["203.0.113.46"].own is False


# ------------------------------------------------------------------ the cap
def test_at_most_forty_keys_of_a_kind_the_newest(history):
    at_home(history)
    many = [make_signin(m, **USER, ip=f"203.0.113.{100 + m}", asn=64515, session_id=f"S-{m}") for m in range(50)]
    history.add(many)
    f = finding_about(build(history, minutes=90), *many)
    assert proofkeys.CAP == 40
    for kind in ("address", "session"):
        found = [k for k in f.keys if k.kind == kind]
        assert len(found) == proofkeys.CAP
        assert min(k.at for k in found) == many[10].created                     # the oldest ten are left out
    assert "203.0.113.149" in keys(f, "address") and "203.0.113.100" not in keys(f, "address")


def test_one_key_per_value_with_its_newest_use_own_only_when_every_use_was(history):
    at_home(history)
    home_ = make_signin(0, **USER, **HOME, **LAPTOP, session_id="S-mix")
    away = make_signin(20, **USER, ip="203.0.113.47", asn=64516, session_id="S-mix")
    again = make_signin(10, **USER, **HOME, **LAPTOP, session_id="S-mix")
    history.add([home_, away, again])
    f = finding_about(build(history, minutes=60), home_, away, again)
    assert [(k.value, k.at, k.own) for k in f.keys if k.kind == "session"] == [("S-mix", away.created, False)]
    assert keys(f, "address")[HOME["ip"]].at == again.created


# ------------------------------------------------------------------ known attacker addresses
def remember_attacker(history, ip, minutes=-60):
    when = T0 + timedelta(minutes=minutes)
    history.add_indicators([Indicator("ip", ip, "session_theft", "a stolen session", indicators.HIGH, "u9",
                                      "bob@contoso.com", when, when + timedelta(days=7))])


def test_a_known_attacker_address_is_an_attacker_key_and_never_own(history):
    at_home(history)
    shared_by(history, "203.0.113.66", 3)                                         # (even an address many people use)
    remember_attacker(history, "203.0.113.66")
    s = make_signin(30, **USER, ip="203.0.113.66", asn=64517, **RISK)
    rc = build(history, [s], minutes=60)
    found = rules.risky_signin(rc)
    indicators.annotate(rc, found)                                                # (as a scan does)
    f = judged(rc, found)[0]
    assert indicators.addresses_in(f.fields) == ["203.0.113.66"]
    attacker = keys(f, "attacker")["203.0.113.66"]
    assert (attacker.own, attacker.source, attacker.at) == (False, "sign-in", s.created)
    assert keys(f, "address")["203.0.113.66"].own is True                        # the address itself: shared


def test_the_attacker_key_is_there_on_a_re_run_too(history):
    at_home(history)
    remember_attacker(history, "203.0.113.67")
    s = make_signin(30, **USER, ip="203.0.113.67", asn=64517, **RISK)
    rc = build(history, [s], minutes=60)
    rc.rerun = True
    f = judged(rc, rules.risky_signin(rc))[0]                                    # (a re-run names no addresses)
    assert indicators.FIELD not in f.fields and keys(f, "attacker")["203.0.113.67"].own is False


# ------------------------------------------------------------------ fields that must end up as keys
def test_a_registered_device_is_a_registered_key_the_organisations_own_when_it_was_enrolled(history):
    baseline(history)
    s = drs(ip="203.0.113.120")
    history.add([s])
    rc = RuleContext.build([s], history, {}, T0 + timedelta(minutes=5))
    rc.registrations = {s.id: Match(REGISTERED, "WS-00001", DEVICE_ID, AUTOPILOT)}
    f = judged(rc, registration_findings(rules.sensitive_app(rc)))[0]
    assert f.fields[linkify.DEVICE_ID_FIELD] == DEVICE_ID
    device = keys(f, "device", "registered")[DEVICE_ID]
    assert device.own is True and device.at == f.occurred_at                     # enrolled through the organisation
    rc.registrations = {s.id: Match(REGISTERED, "LAPTOP-X", OTHER_ID)}
    g = judged(rc, registration_findings(rules.sensitive_app(rc)))[0]
    assert keys(g, "device", "registered")[OTHER_ID].own is False
    assert s.ip in keys(g, "address", "sign-in")                                 # (and the sign-in that registered it)


def test_the_session_id_field_is_a_key_even_without_its_sign_ins(history):
    f = Finding(key="t|2", title="t", severity=Severity.MEDIUM, rule_id="session_theft", occurred_at=T0,
                fields={"Session ID": "S-only"})
    judged(build(history), [f])
    assert keys(f, "session")["S-only"].own is False and keys(f, "session")["S-only"].at == T0


def test_the_aitm_proxy_names_its_address_as_ip_address(history):
    at_home(history)
    f = proxied_by_cloud(history)[0]
    assert f.fields["IP address"] == AWS["ip"] and "IP" not in f.fields
    rc = build(history, minutes=30)
    rows = [r for r in overview._sessions(rc, 24) if r.kind == "AiTM proxy"]
    assert rows and rows[0].suspicious == AWS["ip"]                              # (the overview reads it)


# ------------------------------------------------------------------ a scan and a re-run of the rules
def test_a_scan_and_a_re_run_record_the_same_keys(tmp_path):
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now, KEPT_AS_LONG)
    when = now - timedelta(hours=2)
    row = {**raw("r-risk", when, ip="203.0.113.50"), "riskLevelDuringSignIn": "high", "riskState": "atRisk",
           "sessionId": "sess-0001"}
    found = [f for f in scan(ctx, Graph(home(now) + [row]), now) if f.rule_id == "risky_signin"]
    assert len(found) == 1
    seen = {(k.kind, k.value, k.own, k.source) for k in found[0].keys}
    assert {("address", "203.0.113.50", False, "sign-in"), ("session", "sess-0001", False, "sign-in")} <= seen
    kept_as_long(ctx.data_dir, now)   # (else a re-run judges nothing again)
    again = [f for f in rejudge(pm, now + timedelta(hours=1)) if f.rule_id == "risky_signin"]
    assert len(again) == 1 and {(k.kind, k.value, k.own, k.source) for k in again[0].keys} == seen
    assert [k.at for k in again[0].keys] == [k.at for k in found[0].keys]


# ------------------------------------------------------------------ applications
def app_store():
    """An application that signed in for days with its credential k1 from 198.51.100.0/24 (CA)."""
    store = AppStore(sqlite3.connect(":memory:"))
    store.learn([sp(i, -24 * 5 + i, ip="198.51.100.5", country="CA") for i in range(20)])
    return store


def app_judged(rows):
    return {f.key.split("|")[0]: f for f in app_findings(app_store(), rows, sp(0, 0).created)}


def test_an_apps_new_credential_is_a_credential_key_from_its_sign_in():
    out = app_judged([sp(1, 0, key="k2", ip="198.51.100.6", country="CA"),
                      sp(2, 0, ip="203.0.113.200", country="US")])
    new = keys(out["appkey"], "credential")["k2"]
    assert (new.own, new.source, new.at) == (False, "sign-in", sp(1, 0).created)
    # the known credential, but from a network it never used: not its own
    assert keys(out["appcc"], "credential")["k1"].own is False


def test_an_apps_known_credential_from_its_known_network_is_own():
    out = app_judged([sp(1, 0, key="k2", ip="198.51.100.6", country="CA"),
                      sp(2, 0, key="k1", ip="198.51.100.7", country="US")])        # (its network, located elsewhere)
    assert keys(out["appcc"], "credential")["k1"].own is True
    assert keys(out["appkey"], "credential")["k2"].own is False


def test_an_apps_sign_in_says_whether_it_came_from_a_network_the_app_runs_on():
    """A rotated secret used from where the app always runs is no step after "credential added": the address is its own."""
    out = app_judged([sp(1, 0, key="k2", ip="198.51.100.6", country="CA"),
                      sp(2, 0, ip="203.0.113.200", country="US")])
    assert keys(out["appkey"], "address")["198.51.100.6"].own is True
    assert keys(out["appcc"], "address")["203.0.113.200"].own is False
    assert ties.from_own_place(out["appkey"].keys, besides=keys(out["appkey"], "credential")["k2"])
    assert not ties.from_own_place(out["appcc"].keys)

