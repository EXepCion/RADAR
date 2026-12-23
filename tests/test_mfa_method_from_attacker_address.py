"""An MFA method registered from an address another alert proved an attacker's is High by itself: whoever holds that
address can complete the account's MFA from now on. Only on that proof (the password was right there, not mere attack
traffic), only for changes that give a new way to complete MFA, and never for the person's own device.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import timedelta

import pytest

from conftest import T0, make_signin
from radar.plugin_api import Severity
from radar.plugins.signin_threats import indicators, rules
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.models import AccountChange
from radar.plugins.signin_threats.rules import RuleContext

ANNA = dict(user_id="u1", upn="anna@contoso.com")
LAPTOP = dict(device_id="lap1", device_name="LAPTOP-2", trust_type="Azure AD joined", compliant=True, os="Windows10",
              browser="Edge 131.0")
HOME = dict(ip="198.51.100.124", asn=64501, country="FI", city="Helsinki")
ATTACKER = dict(ip="203.0.113.150", asn=64511, country="NG", city="Lagos", os="Windows10", browser="Chrome 141.0")
SECURITY_INFO = "19db86c3-b2b9-44cc-b339-36da233a3be2"
REASON = "A new way to complete the account's MFA from an address proven an attacker's"


def change(minutes=0, kind="method_added", actor_ip=ATTACKER["ip"], app_id=""):
    return AccountChange(id=f"c{minutes}{kind}", created=T0 + timedelta(minutes=minutes), user_id="u1",
                         upn="anna@contoso.com", kind=kind, detail="User registered Authenticator App",
                         actor="anna@contoso.com", actor_ip=actor_ip, app_id=app_id)


def mark(history, began=-600, proved=-600, points=indicators.HIGH, source="session_theft"):
    """Another account's alert proved the address."""
    history.add_indicators([Indicator(
        "ip", ATTACKER["ip"], source, "a stolen session", points, "u2", "bob@contoso.com",
        T0 + timedelta(minutes=proved), T0 + timedelta(minutes=proved, days=7), "theft|u2",
        T0 + timedelta(minutes=began))])


def judge(history, signins, changes, now=60, settings=None):
    history.add([make_signin(-60 * 24 * d, **ANNA, **HOME, **LAPTOP) for d in range(3, 20)])
    history.add(list(signins))
    history.add_changes(list(changes))
    [f] = rules.mfa_change(RuleContext.build(list(signins), history, settings or {}, T0 + timedelta(minutes=now)))
    return f


def raised(f):
    return any(t.startswith(REASON) for _p, t in f.factors)


def from_there(minutes=-1, **kw):
    return make_signin(minutes, **{**ANNA, **ATTACKER, **kw})


@pytest.mark.parametrize("kind", ["method_added", "method_changed", "device_credential_added"])
def test_a_method_registered_from_a_proven_attacker_address_is_high(history, kind):
    mark(history)
    f = judge(history, [from_there()], [change(kind=kind)])
    assert f.severity == Severity.HIGH and f.score >= 70 and raised(f)
    assert sum(p for p, _ in f.factors) == f.score                 # (the reasons add up to the score)
    [text] = [t for _p, t in f.factors if t.startswith(REASON)]
    assert "a stolen session (bob@contoso.com" in text             # whose alert proved it


def test_the_address_the_audit_log_names_is_enough_without_a_sign_in_from_it(history):
    mark(history)
    f = judge(history, [], [change()])
    assert f.severity == Severity.HIGH and raised(f)


def test_the_registration_page_s_sign_in_tells_where_the_audit_log_names_another_address(history):
    """(a client on IPv6: Entra names one of Microsoft's own addresses)"""
    mark(history)
    f = judge(history, [from_there(app_id=SECURITY_INFO)], [change(actor_ip="192.0.2.9")])
    assert f.severity == Severity.HIGH and raised(f)


def test_some_other_sign_in_nearby_does_not_say_the_change_was_made_from_there(history):
    mark(history)
    assert not raised(judge(history, [from_there(app_id="some-other-app")], [change(actor_ip="192.0.2.9")]))


def test_an_address_of_mere_attack_traffic_does_not_make_it_high(history):
    mark(history, points=indicators.MEDIUM, source="password_spray")
    f = judge(history, [from_there()], [change()])
    assert not raised(f) and f.severity < Severity.HIGH


def test_an_address_that_became_an_attackers_after_the_change_does_not_make_it_high(history):
    mark(history, began=30, proved=30)
    assert not raised(judge(history, [from_there()], [change()]))


def test_a_proof_that_goes_on_past_the_change_still_counts(history):
    """The time of a proof is that of its alert's latest sign-in: the session used again after the change moves it past
    the change. What counts is when the attacker was first seen there - so the alert does not fall back."""
    mark(history, began=-10, proved=45)
    f = judge(history, [from_there()], [change()])
    assert f.severity == Severity.HIGH and raised(f)


def test_the_persons_own_device_at_that_address_does_not_make_it_high(history):
    mark(history)
    own = make_signin(-1, **ANNA, **{**HOME, "ip": ATTACKER["ip"], "asn": ATTACKER["asn"]}, **LAPTOP)
    assert not raised(judge(history, [own], [change()]))


@pytest.mark.parametrize("kind", ["password_reset_self", "method_deleted"])
def test_a_change_that_gives_no_new_way_to_complete_mfa_is_rated_as_before(history, kind):
    mark(history)
    assert not raised(judge(history, [from_there()], [change(kind=kind)]))


def test_the_attackers_method_among_the_persons_own_changes_counts(history):
    mark(history)
    own = make_signin(-31, **ANNA, **HOME, **LAPTOP)
    f = judge(history, [own, from_there()], [change(-30, actor_ip=HOME["ip"]), change()])
    assert f.severity == Severity.HIGH and raised(f)


def test_with_attacker_addresses_switched_off_it_does_not_make_it_high(history):
    mark(history)
    f = judge(history, [], [change()], settings={"hostile_indicators": {"enabled": False}})
    assert not raised(f)


def test_it_stays_high_when_the_attacker_signs_in_from_elsewhere_afterwards(history):
    mark(history)
    later = make_signin(20, **ANNA, ip="192.0.2.200", asn=64512, country="NL", city="Amsterdam", os="Linux",
                        browser="Firefox 140.0")
    f = judge(history, [from_there(), later], [change()])
    assert f.severity == Severity.HIGH and f.title.endswith("then new device/network")


# ============================================================ given by an admin's account
def admin_change(history, kind="tap_issued", signins=(), settings=None):
    c = change(kind=kind)
    c.actor, c.by_admin = "bob@contoso.com", True
    return judge(history, list(signins), [c], settings=settings)


@pytest.mark.parametrize("kind", ["admin_method_added", "admin_method_changed", "mfa_reset", "tap_issued"])
def test_a_way_to_complete_mfa_an_admin_s_account_gives_from_a_proven_attacker_address_is_high(history, kind):
    mark(history)
    f = admin_change(history, kind)
    assert f.severity == Severity.HIGH and sum(p for p, _ in f.factors) == f.score
    [text] = [t for _p, t in f.factors if t.startswith("A new way to complete the account's MFA")]
    assert "given by bob@contoso.com from 203.0.113.150, an address proven an attacker's: used in a stolen session" in text


def test_an_admin_s_other_changes_and_other_addresses_are_rated_as_before(history):
    mark(history, points=indicators.MEDIUM, source="password_spray")
    assert admin_change(history).severity < Severity.HIGH


def test_an_admin_s_password_reset_from_there_is_rated_as_before(history):
    mark(history)
    assert admin_change(history, "password_reset_admin").severity < Severity.HIGH


def test_an_admin_at_work_there_on_a_laptop_of_their_own_is_not_the_attacker(history):
    admin = dict(user_id="u9", upn="bob@contoso.com")
    laptop = {**LAPTOP, "device_id": "lap9"}
    history.add([make_signin(-60 * 24 * d, **admin, **HOME, **laptop) for d in range(3, 20)])
    mark(history)
    there = make_signin(-10, **admin, **{**laptop, "ip": ATTACKER["ip"], "asn": ATTACKER["asn"]})
    assert admin_change(history, signins=[there]).severity < Severity.HIGH
