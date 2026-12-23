"""Where an MFA change was made from, when several sessions of the account were going on. A run of background activity
that spans the change says only that something signed in every two hours: it does not outdo the sign-in to the page the
change was made on - by hand or in the background, remembered as long as the sign-ins by hand -, and where nothing tells
the sessions apart the person's laptop at home does not hide a stranger's. The ordinary case stays as quiet as it was.

(For a client on IPv6 Entra's audit entry names one of Microsoft's own addresses: no sign-in comes from it.)
Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import timedelta

import pytest

from conftest import T0, make_signin
from radar.plugin_api import Severity
from radar.plugins.signin_threats import indicators, rules
from radar.plugins.signin_threats.history import SECURITY_INFO_APPS, SignInHistory
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.models import AccountChange
from radar.plugins.signin_threats.rules import RuleContext
from scan_cuts_signins import AMSTERDAM, BASE, BG, CARRIED, LAGOS, PEOPLE, base_world, cut_run
from scan_cuts_signins import mfa_change as change_in
from test_mfa_change_verdict_outlasts_purge import same_whenever_judged

ANNA = dict(user_id="u1", upn="anna@contoso.com")
BOB = dict(user_id="u2", upn="bob@contoso.com")
LAPTOP = dict(device_id="lap1", device_name="LAPTOP-2", trust_type="Azure AD joined", compliant=True, os="Windows10",
              browser="Edge 131.0")
PHONE = dict(os="iOS 18", browser="Mobile Safari")
HOME = dict(ip="198.51.100.124", asn=64501, country="FI", city="Helsinki")
GATEWAY = "192.0.2.1"                                                      # what the audit entry names
EVIL = dict(ip="2001:db8::66", asn=64511, country="NG", city="Lagos", os="Linux", browser="Firefox 140.0")
BACKGROUND = dict(interactive=False, client_app="Mobile Apps and Desktop clients")
PAGE = "19db86c3-b2b9-44cc-b339-36da233a3be2"
PROVEN = "from an address proven an attacker's"


def mobile(n, asn=64503, country="FI"):
    return dict(ip=f"2001:db8:{n:x}::5", asn=asn, country=country, city="Tampere")


def weeks_before(history):
    """Weeks of the laptop at home, and of the phone on mobile data from an address of its own each time."""
    history.add([make_signin(-1440 * d, **ANNA, **HOME, **LAPTOP) for d in range(3, 20)])
    history.add([make_signin(-1440 * d + 60, **ANNA, **mobile(d), **PHONE, **BACKGROUND) for d in range(3, 20)])


def proven(history):
    """Another account's alert proved the stranger's address ten hours before the change."""
    when = T0 - timedelta(hours=10)
    history.add_indicators([Indicator("ip", EVIL["ip"], "session_theft", "a stolen session", indicators.HIGH, "u2",
                                      "bob@contoso.com", when, when + timedelta(days=7), "theft|u2", when)])


def laptop_at_home():
    return [make_signin(m, **ANNA, **HOME, **LAPTOP, **BACKGROUND) for m in range(-480, 60, 30)]


def change(kind="method_added", actor_ip=GATEWAY):
    return AccountChange(id="c1", created=T0, user_id="u1", upn="anna@contoso.com", kind=kind,
                         detail="User registered Authenticator App", actor="anna@contoso.com", actor_ip=actor_ip)


def judge(history, signins, minutes=60, **kw):
    history.add(list(signins))
    history.add_changes([change(**kw)])
    [f] = rules.mfa_change(RuleContext.build(list(signins), history, {}, T0 + timedelta(minutes=minutes)))
    return f


def said(f, text):
    return any(text in t for _p, t in f.factors)


# ============================================================ the page opened in the background
@pytest.mark.parametrize("begun", ["by hand", "in the background"])
def test_the_page_opened_in_a_session_that_was_going_on_is_what_the_change_was_made_from(history, begun):
    """The attacker reads mail first; the security-info page signs in without a prompt 39 minutes later. The laptop at
    home is active all along."""
    weeks_before(history)
    proven(history)
    first = make_signin(-40, **ANNA, **EVIL, **({} if begun == "by hand" else BACKGROUND))
    f = judge(history, laptop_at_home() + [first, make_signin(-1, **ANNA, **EVIL, **BACKGROUND, app_id=PAGE)])
    assert f.severity == Severity.HIGH and said(f, PROVEN)
    assert "nearest sign-in: Lagos, NG (2001:db8::66" in f.fields["Change made from"]


def test_it_says_the_same_when_the_background_sign_ins_are_gone():
    world = laptop_at_home() + [make_signin(m, **ANNA, **EVIL, **BACKGROUND) for m in (-40, 25)] + [
        make_signin(-1, **ANNA, **EVIL, **BACKGROUND, app_id=PAGE)]

    def setup(history):
        weeks_before(history)
        proven(history)

    out = same_whenever_judged(world, [change()], T0 - timedelta(minutes=30), T0 + timedelta(hours=9), setup=setup)
    told = {v for when, found in out if when >= T0 + timedelta(minutes=60) for v in found.values()}
    assert len(told) == 1
    assert next(iter(told))[0] == Severity.HIGH


def _phished(world, asked_from, place):
    """Anna's laptop at home every 10 minutes; a stranger's session from ``asked_from`` for 40 minutes, the page
    opened in it in the background, the method registered a minute later."""
    anna, t = PEOPLE[0], BASE + timedelta(hours=1)
    for k in range(40):
        world.signin(BASE + timedelta(minutes=10 * k + 1), anna, BG, ip=anna.home_ip, device=anna.laptop, managed=True,
                     steps=CARRIED, session="home")
    evil = dict(ip=asked_from, place=place, steps=CARRIED, session="z", os_="Linux", browser="Firefox 140.0")
    world.signin(t + timedelta(minutes=60), anna, BG, **evil)
    world.signin(t + timedelta(minutes=99), anna, BG, **evil, app="My Signins", app_id=PAGE)
    change_in(world, t + timedelta(minutes=100), anna, GATEWAY)
    return world.finish()


def _alert(tmp_path, world):
    scans = [BASE + timedelta(minutes=30 * k) for k in range(1, 16)]
    found = cut_run(tmp_path / "run", world, scans).end_state()["alerts"]
    [a] = [a for k, a in found.items() if k.startswith("mfachg")]
    return a


def test_whole_scans_name_the_stranger_s_address(tmp_path):
    a = _alert(tmp_path, _phished(base_world(3), EVIL["ip"], LAGOS))
    assert any(EVIL["ip"] in f[1] for f in a["factors"])


def test_whole_scans_rate_it_high_where_another_account_proved_the_address(tmp_path):
    w = base_world(3)
    w.signin(BASE + timedelta(hours=1), PEOPLE[1], ip=EVIL["ip"], place=AMSTERDAM, session="zb")
    a = _alert(tmp_path, _phished(w, EVIL["ip"], AMSTERDAM))
    assert a["severity"] == Severity.HIGH and any("proven an attacker's" in f[1] for f in a["factors"])


# ============================================================ nothing tells the sessions apart
def test_without_a_sign_in_to_the_page_the_stranger_s_session_is_not_hidden_by_the_laptop_at_home(history):
    weeks_before(history)
    f = judge(history, laptop_at_home() + [make_signin(m, **ANNA, **EVIL, **BACKGROUND) for m in (-40, 30)])
    assert "Lagos, NG" in f.fields["Change made from"] and f.severity >= Severity.LOW


def test_a_run_that_began_with_the_page_hours_ago_is_no_sign_in_to_the_page_now(history):
    """The laptop's day began with the page at 04:00; the page is opened from elsewhere a minute before the change."""
    weeks_before(history)
    laptop = laptop_at_home()
    laptop[0].app_id = PAGE
    f = judge(history, laptop + [make_signin(-1, **ANNA, **EVIL, **BACKGROUND, app_id=PAGE)])
    assert "Lagos, NG" in f.fields["Change made from"]


def test_a_stranger_long_before_the_change_is_not_taken_for_it(history):
    weeks_before(history)
    f = judge(history, laptop_at_home() + [make_signin(-50, **ANNA, **EVIL)])
    assert "Helsinki, FI (198.51.100.124" in f.fields["Change made from"]


# ============================================================ the ordinary case stays quiet
@pytest.mark.parametrize("provider", [dict(asn=64503), dict(asn=64520, country="GR")], ids=["own provider", "abroad"])
@pytest.mark.parametrize("kind", ["method_added", "password_reset_self", "device_credential_added"])
def test_the_person_s_phone_on_mobile_data_makes_no_alarm_of_a_change(history, provider, kind):
    """Laptop at home and phone on mobile data (no device id, a new address every hour) both active: as quiet as with
    the laptop alone, as far as where the change was made goes."""
    weeks_before(history)
    phone = [make_signin(m, **ANNA, **mobile(900 + m // 60, **provider), **PHONE, **BACKGROUND)
             for m in range(-190, 60, 20)]
    f = judge(history, laptop_at_home() + phone, kind=kind)
    assert f.severity == Severity.INFO and "Helsinki, FI (198.51.100.124" in f.fields["Change made from"]


@pytest.mark.parametrize("background", [False, True])
def test_the_page_opened_on_the_own_laptop_stays_quiet(history, background):
    weeks_before(history)
    page = make_signin(-2, **ANNA, **HOME, **LAPTOP, app_id=PAGE, **(BACKGROUND if background else {}))
    f = judge(history, laptop_at_home() + [page])
    assert f.severity == Severity.INFO and f.score == 0


# ============================================================ what the history remembers of the pages
def test_only_successful_background_sign_ins_to_the_pages_are_remembered_and_as_long_as_those_by_hand(history):
    now, old = T0 + timedelta(days=40), T0 + timedelta(days=39)
    page = dict(**ANNA, **HOME, **BACKGROUND)

    def at(minutes, **kw):
        return make_signin(39 * 1440 + minutes, **{**page, **kw})

    kept = [at(n, app_id=app) for n, app in enumerate(sorted(SECURITY_INFO_APPS))]
    history.add(kept + [at(10, app_id="another-app"), at(11, app_id=PAGE, error_code=50074),
                        at(12, app_id=PAGE, interactive=True), make_signin(0, **page, app_id=PAGE)])
    history.purge(now - timedelta(days=30), now - timedelta(hours=3))
    span = (T0 - timedelta(days=1), now)
    assert [s.id for s in history.page_signins("u1", *span)] == [s.id for s in kept]
    assert history.page_signins("u2", *span) == [] == history.page_signins("u1", T0, old - timedelta(minutes=1))
    # (nothing else sees them for longer than before: of the sign-ins only the one by hand is left)
    assert [s.interactive for s in history.query(*span)] == [True]


def test_a_page_sign_in_completed_later_is_remembered_as_completed(history):
    s = make_signin(0, **{**ANNA, "upn": ""}, ip=HOME["ip"], app_id=PAGE, **BACKGROUND)
    history.add([s])
    full = make_signin(0, **ANNA, **HOME, app_id=PAGE, **BACKGROUND)
    full.id = s.id
    history.add([full])
    assert [x.upn for x in history.page_signins("u1", T0, T0)] == ["anna@contoso.com"]


def test_a_history_of_the_version_before_brings_the_pages_it_still_holds(tmp_path):
    path = tmp_path / "signins.db"
    h = SignInHistory(path)
    s = make_signin(0, **ANNA, **HOME, app_id=PAGE, **BACKGROUND)
    h.add([s, make_signin(1, **ANNA, **HOME, **BACKGROUND)])
    h.conn.executescript("DROP TABLE page_signins; DELETE FROM meta WHERE key='page_signins'")
    h.close()
    for _start in range(2):
        h = SignInHistory(path)
        assert [x.id for x in h.page_signins("u1", T0, T0 + timedelta(hours=1))] == [s.id]
        h.close()
