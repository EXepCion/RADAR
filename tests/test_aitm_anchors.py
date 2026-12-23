"""AiTM phishing and session replay, judged by what ties a side to the account (scoring.Assessor.own_place): an office
network, a device of the account's own, an address it used more than 12 h before (its /24, IPv6 its /64) or one its
own device signs in from at the time.

- A session used on another network and then again on the MFA's network: going back and forth is one device on two
  network paths only when the side that used the session elsewhere is the account's own. That the MFA's side carries
  on - the person at home - says nothing about who used the session elsewhere: a cookie an infostealer took from the
  person's browser is used by the thief while the person keeps working.
- A fresh MFA through a hosting network is passed over as the person's own VPN exit only when the address is tied to
  the account: an attacker can rent a server with the provider the person habitually uses."""
from datetime import timedelta

from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules, scoring
from radar.plugins.signin_threats.rules import RuleContext

from conftest import T0, make_signin

DAY = 60 * 24
USER = dict(user_id="u1", upn="alice@contoso.com")
PRIVATE = dict(os="Windows10", browser="Edge 140.0")      # a private computer: no device id
PHONE_APP = dict(os="Ios 27.2.0", browser="Mobile Safari 27.0")   # a phone app that sends no device id
HOME = dict(ip="198.51.100.10", asn=64500, country="CA", city="Toronto", lat=43.65, lon=-79.38)   # (64500: an ISP)
AT_HOME = dict(HOME, ip="198.51.100.77")                  # another address of the same line (the same /24)
CARRIER = dict(asn=64510, country="CA", city="Toronto", lat=43.65, lon=-79.38)   # mobile data
THIEF = dict(ip="203.0.113.30", asn=64531, country="CA", city="Montreal", lat=45.50, lon=-73.57)  # never used here
VPS = dict(asn=14061, country="CA", city="Toronto", lat=43.65, lon=-79.38)        # DigitalOcean: hosting
FRESH = dict(auth_methods=["Password", "Mobile app notification"])


def build(history, new=(), minutes=120):
    history.add(list(new))
    return RuleContext.build(list(new), history, {}, T0 + timedelta(minutes=minutes))


def factor(f, *words):
    """The (points, reason) of a finding whose reason holds all the words (None: none does)."""
    return next(((p, r) for p, r in f.factors if all(w in r for w in words)), None)


def replays(rc):
    return [f for f in rules.aitm_replay(rc) if f.key.startswith("replay|")]


def at_home(history):
    """Ordinary sign-ins from home on a private computer, one a day."""
    history.add([make_signin(-DAY * d, **USER, **HOME, **PRIVATE) for d in range(1, 11)])


# ------------------------------------------------------------------ the session used elsewhere, the person carries on
def test_a_cookie_used_elsewhere_while_the_person_works_on_at_home_is_no_back_and_forth(history):
    """An infostealer's theft: the person does the MFA at home, the thief uses the stolen cookie on a network of his
    own, the person keeps working at home. The return is the account's own - and proves only that the MFA side is the
    person, which it is in a theft as well."""
    at_home(history)
    mfa = make_signin(0, session_id="S", **USER, **AT_HOME, **PRIVATE, **FRESH)
    thief = make_signin(20, session_id="S", **USER, **THIEF, **PRIVATE, interactive=False)
    history.add([mfa])
    alone = replays(build(history, [thief]))
    assert len(alone) == 1 and factor(alone[0], "alternately") is None
    history.add([make_signin(25, session_id="S", **USER, **AT_HOME, **PRIVATE, interactive=False)])  # the person, on
    out = replays(build(history, [thief]))
    assert len(out) == 1
    points, why = factor(out[0], "alternately")
    assert points == 0                                                    # was -15: the return was the account's own
    assert "says nothing about who used it" in why
    assert "nothing ties" in why                                          # (no other line says so here)
    assert out[0].score == alone[0].score                                 # going back and forth lowers nothing


def test_a_cookie_used_through_the_persons_own_carrier_says_once_that_nothing_ties_that_side(history):
    """The thief rents a mobile proxy with the person's own carrier: both networks are ones the account uses. The line
    about the networks already says that nothing ties the side that used the session to the account - the line about
    the back and forth does not say it again."""
    at_home(history)
    phone = dict(device_id="dev-iph-1", device_name="iPhone 16", **PHONE_APP)
    history.add([make_signin(-DAY * d + 60, **USER, **CARRIER, ip=f"2001:db8:{d}::1", **phone, interactive=False)
                 for d in range(1, 11)])                                  # the person's phone on mobile data
    mfa = make_signin(0, session_id="S", **USER, **AT_HOME, **PRIVATE, **FRESH)
    thief = make_signin(20, session_id="S", **USER, **CARRIER, ip="2001:db8:99::5", **PRIVATE, interactive=False)
    back = make_signin(25, session_id="S", **USER, **AT_HOME, **PRIVATE, interactive=False)
    history.add([mfa, back])
    out = replays(build(history, [thief]))
    assert len(out) == 1
    assert factor(out[0], "Both networks are ones the user uses")[0] == 0
    points, why = factor(out[0], "alternately")
    assert points == 0 and "says nothing about who used it" in why and "nothing ties" not in why
    assert sum("nothing ties the side" in r for _p, r in out[0].factors) == 1
    assert out[0].severity >= Severity.LOW


def test_a_session_used_from_another_place_of_the_persons_own_still_goes_back_and_forth_at_a_discount(history):
    """The genuine case: a phone app between the Wi-Fi at home and mobile data whose /24 it has used for days - the
    side that used the session elsewhere is the account's own."""
    history.add([make_signin(-DAY * d, **USER, **HOME, **PHONE_APP) for d in range(1, 11)])
    history.add([make_signin(-DAY * d + 60, **USER, **CARRIER, ip="192.0.2.40", **PHONE_APP, interactive=False)
                 for d in range(1, 11)])
    mfa = make_signin(0, session_id="S", **USER, **AT_HOME, **PHONE_APP, **FRESH)
    mobile = make_signin(20, session_id="S", **USER, **CARRIER, ip="192.0.2.41", **PHONE_APP, interactive=False)
    back = make_signin(25, session_id="S", **USER, **AT_HOME, **PHONE_APP, interactive=False)
    history.add([mfa, back])
    out = replays(build(history, [mobile]))
    assert len(out) == 1 and out[0].severity == Severity.INFO
    assert factor(out[0], "Both networks")[0] == -30
    assert factor(out[0], "alternately")[0] == -15


# ------------------------------------------------------------------ a fresh MFA at the person's own hosting provider
def vpn_user(history):
    """A private computer at home and, every day, through the person's own VPN server at a hoster (192.0.2.198)."""
    at_home(history)
    history.add([make_signin(-DAY * d + 60, **USER, **VPS, ip="192.0.2.198", **PRIVATE, **FRESH) for d in range(1, 11)])


def proxied(history, ip):
    s = make_signin(0, **USER, **VPS, ip=ip, **PRIVATE, **FRESH)
    return [f for f in rules.aitm_replay(build(history, [s])) if f.key.startswith("aitm|")]


def test_a_fresh_mfa_through_the_persons_own_vpn_exit_is_passed_over(history):
    vpn_user(history)
    assert proxied(history, "192.0.2.199") == []                         # the /24 the account has used for days


def test_a_fresh_mfa_at_the_persons_hosting_provider_from_an_address_nothing_ties_to_them_is_judged(history):
    """A phishing server rented with the provider the person's VPN runs at: the habitual network is cut to its small
    share (nothing ties the address to the account) - and the sign-in is judged, not passed over. A new exit of the
    person's own VPN at that provider looks the same."""
    vpn_user(history)
    out = proxied(history, "203.0.113.199")
    assert len(out) == 1                                                  # was passed over: "habitual network"
    points, why = factor(out[0], "Habitual network")
    assert points == scoring.UNANCHORED_HABITUAL_NETWORK and scoring.NOT_TIED in why
    assert out[0].severity >= Severity.LOW
