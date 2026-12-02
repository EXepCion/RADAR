"""What the account knows - its provider, its kind of browser, its Authenticator, the VPNs it uses, a provider its
colleagues use - takes points off in full only when something an attacker cannot copy or choose ties the sign-in to
the account: an office network, a device of its own, an address it used before (its /24, IPv6 its /64) or one its own
device signs in from at the time. Without that the discount is cut to a few points (scoring.UNANCHORED_*): a
residential or mobile proxy is sold by provider and city, a phishing proxy passes the person's browser string on, and
behind a phishing page the person approves on their own phone."""
from datetime import timedelta

from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules, scoring
from radar.plugins.signin_threats.rules import RuleContext

from conftest import T0, make_signin

DAY = 60 * 24
USER = dict(user_id="u1", upn="alice@contoso.com")
LAPTOP = dict(device_id="dev-lap-1", device_name="LT-YYZ-1", trust_type="Azure AD joined", compliant=True,
              os="Windows10", browser="Edge 140.0")
PRIVATE = dict(os="Windows10", browser="Edge 140.0")      # a private computer: no device id, the same browser string
HOME = dict(ip="198.51.100.10", asn=64500, country="CA", city="Toronto", lat=43.65, lon=-79.38)   # (64500: an ISP)
AT_HOME = dict(HOME, ip="198.51.100.77")                  # another address of the same line (the same /24)
NEW_BLOCK = dict(HOME, ip="192.0.2.20")                   # the same provider, an address from another /24
CARRIER = dict(asn=64510, country="CA", city="Toronto", lat=43.65, lon=-79.38)   # mobile data (changing /64s)
FRESH = dict(auth_methods=["Password", "Mobile app notification"], mfa_device_id="auth-1")


def at_home(history, days=10, device=LAPTOP):
    """Ordinary sign-ins from home, one a day, approved on the person's Authenticator (auth-1)."""
    history.add([make_signin(-DAY * d, **USER, **HOME, **device, mfa_device_id="auth-1") for d in range(1, days + 1)])


def build(history, new=(), minutes=120):
    history.add(list(new))
    return RuleContext.build(list(new), history, {}, T0 + timedelta(minutes=minutes))


def credit(rc, s, *words):
    """(points, reason) of the assessor's factor whose reason holds all the words (None: none does)."""
    return next(((f.points, f.text) for f in rc.assessor.assess(s, 30, "base").factors
                 if all(w in f.text for w in words)), None)


def factor(f, *words):
    return next(((p, r) for p, r in f.factors if all(w in r for w in words)), None)


# ------------------------------------------------------------------ A2 the provider
def test_the_home_provider_from_an_address_nothing_ties_to_the_account_counts_for_little(history):
    at_home(history)
    rc = build(history)
    points, why = credit(rc, make_signin(60, **USER, **NEW_BLOCK, **PRIVATE), "Habitual network of the user")
    assert points > -15                                                   # was -15: anybody can rent an address there
    assert points == scoring.UNANCHORED_HABITUAL_NETWORK
    assert "nothing ties this address to the account: a provider can be rented" in why


def test_the_home_provider_on_the_persons_own_line_or_device_keeps_its_discount(history):
    at_home(history)
    rc = build(history)
    assert credit(rc, make_signin(60, **USER, **AT_HOME, **PRIVATE), "Habitual network")[0] == -15   # the line at home
    assert credit(rc, make_signin(60, **USER, **{**NEW_BLOCK, "ip": "203.0.113.50"}, **LAPTOP),
                  "Habitual network")[0] == -15                           # the person's own laptop, wherever it is
    # an address from another block - while the person's own laptop signs in from it
    history.add([make_signin(45, **USER, **{**NEW_BLOCK, **LAPTOP, "ip": "192.0.2.21"}, interactive=False)])
    rc = build(history)
    assert credit(rc, make_signin(60, **USER, **NEW_BLOCK, **PRIVATE), "Habitual network")[0] == -15


def test_a_phone_on_mobile_data_is_tied_by_its_device_not_by_its_address(history):
    """What is left without an anchor: mobile data hands out addresses from changing /24s and /64s, so a phone that
    is registered nowhere keeps only the small discount there."""
    phone = dict(device_id="dev-iph-1", device_name="iPhone 16", os="Ios 27.2.0", browser="Mobile Safari 27.0")
    app = dict(os="Ios 27.2.0", browser="Mobile Safari 27.0")             # an app that sends no device id
    history.add([make_signin(-DAY * d, **USER, **CARRIER, ip=f"2001:db8:{d}::1", **phone, interactive=False)
                 for d in range(1, 11)])
    rc = build(history)
    assert credit(rc, make_signin(60, **USER, **CARRIER, ip="2001:db8:99::1", **phone), "Habitual network")[0] == -15
    assert credit(rc, make_signin(60, **USER, **CARRIER, ip="2001:db8:99::2", **app),
                  "Habitual network")[0] == scoring.UNANCHORED_HABITUAL_NETWORK
    history.add([make_signin(50, **USER, **CARRIER, ip="2001:db8:99::3", **phone, interactive=False)])
    rc = build(history)                                                   # the phone itself on that /64 meanwhile
    assert credit(rc, make_signin(60, **USER, **CARRIER, ip="2001:db8:99::2", **app), "Habitual network")[0] == -15


def test_a_provider_colleagues_use_counts_for_little_unless_the_account_is_there(history):
    at_home(history)
    popular = dict(asn=64520, country="CA", city="Toronto")
    history.add([make_signin(-DAY * 2, user_id=u, upn=f"{u}@contoso.com", ip=f"203.0.113.{n}", **popular)
                 for n, u in enumerate(("u2", "u3", "u4"), start=11)])
    rc = build(history)
    points, why = credit(rc, make_signin(60, **USER, ip="203.0.113.60", **popular, **PRIVATE), "also used by 3 colleagues")
    assert points > -10 and points == scoring.UNANCHORED_COLLEAGUES_NETWORK
    assert "a provider can be rented" in why
    own = make_signin(60, **USER, ip="203.0.113.61", **popular, **LAPTOP)  # the person's laptop at a friend's
    assert credit(rc, own, "also used by 3 colleagues")[0] == -10


def test_a_vpn_habit_says_little_about_a_vpn_the_account_was_never_on(history):
    at_home(history)
    vpn = dict(ip="192.0.2.198", asn=212238, country="CA", city="Toronto")   # Datacamp: VPN providers
    history.add([make_signin(-DAY * d + 30, **USER, **vpn, **PRIVATE) for d in range(1, 6)])
    rc = build(history)
    other = make_signin(60, **USER, ip="203.0.113.198", asn=9009, country="CA", city="Toronto", **PRIVATE)  # any VPN
    points, why = credit(rc, other, "regularly signs in through VPNs")
    assert points > -10 and points == scoring.UNANCHORED_VPN_HABIT
    assert "anybody can sign in through a VPN" in why
    assert rc.assessor.assess(other, 30, "base").label == scoring.LABEL_VPN      # not "the user's habitual VPN"
    own_exit = make_signin(60, **USER, **{**vpn, "ip": "192.0.2.199"}, **PRIVATE)
    assert credit(rc, own_exit, "regularly signs in through VPNs")[0] == -10
    assert rc.assessor.assess(own_exit, 30, "base").label == scoring.LABEL_HABITUAL_VPN


def test_an_account_that_needs_no_mfa_still_gets_no_network_discount(history):
    from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo

    at_home(history)
    accounts = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="alice@contoso.com",
                                                   mfa_excluded=["CA policy 'Legacy' excludes the account"])})
    rc = RuleContext.build([], history, {}, T0 + timedelta(minutes=120), accounts=accounts)
    for s in (make_signin(60, **USER, **AT_HOME, **PRIVATE), make_signin(60, **USER, **NEW_BLOCK, **PRIVATE)):
        assert credit(rc, s, "is a network this account uses - no discount")[0] == 0


# ------------------------------------------------------------------ A1 the kind of browser
def test_the_persons_browser_string_from_an_address_nothing_ties_to_them_counts_for_little(history):
    at_home(history)
    rc = build(history)
    points, why = credit(rc, make_signin(60, **USER, **NEW_BLOCK, **PRIVATE), "Known client of the user")
    assert points > -10 and points == scoring.UNANCHORED_KNOWN_CLIENT
    assert "nothing ties this sign-in to the account" in why and "browser string" in why
    assert credit(rc, make_signin(60, **USER, **AT_HOME, **PRIVATE), "Known client of the user")[0] == -10


# ------------------------------------------------------------------ A3 the approval on the person's phone
def test_an_approval_on_the_persons_own_phone_vouches_only_where_the_account_is(history):
    at_home(history)
    rc = build(history)
    points, why = credit(rc, make_signin(60, **USER, **NEW_BLOCK, **PRIVATE, **FRESH), "usual Authenticator device")
    assert points > -10 and points == scoring.UNANCHORED_USUAL_AUTHENTICATOR
    assert "approves on their own phone" in why
    assert credit(rc, make_signin(60, **USER, **AT_HOME, **PRIVATE, **FRESH), "usual Authenticator device")[0] == -10
    # an Authenticator the account never used adds its +20 wherever the sign-in comes from
    stranger = make_signin(60, **USER, **NEW_BLOCK, **PRIVATE, auth_methods=FRESH["auth_methods"], mfa_device_id="auth-x")
    assert credit(rc, stranger, "never used before")[0] == 20


# ------------------------------------------------------------------ A4 aitm_replay: the session on another network
def replays(rc):
    return [f for f in rules.aitm_replay(rc) if f.key.startswith("replay|")]


def test_a_session_replayed_from_the_persons_other_provider_is_no_wifi_switch(history):
    at_home(history)
    phone = dict(device_id="dev-iph-1", device_name="iPhone 16", os="Ios 27.2.0", browser="Mobile Safari 27.0")
    history.add([make_signin(-DAY * d + 60, **USER, **CARRIER, ip=f"2001:db8:{d}::1", **phone, interactive=False)
                 for d in range(1, 11)])                                  # the person's phone on mobile data
    mfa = make_signin(0, session_id="S", **USER, **NEW_BLOCK, **PRIVATE, **FRESH)   # the proxy, at their home provider
    replay = make_signin(20, session_id="S", **USER, **CARRIER, ip="2001:db8:99::5", **PRIVATE, interactive=False)
    history.add([mfa])
    out = replays(build(history, [replay]))
    assert len(out) == 1
    assert factor(out[0], "Both networks")[0] == 0 and "nothing ties" in factor(out[0], "Both networks")[1]
    assert out[0].severity >= Severity.LOW                                # was 0: -30 for "both usual", -15 provider


def test_the_proxy_coming_back_to_the_session_is_no_one_device_on_two_paths(history):
    at_home(history)
    proxy = dict(asn=64530, country="CA", city="Toronto")
    mfa = make_signin(0, session_id="S", **USER, ip="203.0.113.30", **proxy, **PRIVATE, **FRESH)
    replay = make_signin(20, session_id="S", **USER, ip="192.0.2.230", asn=64531, country="CA", city="Toronto",
                         **PRIVATE, interactive=False)
    back = make_signin(25, session_id="S", **USER, ip="203.0.113.31", **proxy, **PRIVATE, interactive=False)
    history.add([mfa, back])
    out = replays(build(history, [replay]))
    assert len(out) == 1 and factor(out[0], "alternately")[0] == 0       # was -15
    # the side that did the MFA comes back with a device of its own: that says nothing about who used the session on
    # the other network, which nothing ties to the account (was -15 - see test_aitm_anchors)
    history.add([make_signin(26, session_id="S", **USER, ip="203.0.113.32", **proxy, device_id="dev-tab-1",
                             os="Windows10", browser="Edge 140.0", interactive=False)])
    assert factor(replays(build(history, [replay]))[0], "alternately")[0] == 0


def test_a_phone_switching_between_its_wifi_and_mobile_data_keeps_its_discounts(history):
    phone = dict(os="Ios 27.2.0", browser="Mobile Safari 27.0")           # registered nowhere
    history.add([make_signin(-DAY * d, **USER, **HOME, **phone) for d in range(1, 11)])
    history.add([make_signin(-DAY * d + 60, **USER, **CARRIER, ip="2001:db8:5::1", **phone, interactive=False)
                 for d in range(1, 11)])
    mfa = make_signin(0, session_id="S", **USER, **AT_HOME, **phone, **FRESH)
    mobile = make_signin(20, session_id="S", **USER, **CARRIER, ip="2001:db8:5::abcd", **phone, interactive=False)
    back = make_signin(25, session_id="S", **USER, **AT_HOME, **phone, interactive=False)
    history.add([mfa, back])
    out = replays(build(history, [mobile]))
    assert len(out) == 1 and out[0].severity == Severity.INFO
    assert factor(out[0], "Both networks")[0] == -30 and factor(out[0], "alternately")[0] == -15


# ------------------------------------------------------------------ A5 unfamiliar_signin: a proxy at the person's provider
def test_a_phishing_proxy_at_the_persons_own_provider_is_low(history):
    """The person's provider, their browser string (a proxy passes it on), their phone approving the prompt - and no
    device identity although the account has a registered laptop."""
    at_home(history)
    out = rules.unfamiliar_signin(build(history, [make_signin(60, **USER, **NEW_BLOCK, **PRIVATE, **FRESH)]))
    assert len(out) == 1 and out[0].severity == Severity.LOW              # was 10 (Info): -15 provider, -10 approval
    assert out[0].score == 30


def test_a_proxy_at_the_persons_provider_with_a_browser_they_never_used_stays_low(history):
    at_home(history)
    s = make_signin(60, **USER, **NEW_BLOCK, os="Linux", browser="Firefox 140.0", **FRESH)
    out = rules.unfamiliar_signin(build(history, [s]))
    assert len(out) == 1 and out[0].score == 40 and out[0].severity == Severity.LOW   # was 20 (Info)


def test_the_person_at_home_with_a_new_address_is_rated_as_the_proxy_is(history):
    """The benign twin: the provider gave the line an address from another /24, the private laptop registered nowhere
    signs in, the person approves. Nothing here tells it from a phishing proxy that rents an address with the same
    provider and passes the same browser string on - both are Low."""
    at_home(history, device=PRIVATE)
    out = rules.unfamiliar_signin(build(history, [make_signin(60, **USER, **NEW_BLOCK, **PRIVATE, **FRESH)]))
    assert len(out) == 1 and out[0].score == 25 and out[0].severity == Severity.LOW   # was 5 (Info)
    assert factor(out[0], "Habitual network")[0] == scoring.UNANCHORED_HABITUAL_NETWORK
