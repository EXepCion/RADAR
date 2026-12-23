"""Discounts an attacker could earn with what he controls - a copied browser string, an address with the person's own
provider, a sign-in of his own, the victim approving his prompt. Each now rests on something he cannot simply copy or
choose: a device of the account's own, an office network, an address the account itself used before. The attack comes
out at least Medium; the everyday pattern a discount was made for stays where it was when such an anchor is there."""
from datetime import timedelta

from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.models import REPORT_KIND, ROLE_KIND, AccountChange
from radar.plugins.signin_threats.rules import RuleContext

from conftest import T0, make_signin

DAY = 60 * 24
USER = dict(user_id="u1", upn="alice@contoso.com")
LAPTOP = dict(device_id="dev-lap-1", device_name="LAPTOP-1", trust_type="Azure AD joined", compliant=True,
              os="Windows10", browser="Edge 140.0")
HOME = dict(ip="198.51.100.10", asn=64500, country="CA", city="Toronto", lat=43.65, lon=-79.38)  # (64500: an ISP)
FRESH = dict(auth_methods=["Password", "Mobile app notification"])
COPIED = dict(os="Windows10", browser="Edge 140.0")  # the laptop's own browser string, as a proxy passes it on
ADMIN = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="alice@contoso.com", roles=["Global Administrator"])})
MYSIGNINS = "19db86c3-b2b9-44cc-b339-36da233a3be2"


def at_home(history, days=10, **kw):
    """Ordinary sign-ins from home on the work laptop, one a day."""
    history.add([make_signin(-DAY * d, **USER, **{**HOME, **LAPTOP, **kw}) for d in range(1, days + 1)])


def build(history, new=(), minutes=120, settings=None, accounts=None):
    history.add(list(new))
    return RuleContext.build(list(new), history, settings or {}, T0 + timedelta(minutes=minutes), accounts=accounts)


def factor(f, *words):
    """The (points, reason) of a finding whose reason holds all the words (None: none does)."""
    return next(((p, r) for p, r in f.factors if all(w in r for w in words)), None)


# ------------------------------------------------------------------ D1 session_theft
ACROSS = dict(ip="203.0.113.40", asn=64501, country="US", city="Buffalo", lat=42.89, lon=-78.88)   # 95 km away
ABROAD = dict(ip="203.0.113.41", asn=64502, country="NL", city="Amsterdam", lat=52.37, lon=4.9)


def test_a_cookie_replayed_with_the_persons_own_browser_string_earns_no_discount(history):
    at_home(history)
    history.add([make_signin(0, session_id="S1", **USER, **HOME, **LAPTOP),
                 make_signin(0, session_id="S2", **USER, **HOME, **LAPTOP)])
    far = make_signin(3, session_id="S1", **USER, **ABROAD, **COPIED)
    near = make_signin(8, session_id="S2", **USER, **ACROSS, **COPIED)
    out = {f.fields["Session ID"]: f for f in rules.session_theft(build(history, [far, near]))}
    assert out["S1"].severity == Severity.HIGH          # was 10 (Info): -25 same platform, -20 interleaved
    assert out["S2"].severity >= Severity.MEDIUM        # was 0: also -30 for a journey that is possible
    for f in out.values():
        assert not any(p < 0 and ("platform" in r or "interleaved" in r or "plausible" in r or "possible" in r)
                       for p, r in f.factors), f.factors
        assert factor(f, "Same platform on both sides (Windows)", "not counted")[0] == 0
    assert factor(out["S1"], "simultaneous use")[0] == 15
    assert factor(out["S2"], "Travel between both places", "not counted")[0] == 0


def test_one_phone_on_two_network_paths_keeps_its_discounts_only_with_an_anchor(history):
    phone = dict(device_id="dev-iph-1", device_name="iPhone 16", os="Ios 27.2.0")
    history.add([make_signin(-DAY * d, **USER, **HOME, **phone) for d in range(1, 6)])
    cairo = dict(ip="2001:db8:5::1", asn=64503, country="EG", city="Cairo", lat=30.04, lon=31.24)
    vpn = dict(ip="192.0.2.198", asn=212238, country="GR", city="Athens", lat=37.98, lon=23.73)
    history.add([make_signin(0, session_id="S", **USER, **cairo, **phone)])
    app = make_signin(0.02, session_id="S", **USER, **vpn, os="Ios")            # an app without device info, via the VPN
    lone = rules.session_theft(build(history, [app]))[0]
    assert lone.severity >= Severity.MEDIUM                                     # nothing ties that side to the phone
    # the phone's own apps (with its device id) go through the same VPN: one device on two network paths
    history.add([make_signin(-20, **USER, **vpn, **phone, interactive=False)])
    anchored = rules.session_theft(build(history, [app]))[0]
    assert anchored.severity <= Severity.LOW
    assert factor(anchored, "Same platform on both sides (iOS)")[0] == -25 and factor(anchored, "interleaved")[0] == -20
    assert "iPhone 16" in factor(anchored, "Same platform")[1]                  # what ties it to the account is named


def test_a_cookie_replayed_from_an_unmanaged_device_against_an_unmanaged_session(history):
    at_home(history)
    pc = dict(os="Windows10", browser="Chrome 141.0")                           # a private computer: no device id
    start = make_signin(0, session_id="S", **USER, **HOME, **pc, **FRESH)
    replay = make_signin(30, session_id="S", **USER, **ABROAD, **pc, interactive=False)
    rc = build(history, [start, replay])
    out = rules.session_theft(rc)
    assert len(out) == 1 and out[0].severity >= Severity.MEDIUM                 # two empty device ids are no "same device"
    assert out[0].fields["Judged side"].startswith("Amsterdam")                 # the side nothing ties to the account
    assert [f for f in rules.aitm_replay(rc) if f.key.startswith("replay|")] == []  # one event, one alert


def test_an_unmanaged_laptop_on_its_own_vpn_stays_quiet(history):
    pc = dict(os="Windows10", browser="Chrome 141.0")
    vpn = dict(ip="192.0.2.77", asn=64504, country="US", city="Ashburn", lat=39.0, lon=-77.5)
    history.add([make_signin(-DAY * d, **USER, **HOME, **pc) for d in range(1, 8)])
    history.add([make_signin(-DAY * d + 30, **USER, **vpn, **pc) for d in range(1, 8)])   # its VPN, every day
    start = make_signin(0, session_id="S", **USER, **HOME, **pc)
    through = make_signin(4, session_id="S", **USER, **{**vpn, "ip": "192.0.2.78"}, **pc)
    out = rules.session_theft(build(history, [start, through]))
    assert len(out) == 1 and out[0].severity <= Severity.LOW


# ------------------------------------------------------------------ D2 unfamiliar_signin
def test_a_phishing_proxy_passing_on_the_persons_own_browser_is_an_unfamiliar_sign_in(history):
    at_home(history)
    proxy = make_signin(60, **USER, ip="203.0.113.60", asn=64505, country="CA", city="Montreal", **COPIED, **FRESH)
    out = rules.unfamiliar_signin(build(history, [proxy]))
    assert len(out) == 1 and out[0].severity >= Severity.MEDIUM                 # was passed over: "their kind of client"
    assert factor(out[0], "Known kind of client")[0] == -5


def test_a_new_address_from_the_home_provider_is_judged_and_rated_low(history):
    at_home(history)
    pc = make_signin(60, **USER, ip="192.0.2.20", asn=64500, country="CA", city="Toronto", **COPIED, **FRESH)
    out = rules.unfamiliar_signin(build(history, [pc]))
    # Low (was Info): their provider and their browser string are what a phishing proxy has as well - nothing ties
    # an address from another block to the person (see test_unanchored_discounts)
    assert len(out) == 1 and out[0].severity == Severity.LOW
    # the person's own laptop on the same line at the time makes the address theirs: nothing to judge
    history.add([make_signin(45, **USER, **{**HOME, **LAPTOP, "ip": "192.0.2.21"}, interactive=False)])
    assert rules.unfamiliar_signin(build(history, [pc])) == []


# ------------------------------------------------------------------ D3 role_activation
def role(minute, ip=""):
    return AccountChange(id=f"pim-{minute}", created=T0 + timedelta(minutes=minute), user_id="u1",
                         upn="alice@contoso.com", kind=ROLE_KIND, detail="Global Administrator",
                         actor="alice@contoso.com", actor_ip=ip)


def test_a_role_activated_from_a_new_address_with_the_admins_own_provider_is_an_alert(history):
    at_home(history)
    history.add([make_signin(50, **USER, **HOME, **LAPTOP, interactive=False),       # the laptop at home meanwhile
                 make_signin(55, **USER, ip="203.0.113.80", asn=64500, country="CA", city="Toronto", **COPIED, **FRESH)])
    history.add_changes([role(60, "203.0.113.80")])
    out = rules.role_activation(build(history, minutes=180, accounts=ADMIN))
    assert len(out) == 1 and out[0].key.startswith("roleact-foreign|")           # was Info 15: "the same provider"
    assert out[0].severity >= Severity.MEDIUM and out[0].fields["IP address"] == "203.0.113.80"


def test_the_address_the_audit_names_is_judged_not_what_else_the_account_did(history):
    at_home(history)
    history.add([make_signin(m, **USER, **HOME, **LAPTOP, interactive=False) for m in (20, 50)])  # refreshing at home
    history.add_changes([role(60, "203.0.113.81")])
    early = rules.role_activation(build(history, minutes=70, accounts=ADMIN))
    assert early == []          # its sign-in may still arrive: nothing yet (a record now would stay beside the alert)
    out = rules.role_activation(build(history, minutes=180, accounts=ADMIN))
    assert len(out) == 1 and out[0].key.startswith("roleact-foreign|") and out[0].severity >= Severity.MEDIUM
    assert "203.0.113.81" in out[0].summary and out[0].fields["IP address"] == "203.0.113.81"


def test_one_activation_at_the_desk_does_not_clear_another_from_elsewhere(history):
    at_home(history)
    history.add([make_signin(50, **USER, **HOME, **LAPTOP),
                 make_signin(95, **USER, ip="203.0.113.82", asn=64506, country="CA", city="Montreal", **FRESH)])
    history.add_changes([role(60, HOME["ip"]), role(100, "203.0.113.82")])
    out = rules.role_activation(build(history, minutes=220, accounts=ADMIN))
    assert len(out) == 1 and out[0].key.startswith("roleact-foreign|") and out[0].severity >= Severity.MEDIUM


def test_an_admin_on_ipv6_is_judged_by_the_sign_ins_since_the_audit_names_a_gateway(history):
    v6 = {**HOME, **LAPTOP, "ip": "2001:db8:a::10"}
    history.add([make_signin(-DAY * d, **USER, **v6) for d in range(1, 11)])
    history.add([make_signin(50, **USER, **{**v6, "ip": "2001:db8:a::4d2"})])    # (a privacy address in the same /64)
    history.add_changes([role(60, "192.0.2.250")])   # what Entra names for a client on IPv6: one of Microsoft's addresses
    out = rules.role_activation(build(history, minutes=180, accounts=ADMIN))
    assert [f.key.split("|")[0] for f in out] == ["roleact"] and out[0].score == 15


# ------------------------------------------------------------------ D4 mfa_fatigue / mfa_report
STRANGER = dict(ip="203.0.113.70", asn=64507, country="CA", city="Montreal", os="Linux", browser="Firefox 140.0")


def test_prompts_approved_at_last_from_a_strangers_address_are_the_attack_succeeding(history):
    at_home(history)
    prompts = [make_signin(i, **USER, error_code=500121, **STRANGER) for i in range(3)]
    plain = rules.mfa_fatigue(build(history, prompts))[0]
    history.add([make_signin(10, **USER, **STRANGER, **FRESH)])                  # the person gave in and approved
    f = rules.mfa_fatigue(build(history, prompts))[0]
    assert f.score > plain.score and f.severity == Severity.HIGH                 # was 15 points lower
    points, why = factor(f, "completed", "not the account's own")
    assert points > 0 and "got in" in f.summary


def test_prompts_from_the_persons_own_address_completed_there_are_still_taken_off(history):
    at_home(history)
    pc = dict(HOME, os="Windows10", browser="Chrome 141.0")                     # a private computer at home
    prompts = [make_signin(i, **USER, error_code=500121, **pc) for i in range(3)]
    history.add([make_signin(10, **USER, **pc, **FRESH)])
    f = rules.mfa_fatigue(build(history, prompts))[0]
    assert factor(f, "completed", "the account's own")[0] == -15


def report(minute):
    return AccountChange(id=f"rep-{minute}", created=T0 + timedelta(minutes=minute), user_id="u1",
                         upn="alice@contoso.com", kind=REPORT_KIND, detail="Suspicious activity reported",
                         actor="alice@contoso.com")


def test_a_reported_prompt_whose_session_then_signs_in_from_a_strangers_address_is_worse(history):
    at_home(history)
    history.add([make_signin(-0.3, **USER, **STRANGER, error_code=500121, session_id="SX"),
                 make_signin(2, **USER, **STRANGER, session_id="SX", **FRESH)])  # a later prompt was approved
    history.add_changes([report(0)])
    f = rules.mfa_report(build(history, minutes=90))[0]
    assert f.severity == Severity.HIGH                                           # was Medium: -25 "the same device"
    assert not any(p < 0 and "signed the account in" in r for p, r in f.factors)
    assert factor(f, "session", "not the account's own")[0] > 0


# ------------------------------------------------------------------ D5 password_spray
SPRAY = {"password_spray": {"window_minutes": 60, "min_distinct_users": 5}}


def test_a_spray_that_broke_into_an_account_is_not_taken_for_busy_traffic(history):
    fails = [make_signin(i, user_id=f"u{i}", upn=f"user{i}@contoso.com", ip="203.0.113.9", error_code=50126)
             for i in range(6)]
    taken = [make_signin(10 + i, user_id="u0", upn="user0@contoso.com", ip="203.0.113.9", interactive=False)
             for i in range(10)]                                                 # the broken account's token refreshes
    out = rules.password_spray(build(history, fails + taken, settings=SPRAY))
    assert len(out) == 1 and out[0].score == 90 and out[0].fields["Successful sign-ins from IP"] == "user0@contoso.com"


def test_the_office_stays_exempt_when_its_people_mistype_and_then_sign_in(history):
    office = "198.51.100.1"
    fails = [make_signin(i, user_id=f"u{i}", upn=f"user{i}@contoso.com", ip=office, error_code=50126) for i in range(5)]
    back = [make_signin(i + 1 + k / 10, user_id=f"u{i}", upn=f"user{i}@contoso.com", ip=office)
            for i in range(5) for k in range(2)]
    settings = dict(SPRAY, trusted_ips={office: "HQ"})
    assert rules.password_spray(build(history, fails + back, settings=settings)) == []


# ------------------------------------------------------------------ D6 mfa_change
def change(minute, detail, kind="method_added"):
    return AccountChange(id=f"chg-{minute}", created=T0 + timedelta(minutes=minute), user_id="u1",
                         upn="alice@contoso.com", kind=kind, detail=detail, actor="alice@contoso.com", app_id=MYSIGNINS)


def test_every_change_the_user_made_is_judged_by_where_it_was_made(history):
    at_home(history)
    history.add([make_signin(-1, **USER, **HOME, **LAPTOP, app_id=MYSIGNINS),
                 make_signin(299, **USER, ip="203.0.113.90", asn=14061, country="CA", city="Toronto", os="Linux",
                             browser="Firefox 140.0", app_id=MYSIGNINS)])
    history.add_changes([change(0, "User registered security info (Passkey)"),
                         change(300, "User registered security info (Authenticator app)")])
    f = rules.mfa_change(build(history, minutes=360))[0]
    assert f.severity >= Severity.MEDIUM                                         # was 25: judged by the passkey's laptop
    # (the audit entries name no address here: the field says it is the nearest sign-in)
    assert f.fields["Change made from"].startswith("nearest sign-in: Toronto, CA (203.0.113.90")
    assert factor(f, "Change made from", "Authenticator app")[0] > 0


def test_two_changes_on_the_own_laptop_stay_quiet(history):
    at_home(history)
    history.add([make_signin(-1, **USER, **HOME, **LAPTOP, app_id=MYSIGNINS),
                 make_signin(299, **USER, **HOME, **LAPTOP, app_id=MYSIGNINS)])
    history.add_changes([change(0, "User registered security info (Passkey)"),
                         change(300, "User changed default security info", kind="method_changed")])
    assert rules.mfa_change(build(history, minutes=360))[0].severity == Severity.INFO


# ------------------------------------------------------------------ D7 risky_signin
RISKY = dict(risk_during="medium", risk_state="remediated", mfa_device_id="auth-1", **FRESH)


def test_a_proxy_that_completed_the_mfa_earns_no_remediation_discount(history):
    at_home(history, mfa_device_id="auth-1")
    proxied = make_signin(30, **USER, ip="203.0.113.95", asn=64500, country="CA", city="Toronto", **COPIED, **RISKY,
                          risk_events=["anomalousToken"])
    f = rules.risky_signin(build(history, [proxied]))[0]
    assert f.severity >= Severity.MEDIUM                                         # was 35 (Low)
    assert factor(f, "remediated")[0] == 0


def test_a_remediated_ordinary_risk_keeps_its_discount(history):
    at_home(history, mfa_device_id="auth-1")
    plain = make_signin(30, **USER, ip="203.0.113.95", asn=64500, country="CA", city="Toronto", **COPIED, **RISKY,
                        risk_events=["unfamiliarFeatures"])
    assert factor(rules.risky_signin(build(history, [plain]))[0], "remediated")[0] == -15


def test_an_aitm_rating_on_the_persons_own_laptop_keeps_its_discount(history):
    at_home(history, mfa_device_id="auth-1")
    laptop = make_signin(30, **USER, **HOME, **LAPTOP, **RISKY, risk_events=["anomalousToken"])
    assert factor(rules.risky_signin(build(history, [laptop]))[0], "remediated")[0] == -15


# ------------------------------------------------------------------ D8 aitm_replay: a proxy in a big cloud
AWS = dict(ip="203.0.113.99", asn=16509, country="CA", city="Montreal")


def proxied_by_cloud(history, **kw):
    s = make_signin(0, **USER, **{**AWS, **COPIED, **FRESH, **kw})
    return [f for f in rules.aitm_replay(build(history, [s])) if f.key.startswith("aitm|")]


def test_a_phishing_proxy_in_a_big_cloud_is_aitm(history):
    at_home(history)
    out = proxied_by_cloud(history)
    assert len(out) == 1 and out[0].severity >= Severity.MEDIUM                  # was nothing: clouds were left out


def test_what_in_a_big_cloud_is_no_phishing_proxy(history):
    at_home(history)
    assert proxied_by_cloud(history, asn=8075, ip="203.0.113.98") == []          # Microsoft's own network
    assert proxied_by_cloud(history, client_app="Mobile Apps and Desktop clients") == []   # an app, not a browser
    for user in ("u2", "u3", "u4"):                                              # colleagues work from that cloud
        history.add([make_signin(-DAY * 2, user_id=user, upn=f"{user}@contoso.com", **AWS)])
    assert proxied_by_cloud(history) == []
