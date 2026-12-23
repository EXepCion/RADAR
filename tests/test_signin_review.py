"""Gaps a review of the sign-in rules found: what is read late is judged (RADAR was off over the weekend, Entra
delivered a sign-in or a risk rating late), a break-glass sign-in is always High, a slow password spray across the
tenant, an office device with an old password is no break-in, and MFA-excluded accounts get no network excuse."""
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from conftest import T0, make_signin
from radar.config import ConfigManager
from radar.plugin_api import Severity
from radar.plugin_manager import PluginManager
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.models import REPORT_KIND, ROLE_KIND, AccountChange
from radar.plugins.signin_threats.plugin import SignInThreatsPlugin
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store

HOME = dict(asn=65536, country="CA", city="Toronto", trust_type="Azure AD joined", compliant=True, managed=True,
            os="Windows10", browser="Edge 140.0")
ELSEWHERE = dict(ip="203.0.113.77", asn=64777, country="CA", city="Montreal", os="Android 14", browser="Chrome Mobile 140.0")
MONDAY = T0 + timedelta(hours=60)      # RADAR was off from Friday (T0) until Monday


def person(history, i, days=10):
    """An account with ``days`` of ordinary sign-ins from home on its own work laptop."""
    who = dict(user_id=f"u{i}", upn=f"user{i}@contoso.com")
    history.add([make_signin(-60 * 24 * d, **who, ip=f"198.51.100.{10 + i}", device_id=f"lap{i}", **HOME)
                 for d in range(1, days + 1)])
    return who


def read_late(history, signins):
    """Sign-ins of Friday, read on Monday: stored and waiting to be judged, like a scan stores them."""
    history.add(list(signins), unjudged=True)
    return history.pending()[1]


def change(minute, who, kind="method_added", detail="User registered security info (Authenticator app)", **kw):
    return AccountChange(id=f"c-{who['user_id']}-{minute}-{kind}", created=T0 + timedelta(minutes=minute),
                         user_id=who["user_id"], upn=who["upn"], kind=kind, detail=detail, actor=who["upn"], **kw)


# ============================================================ S1: what is read late is judged
def test_a_right_password_stopped_on_friday_and_read_on_monday_is_judged(history):
    alice = person(history, 1)
    stopped = make_signin(0, **alice, error_code=50074, failure_reason="Strong Authentication is required.", **ELSEWHERE)
    rc = RuleContext.build(read_late(history, [stopped]), history, {}, MONDAY)
    out = rules.password_not_completed(rc)
    assert [f.key for f in out] == [f"pwok|u1|{rules._day(stopped.created)}"]
    # a run with nothing new keeps to the rule's own window: what was judged before is not judged again for its age
    assert rules.password_not_completed(RuleContext.build([], history, {}, MONDAY)) == []


def test_a_re_run_of_the_rules_keeps_to_their_own_windows(history):
    """After an update the rules run again over the stored hours (plugin.reevaluate): everything is "new" there, and
    the background sign-ins of what lies further back are long gone - it would be judged on less than it was."""
    alice = person(history, 1)
    stopped = make_signin(0, **alice, error_code=50074, failure_reason="Strong Authentication is required.", **ELSEWHERE)
    rc = RuleContext.build(read_late(history, [stopped]), history, {}, MONDAY)
    rc.rerun = True
    assert rules.password_not_completed(rc) == []


def test_a_wave_of_friday_read_on_monday_is_found_and_one_spread_over_days_is_none(history):
    people = [person(history, i) for i in range(1, 5)]
    friday = [make_signin(20 * i, **who, **dict(ELSEWHERE, ip=f"203.0.113.{80 + i}")) for i, who in enumerate(people)]
    out = rules.signin_wave(RuleContext.build(read_late(history, friday), history, {}, MONDAY))
    assert len(out) == 1 and out[0].title.startswith("Wave of unusual sign-ins: 4 accounts")
    assert out[0].key == f"wave|network|64777|{rules._day(friday[0].created)}"


def test_odd_sign_ins_spread_over_two_days_are_no_wave_however_late_they_are_read(history):
    people = [person(history, i) for i in range(1, 5)]
    spread = [make_signin(60 * 12 * i, **who, **dict(ELSEWHERE, ip=f"203.0.113.{80 + i}")) for i, who in enumerate(people)]
    assert rules.signin_wave(RuleContext.build(read_late(history, spread), history, {}, MONDAY)) == []


def test_an_mfa_change_of_friday_read_on_monday_is_judged(history):
    alice = person(history, 1)
    history.add_changes([change(0, alice)])
    assert rules.mfa_change(RuleContext.build([], history, {}, MONDAY)) == []        # (the rule's own 24 h)
    rc = RuleContext.build([], history, {}, MONDAY)
    rc.changes_read_from = T0 - timedelta(hours=1)                                  # the scan read the audit log from Friday
    out = rules.mfa_change(rc)
    assert [f.key for f in out] == [f"mfachg|u1|{rules._day(T0)}"]


def test_a_sign_in_after_an_mfa_change_that_is_read_late_judges_the_change_again(history):
    alice = person(history, 1)
    history.add_changes([change(0, alice)])
    attacker = make_signin(300, **alice, **dict(ELSEWHERE, os="Linux", browser="Firefox 140.0"))   # 5 h later
    out = rules.mfa_change(RuleContext.build(read_late(history, [attacker]), history, {}, MONDAY))
    assert len(out) == 1 and out[0].title.endswith("then new device/network")
    assert any(r.get("Sign-in ID") == attacker.id for r in out[0].evidence)


def test_changes_of_one_account_days_apart_stay_apart(history):
    alice = person(history, 1)
    history.add_changes([change(0, alice), change(60 * 50, alice, kind="password_reset_self",
                                                 detail="Reset password (self-service)")])
    rc = RuleContext.build([], history, {}, MONDAY)
    rc.changes_read_from = T0 - timedelta(hours=1)
    assert sorted(f.key for f in rules.mfa_change(rc)) == sorted(
        {f"mfachg|u1|{rules._day(T0)}", f"mfachg|u1|{rules._day(T0 + timedelta(hours=50))}"})


def activation(minute, who, role="Global Administrator"):
    return AccountChange(id=f"PIM_{who['user_id']}_{minute}", created=T0 + timedelta(minutes=minute), user_id=who["user_id"],
                         upn=who["upn"], kind=ROLE_KIND, detail=role, actor=who["upn"])


def test_a_role_activation_of_friday_read_on_monday_is_judged(history):
    bob = person(history, 2)
    history.add([make_signin(-10, **bob, auth_methods=["Password", "Mobile app notification"], **ELSEWHERE)])
    history.add_changes([activation(0, bob)])
    assert rules.role_activation(RuleContext.build([], history, {}, MONDAY)) == []
    rc = RuleContext.build([], history, {}, MONDAY)
    rc.changes_read_from = T0 - timedelta(hours=1)
    out = rules.role_activation(rc)
    assert len(out) == 1 and out[0].key.startswith("roleact-foreign|u2|") and out[0].severity >= Severity.MEDIUM


def test_the_sign_ins_around_a_role_activation_read_late_judge_it_again(history):
    bob = person(history, 2)
    history.add_changes([activation(0, bob)])
    away = make_signin(-10, **bob, auth_methods=["Password", "Mobile app notification"], **ELSEWHERE)
    out = rules.role_activation(RuleContext.build(read_late(history, [away]), history, {}, MONDAY))
    assert len(out) == 1 and out[0].key.startswith("roleact-foreign|u2|")


def report(minute, who):
    return AccountChange(id=f"Azure MFA_{who['user_id']}_{minute}", created=T0 + timedelta(minutes=minute),
                         user_id=who["user_id"], upn=who["upn"], kind=REPORT_KIND,
                         detail="Suspicious activity reported (PhoneAppNotification)", actor=who["upn"])


def test_a_reported_prompt_judged_on_friday_is_judged_again_with_its_sign_in_read_on_monday(history):
    alice = person(history, 1)
    history.add_changes([report(0, alice)])
    friday = rules.mfa_report(RuleContext.build([], history, {}, T0 + timedelta(minutes=10)))
    assert friday[0].score == 50                                                     # waiting for its sign-in
    prompt = make_signin(-0.3, **alice, error_code=500121, **dict(ELSEWHERE, os="Linux", browser="Firefox 140.0"))
    out = rules.mfa_report(RuleContext.build(read_late(history, [prompt]), history, {}, MONDAY))
    assert [f.key for f in out] == [friday[0].key]
    assert out[0].severity == Severity.HIGH and out[0].fields["IP address"] == prompt.ip


def test_a_report_of_friday_read_on_monday_is_judged(history):
    alice = person(history, 1)
    history.add_changes([report(0, alice)])
    assert rules.mfa_report(RuleContext.build([], history, {}, MONDAY)) == []
    rc = RuleContext.build([], history, {}, MONDAY)
    rc.changes_read_from = T0 - timedelta(hours=1)
    assert len(rules.mfa_report(rc)) == 1


# ------------------------------------------------------------------ the scan says from where it read the audit log
NOW = datetime.now(timezone.utc)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class AuditGraph:
    """The audit log holds one MFA registration of 50 hours ago; no sign-ins."""

    def __init__(self):
        self.entry = {"id": "a-1", "activityDateTime": stamp(NOW - timedelta(hours=50)),
                      "activityDisplayName": "User registered security info", "result": "success",
                      "resultReason": "User registered security info", "loggedByService": "Authentication Methods",
                      "initiatedBy": {"user": {"id": "u1", "userPrincipalName": "user1@contoso.com"}},
                      "targetResources": [{"id": "u1", "type": "User", "userPrincipalName": "user1@contoso.com"}],
                      "additionalDetails": [{"key": "AuthenticationMethod", "value": "PhoneAppNotification"}]}

    def get_pages(self, path, params=None, max_pages=None):
        if path.endswith("directoryAudits") and "Authentication Methods" in params["$filter"]:
            yield [self.entry]

    def get_all(self, path, params=None, max_pages=None):
        return iter(())

    def get(self, path, params=None):
        return {"value": []}


def scan(tmp_path, checkpoint):
    pm = PluginManager(ConfigManager(tmp_path / "config.json"), Store(":memory:"), graph_factory=lambda: None,
                       user_dir=tmp_path / "plugins", stop_event=threading.Event())
    pm.discover()
    ctx = pm.build_context("signin_threats")
    ctx.graph = AuditGraph()
    ctx.state.set("checkpoint:changes", stamp(checkpoint))
    return [f for f in SignInThreatsPlugin().run(ctx) if f.rule_id == "mfa_change"]


def test_a_scan_judges_the_account_changes_it_read_however_old(tmp_path):
    out = scan(tmp_path, NOW - timedelta(hours=60))              # last scan on Friday: the audit log is read from there
    assert len(out) == 1 and out[0].fields["User"] == "user1@contoso.com"


def test_a_scan_does_not_judge_old_changes_it_did_not_read(tmp_path):
    assert scan(tmp_path, NOW - timedelta(minutes=10)) == []     # (the entry is older than what this scan read)


# ============================================================ S7: a risk rating Entra adds after the sign-in was read
def rated(s, level="high", events=("unfamiliarFeatures",)):
    return replace(s, risk_during=level, risk_aggregated=level, risk_state="atRisk", risk_events=list(events))


def test_a_sign_in_rated_risky_after_it_was_read_is_judged_again(history):
    alice = person(history, 1)
    s = make_signin(0, **alice, **ELSEWHERE, risk_state="none")
    history.add([s], unjudged=True)
    history.judged(history.pending()[0])                                   # judged: nothing risky about it then
    assert history.add([rated(s)], unjudged=True) == []                    # read again: nothing new ...
    keys, waiting = history.pending()
    assert [x.id for x in waiting] == [s.id] and waiting[0].risk_during == "high"   # ... but judged again, as rated now
    assert history.get(s.id).risk_events == ["unfamiliarFeatures"] and history.rerated == 1
    out = rules.risky_signin(RuleContext.build(waiting, history, {}, T0 + timedelta(minutes=30)))
    assert [f.key for f in out] == [f"risky|u1|{rules._day(s.created)}"]
    history.judged(keys)
    history.add([rated(s)], unjudged=True)                                 # the same rating again: nothing to judge
    history.add([rated(s, "low")], unjudged=True)                          # a lower one neither
    assert history.pending() == ([], []) and history.get(s.id).risk_during == "high"
    history.add([rated(s, events=("unfamiliarFeatures", "anonymizedIPAddress"))], unjudged=True)   # a new detection
    assert [x.risk_events for x in history.pending()[1]] == [["unfamiliarFeatures", "anonymizedIPAddress"]]


def test_a_preliminary_record_completed_with_a_risk_rating_is_judged_again(history):
    prelim = make_signin(0, id="P", user_id="u1", upn="", asn=None, country="", city="", ip="203.0.113.77")
    history.add([prelim], unjudged=True)
    history.judged(history.pending()[0])
    complete = rated(make_signin(0, id="P", user_id="u1", upn="user1@contoso.com", **ELSEWHERE), "medium")
    history.add([complete], unjudged=True)
    assert [(x.id, x.upn, x.risk_during) for x in history.pending()[1]] == [("P", "user1@contoso.com", "medium")]


def test_what_only_a_baseline_read_brings_is_not_judged_again(history):
    s = make_signin(0, id="B", **ELSEWHERE)
    history.add([s])
    history.add([rated(s)])                                                # (no unjudged: the baseline, seeding)
    assert history.pending() == ([], []) and history.get("B").risk_during == "high"


def test_the_re_read_of_an_incomplete_record_hands_a_new_rating_to_the_rules(tmp_path):
    pm = PluginManager(ConfigManager(tmp_path / "config.json"), Store(":memory:"), graph_factory=lambda: None,
                       user_dir=tmp_path / "plugins", stop_event=threading.Event())
    pm.discover()
    ctx = pm.build_context("signin_threats")
    from radar.plugins.signin_threats.history import SignInHistory

    h = SignInHistory(ctx.data_dir / "signins.db")
    when = NOW - timedelta(minutes=30)
    h.add([make_signin(0, id="P", created=when, user_id="u1", upn="", asn=None, country="", city="")], unjudged=True)
    h.judged(h.pending()[0])

    class Graph:
        def get(self, path, params=None):
            return {"value": [{"id": "P", "createdDateTime": stamp(when), "userId": "u1",
                               "userPrincipalName": "user1@contoso.com", "ipAddress": "203.0.113.77",
                               "autonomousSystemNumber": 64777, "location": {"countryOrRegion": "CA", "city": "Montreal"},
                               "status": {"errorCode": 0}, "isInteractive": True, "riskLevelDuringSignIn": "high",
                               "riskState": "atRisk", "riskEventTypes_v2": ["anonymizedIPAddress"]}]}

    ctx.graph = Graph()
    SignInThreatsPlugin()._refresh_incomplete(ctx, h, NOW)
    assert [(x.id, x.risk_during) for x in h.pending()[1]] == [("P", "high")]
    h.close()


# ============================================================ S5: a break-glass sign-in is always High
def bg_accounts():
    from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo

    return AccountDirectory({
        "u-bg": AccountInfo(user_id="u-bg", upn="pat_break_glass@contoso.com", breakglass=True, roles=["Global Administrator"]),
        "u-named": AccountInfo(user_id="u-named", upn="anna_break_glass@contoso.com", roles=["Global Administrator"]),
    }, T0 - timedelta(hours=1))


AT_THE_DESK = dict(ip="198.51.100.20", auth_methods=["Windows Hello for Business"], incoming_token="primaryRefreshToken",
                   **HOME)
OFFICE = {"trusted_ips": {"198.51.100.0/24": "HQ"}, "breakglass_accounts": ["*_break_glass@contoso.com"]}


def test_a_break_glass_sign_in_at_the_desk_with_everything_in_its_favour_is_still_high(history):
    for uid, upn in (("u-bg", "pat_break_glass@contoso.com"), ("u-named", "anna_break_glass@contoso.com"),
                     ("u-nowhere", "eve_break_glass@contoso.com")):
        history.add([make_signin(-60 * 24 * d, user_id=uid, upn=upn, device_id=f"dev-{uid}", **AT_THE_DESK)
                     for d in range(1, 11)])
    new = [make_signin(0, user_id="u-bg", upn="pat_break_glass@contoso.com", device_id="dev-u-bg", **AT_THE_DESK),
           make_signin(1, user_id="u-named", upn="anna_break_glass@contoso.com", device_id="dev-u-named", **AT_THE_DESK),
           # (an account the copy of the accounts does not know yet: the name alone says what it is)
           make_signin(2, user_id="u-nowhere", upn="eve_break_glass@contoso.com", device_id="dev-u-nowhere", **AT_THE_DESK)]
    history.add(new)
    out = {f.fields["Account"]: f for f in rules.account_state(
        RuleContext.build(new, history, OFFICE, T0 + timedelta(hours=2), accounts=bg_accounts()))}
    assert len(out) == 3
    for f in out.values():
        assert f.severity == Severity.HIGH and f.score >= 70
        reasons = [r for _, r in f.factors]
        assert sum(r.startswith("Break-glass (emergency access) account") for r in reasons) == 1   # however recognised
        assert any(r.startswith("Rated at least High (70)") for r in reasons)


# ============================================================ S11: an old password on a device is no break-in
def brute(history, new, settings=None):
    history.add(new)
    found = rules.brute_force(RuleContext.build(new, history, settings or {}, T0 + timedelta(hours=2)))
    return sorted((f.key.split("|")[0], f.key.split("|")[1]) for f in found)


def test_a_phone_with_an_old_password_at_the_office_while_the_laptop_signs_in_there_is_no_break_in(history):
    alice = person(history, 1)
    office = {"trusted_ips": {"198.51.100.0/24": "HQ"}}
    phone = [make_signin(i * 4, **alice, ip="198.51.100.20", error_code=50126, interactive=False, os="Ios",
                         app="Exchange ActiveSync") for i in range(12)]
    laptop = make_signin(30, **alice, ip="198.51.100.20", device_id="lap1", **HOME)
    assert brute(history, phone + [laptop], office) == [("brute", "u1")]       # worth knowing - but nobody got in


def test_the_persons_own_laptop_signing_in_where_a_device_keeps_failing_is_no_break_in(history):
    bob = person(history, 2)
    tablet = [make_signin(i * 4, **bob, ip="203.0.113.5", asn=65536, error_code=50126) for i in range(12)]
    laptop = make_signin(30, **bob, ip="203.0.113.5", device_id="lap2", **HOME)
    assert brute(history, tablet + [laptop]) == [("brute", "u2")]


def test_guessing_from_outside_and_a_sign_in_from_the_same_address_stays_a_break_in(history):
    carol = person(history, 3)
    guesses = [make_signin(i * 4, **carol, error_code=50126, **ELSEWHERE) for i in range(12)]
    got_in = make_signin(50, **carol, **ELSEWHERE)
    assert brute(history, guesses + [got_in]) == [("brute", "u3"), ("brute-success", "u3")]


# ============================================================ S12: an account the password alone signs in gets no network excuse
SCANNER = dict(user_id="u-scan", upn="scan-device@contoso.com", ip="198.51.100.177", asn=65546, country="NZ",
               city="Auckland", app="Office 365 Exchange Online", client_app="Authenticated SMTP")


def scanner_accounts():
    from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo

    return AccountDirectory({"u-scan": AccountInfo(user_id="u-scan", upn="scan-device@contoso.com",
                                                   mfa_excluded=["Require MFA for all users (group MFA exceptions)"])},
                            T0 - timedelta(hours=1))


def test_a_network_an_mfa_excluded_account_uses_takes_nothing_off(history):
    history.add([make_signin(-60 * 24 * d, **SCANNER) for d in range(1, 20)])
    s = make_signin(0, **{**SCANNER, "ip": "198.51.100.178"})                  # a new address in its own network
    history.add([s])
    out = rules.mfa_exempt_watch(RuleContext.build([s], history, {}, T0 + timedelta(hours=1), accounts=scanner_accounts()))
    reasons = [r for _, r in out[0].factors]
    assert not any("Habitual network" in r or "usual network" in r for r in reasons)
    assert any("no discount" in r and p == 0 for p, r in out[0].factors)
    assert out[0].severity == Severity.MEDIUM and "VPN" not in out[0].title
    # an account with MFA keeps it: there the network is one more thing an attacker would need besides the password
    other = make_signin(1, **{**SCANNER, "user_id": "u-other", "upn": "someone@contoso.com"})
    history.add([make_signin(-60 * 24 * d, **{**SCANNER, "user_id": "u-other", "upn": "someone@contoso.com"})
                 for d in range(1, 20)])
    a = RuleContext.build([other], history, {}, T0 + timedelta(hours=1), accounts=scanner_accounts()).assessor.assess(
        other, 30, "base")
    assert any(r.text.startswith("Habitual network of the user") for r in a.factors)


# ============================================================ S10: a slow password spray across the tenant
def staff(history, n, first=1):
    return [person(history, i) for i in range(first, first + n)]


def guess(minute, who, i, **kw):
    """One wrong password from a residential proxy: every attempt from another address on another network."""
    return make_signin(minute, **who, **{"ip": f"192.0.2.{i}", "asn": 64600 + i, "country": "US", "city": "Ashburn",
                                         "error_code": 50126, "os": "Windows10", "browser": "Chrome 140.0", **kw})


def spray(history, new, settings=None, minutes=60 * 23):
    history.add(new)
    return rules.slow_spray(RuleContext.build(new, history, settings or {}, T0 + timedelta(minutes=minutes)))


def test_one_or_two_guesses_per_account_across_the_tenant_are_one_campaign(history):
    people = staff(history, 12)
    attempts = [guess(90 * n, who, n) for n, who in enumerate(people)] + [guess(90 * n + 30, who, 100 + n)
                                                                          for n, who in enumerate(people[:5])]
    history.add(attempts)
    rc = RuleContext.build(attempts, history, {}, T0 + timedelta(hours=23))
    assert rules.password_spray(rc) == [] and rules.distributed_attack(rc) == []      # what nothing caught before
    out = spray(history, attempts)
    assert len(out) == 1
    f = out[0]
    assert f.rule_id == "slow_spray" and f.key == f"slowspray|tenant|{rules._day(max(a.created for a in attempts))}"
    assert f.severity == Severity.MEDIUM and f.score == sum(p for p, _ in f.factors)
    assert f.subjects == sorted(who["upn"] for who in people) and f.fields["Failed attempts"] == "17"
    assert "12 accounts" in f.title and {r["Sign-in ID"] for r in f.evidence} >= {a.id for a in attempts[:12]}


def test_typos_at_home_on_the_road_and_in_the_office_are_no_spray(history):
    people = staff(history, 12)
    office = {"trusted_ips": {"198.51.100.200/32": "HQ"}}
    home = [make_signin(n, **who, ip=f"198.51.100.{10 + 1 + n}", error_code=50126, **HOME) for n, who in enumerate(people[:4])]
    hotel = [make_signin(60 + n, **who, ip=f"192.0.2.{n}", asn=64600 + n, country="US", city="Boston", error_code=50126)
             for n, who in enumerate(people[4:8])]
    signed_in = [make_signin(62 + n, **who, ip=f"192.0.2.{n}", asn=64600 + n, country="US", city="Boston")
                 for n, who in enumerate(people[4:8])]                          # ... and in a minute later from there
    desk = [make_signin(120 + n, **who, ip="198.51.100.200", asn=64700, error_code=50126) for n, who in enumerate(people[8:])]
    assert spray(history, home + hotel + signed_in + desk, office) == []


def test_several_accounts_guessed_at_from_one_network_nobody_here_uses(history):
    people = staff(history, 6)
    hoster = [guess(60 * n, who, n, asn=64999) for n, who in enumerate(people[:5])]
    out = spray(history, hoster)
    assert [f.key for f in out] == [f"slowspray|AS64999|{rules._day(hoster[-1].created)}"]
    assert out[0].severity == Severity.MEDIUM and "AS64999" in out[0].title
    # a network colleagues sign in from (a mobile carrier, a big home provider) is no attacker's network: there it
    # takes as many accounts as anywhere else
    history.add([make_signin(-60 * 24 * 2, user_id=f"x{n}", upn=f"x{n}@contoso.com", ip=f"203.0.113.{n}", asn=64998)
                 for n in range(3)])
    carrier = [guess(60 * n, who, 50 + n, asn=64998) for n, who in enumerate(people[:5])]
    assert [f.key.split("|")[1] for f in spray(history, carrier)] == ["AS64999"]


def test_an_account_got_into_from_the_campaign_makes_it_high(history):
    people = staff(history, 11)
    attempts = [guess(90 * n, who, n) for n, who in enumerate(people[:10])]
    # the right password for one of them, from another address of a network the campaign tried another account from
    # and nobody here uses (one only its own wrong password came from is no tie: test_slow_spray_got_in) - and for an
    # account it had not been seen trying, stopped at MFA
    got_in = make_signin(90 * 4 + 200, **people[4], ip="192.0.2.150", asn=64603, country="US", city="Ashburn")
    stopped = make_signin(600, **people[10], ip="192.0.2.201", asn=64604, country="US", city="Ashburn", error_code=50074)
    f = spray(history, attempts + [got_in, stopped])[0]
    assert f.severity == Severity.HIGH and f.score == sum(p for p, _ in f.factors)
    assert any("got past the password" in r for _, r in f.factors)
    assert {got_in.id, stopped.id} <= {r["Sign-in ID"] for r in f.evidence} and "user5@contoso.com" in f.fields["Got in"]
    assert "user11@contoso.com" in f.fields["Got in"]


def test_a_campaign_is_made_within_the_window_and_never_adds_up_the_days(history):
    people = staff(history, 12)
    spread = [guess(60 * 8 * n, who, n) for n, who in enumerate(people)]        # one account every 8 hours: 4 days
    assert spray(history, spread, minutes=60 * 24 * 4) == []
    # read in one scan: each campaign by itself - the accounts within 24 h that made it one, and what followed on its
    # day (Tuesday's: Monday 13:00 to Tuesday 21:00, 5 accounts) - three campaigns, never the twelve added up
    found = spray(history, spread, {"slow_spray": {"min_accounts": 3}}, minutes=60 * 24 * 4)
    accounts = [len(f.subjects) for f in found]
    assert len(found) == 3 and sum(accounts) == 12 and max(accounts) <= 5


def test_the_slow_spray_is_a_rule_like_the_others():
    from radar import chains

    assert "slow_spray" in {r.meta.id for r in rules.RULES} and "slow_spray" in {r.id for r in SignInThreatsPlugin.rules}
    assert SignInThreatsPlugin.default_settings["slow_spray"] == {"window_hours": 24, "min_accounts": 10,
                                                                   "network_min_accounts": 5}
    assert chains.stage_of("slow_spray", []) == 1
