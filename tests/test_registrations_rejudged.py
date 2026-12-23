"""What a scan settled about a sign-in to the device registration service - which device it registered, that it was a
Windows Hello key, or that the audit log said nothing - is kept. A re-run of the rules over the stored sign-ins (after an
update: plugin.reevaluate) asks no audit log: it judges with what the scan knew, never with less. A sign-in whose
outcome was not kept (scanned by an earlier version) is not judged again by the registration rule at all: its alert
stays as the scan left it. And a later registration of the same day does not make the alert forget the device an
earlier one registered."""
import re
from datetime import datetime, timedelta, timezone
from unittest import mock

from conftest import T0, make_signin
from radar import linkify
from radar.alerts import AlertCenter
from radar.graph import GraphError
from radar.plugin_api import PluginContext, Severity
from radar.plugins.signin_threats import SignInThreatsPlugin, netintel, registrations, rules
from radar.plugins.signin_threats import plugin as signin_plugin
from radar.plugins.signin_threats.accounts import AccountInfo
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.registrations import HELLO, REGISTERED, Match
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_account_enabled_again import KEPT_AS_LONG, context, kept_as_long, setup
from test_registrations import DEVICE_ID, baseline, drs

PLUGIN = "signin_threats"
OTHER_ID = "22222222-3333-4444-8555-666666666666"
AUTOPILOT = "Windows Autopilot"


def registration_findings(findings):
    return [f for f in findings if f.rule_id == "sensitive_app" and "Device registration" in f.title]


def own(minutes=0, **kw):
    """A registration from the account's own place and laptop (a re-registration, a Hello key ...)."""
    return drs(minutes, **{"country": "CA", "city": "Toronto", "ip": "198.51.100.10", "asn": 65536, "lat": 43.65,
                           "lon": -79.38, **kw})


# ------------------------------------------------------------------------------ what is kept, and for how long
def test_what_a_scan_settled_is_kept_with_the_match_and_also_when_the_audit_log_said_nothing():
    a, b, c, plain = drs(0), drs(1), drs(2), make_signin(3)
    kept = registrations.remember({}, [a, b, c, plain], {a.id: Match(REGISTERED, "WS-1", DEVICE_ID, AUTOPILOT),
                                                         b.id: Match(HELLO)}, T0 + timedelta(minutes=5))
    assert set(kept) == {a.id, b.id, c.id}                                  # (only sign-ins to the registration service)
    back = registrations.recall(kept)
    assert back[a.id] == Match(REGISTERED, "WS-1", DEVICE_ID, AUTOPILOT)
    assert back[b.id] == Match(HELLO) and back[c.id] is None               # settled: the audit log said nothing


def test_what_is_kept_is_let_go_after_a_while():
    old, new = drs(0), drs(60 * 24 * 40)
    kept = registrations.remember({}, [old], {}, T0 + timedelta(minutes=5))
    kept = registrations.remember(kept, [new], {}, new.created + timedelta(minutes=5))
    assert set(kept) == {new.id}                                            # 40 days later: the first one is gone
    assert registrations.KEEP >= timedelta(hours=72)                        # (at least as long as alerts are judged again)


# ------------------------------------------------------------------------------ the rule on a re-run
def rerun(history, new, now, kept):
    """The rules' context as plugin.reevaluate builds it: what the scans kept, and nothing else."""
    rc = RuleContext.build(new, history, {}, now)
    rc.rerun = True
    back = registrations.recall(kept)
    rc.registrations = {i: m for i, m in back.items() if m is not None}
    rc.settled_registrations = frozenset(back)
    return rc


def test_a_re_run_judges_a_registration_with_what_the_scan_kept(history):
    baseline(history)
    s = drs()
    history.add([s])
    said = Match(REGISTERED, "WS-00001", DEVICE_ID, AUTOPILOT)
    live = RuleContext.build([s], history, {}, T0 + timedelta(minutes=5))
    live.registrations = {s.id: said}
    scanned = registration_findings(rules.sensitive_app(live))[0]
    again = registration_findings(rules.sensitive_app(rerun(history, [s], T0 + timedelta(hours=30),
                                                            registrations.remember({}, [s], {s.id: said}, live.now))))[0]
    assert again.score == scanned.score and again.factors == scanned.factors
    assert again.fields == scanned.fields and again.fields["Enrolment"] == AUTOPILOT
    assert again.fields[linkify.DEVICE_ID_FIELD] == DEVICE_ID and any(p == -35 for p, _t in again.factors)


def test_a_windows_hello_key_stays_no_registration_on_a_re_run(history):
    baseline(history)
    s = own()
    history.add([s])
    kept = registrations.remember({}, [s], {s.id: Match(HELLO)}, T0 + timedelta(minutes=5))
    assert registration_findings(rules.sensitive_app(rerun(history, [s], T0 + timedelta(hours=30), kept))) == []


def test_a_registration_whose_outcome_was_not_kept_is_not_judged_again(history):
    # scanned by an earlier version (nothing kept): its alert stays as that scan left it
    baseline(history)
    s = drs()
    history.add([s])
    assert registration_findings(rules.sensitive_app(rerun(history, [s], T0 + timedelta(hours=30), {}))) == []
    # one of the day's registrations not kept is enough: the alert is about all of them
    other = drs(20, correlation_id="c2")
    history.add([other])
    kept = registrations.remember({}, [other], {}, T0 + timedelta(minutes=25))
    assert registration_findings(rules.sensitive_app(rerun(history, [s, other], T0 + timedelta(hours=30), kept))) == []
    # (on a scan the rule always judges: what it holds back waits outside - registrations.settle)
    assert registration_findings(rules.sensitive_app(RuleContext.build([other], history, {}, T0 + timedelta(minutes=25))))


# ------------------------------------------------------------------------------ two registrations of one day
def test_a_later_registration_of_the_day_without_a_record_keeps_the_device_an_earlier_one_registered(history):
    baseline(history)
    first, later = drs(0), drs(30, correlation_id="c2")
    history.add([first, later])
    rc = RuleContext.build([later], history, {}, T0 + timedelta(minutes=40))   # the earlier one: judged by the last scan
    rc.registrations = {first.id: Match(REGISTERED, "WS-00001", DEVICE_ID, AUTOPILOT)}
    f = registration_findings(rules.sensitive_app(rc))[0]
    assert f.fields["Device"] == "WS-00001" and f.fields[linkify.DEVICE_ID_FIELD] == DEVICE_ID
    assert f.fields["Enrolment"] == AUTOPILOT                               # (it describes that device: it is the org's)
    assert not any(p == -35 for p, _t in f.factors)                         # the later one is not known to be


def test_a_later_registration_of_another_device_names_both(history):
    baseline(history)
    first, later = drs(0), drs(30, correlation_id="c2")
    history.add([first, later])
    rc = RuleContext.build([later], history, {}, T0 + timedelta(minutes=40))
    rc.registrations = {first.id: Match(REGISTERED, "WS-00001", DEVICE_ID, AUTOPILOT),
                        later.id: Match(REGISTERED, "LAPTOP-X", OTHER_ID)}
    f = registration_findings(rules.sensitive_app(rc))[0]
    assert f.fields["Device"] == "LAPTOP-X, WS-00001"                       # its own first, then what that day knew
    assert f.fields[linkify.DEVICE_ID_FIELD] == OTHER_ID and "Enrolment" not in f.fields
    assert "registered LAPTOP-X" in f.summary and "WS-00001" in f.summary


def test_registrations_of_another_day_or_account_are_not_named(history):
    baseline(history)
    yesterday, other_account, today = drs(-60 * 24), drs(5, user_id="u2"), drs(30, correlation_id="c2")
    history.add([yesterday, other_account, today])
    rc = RuleContext.build([today], history, {}, T0 + timedelta(minutes=40))
    rc.registrations = {yesterday.id: Match(REGISTERED, "OLD-1", DEVICE_ID), other_account.id: Match(REGISTERED, "THEIRS", OTHER_ID)}
    f = registration_findings(rules.sensitive_app(rc))[0]
    assert "Device" not in f.fields and linkify.DEVICE_ID_FIELD not in f.fields


# ------------------------------------------------------------------------------ through the plugin
UID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
UPN = "dana@contoso.com"


def stamp(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")


def raw(sid, when, *, resource="00000003-0000-0000-c000-000000000000", interactive=True, device_id="", device_name="",
        correlation="", ip="198.51.100.10"):
    return {"id": sid, "createdDateTime": stamp(when), "userId": UID, "userPrincipalName": UPN, "ipAddress": ip,
            "autonomousSystemNumber": 64500, "status": {"errorCode": 0}, "isInteractive": interactive,
            "appDisplayName": "Microsoft Authentication Broker", "clientAppUsed": "Mobile Apps and Desktop clients",
            "resourceId": resource, "correlationId": correlation,
            "location": {"countryOrRegion": "CA", "city": "Toronto"},
            "deviceDetail": {"deviceId": device_id, "displayName": device_name, "operatingSystem": "Windows10"}}


def registration(sid, when, correlation):
    return raw(sid, when, resource=netintel.DEVICE_REGISTRATION_RESOURCE, correlation=correlation)


def audit(when, name="WS-00001", device_id=DEVICE_ID):
    return {"id": f"a-{device_id}", "activityDisplayName": "Register device", "result": "success",
            "activityDateTime": stamp(when), "initiatedBy": {"user": {"id": UID}}, "correlationId": "",
            "targetResources": [{"type": "Device", "displayName": name}],
            "additionalDetails": [{"key": "Device Id", "value": device_id}]}


class Graph:
    """Entra for these scans: the sign-ins, the registration service's audit entries, the directory's devices."""

    def __init__(self, rows, audits=(), devices=None):
        self.rows, self.audits, self.devices = rows, list(audits), dict(devices or {})

    def get_pages(self, path, params=None, max_pages=None):
        flt = (params or {}).get("$filter", "")
        if path.endswith("auditLogs/signIns") and "createdDateTime le" not in flt:
            if "'interactiveUser'" in flt:
                yield [r for r in self.rows if r["isInteractive"]]
            elif "'nonInteractiveUser'" in flt:
                yield [r for r in self.rows if not r["isInteractive"]]
        elif path.endswith("directoryAudits") and "Device Registration Service" in flt:
            yield list(self.audits)

    def get(self, path, params=None):
        if path == "/v1.0/devices":
            wanted = re.search(r"deviceId eq '([^']+)'", params["$filter"]).group(1)
            return {"value": [self.devices[wanted]] if wanted in self.devices else []}
        raise GraphError(404, "Request_ResourceNotFound", "not part of this test")


AUTOPILOT_DEVICE = {"deviceId": DEVICE_ID, "displayName": "WS-00001", "isManaged": True, "physicalIds": ["[ZTDID]:x1"]}


def home(now):
    """Weeks of the account's own sign-ins (read as the baseline, not judged)."""
    return [raw(f"b{i}", now - timedelta(days=3, hours=i), device_id="dev-own", device_name="LAPTOP-OWN") for i in range(6)]


def noon():
    """Yesterday at noon, local time: the sign-ins of the morning before it lie on the same day (the alert's key)."""
    return (datetime.now().astimezone() - timedelta(days=1)).replace(hour=12, minute=0, second=0, microsecond=0)


def scan(ctx, graph, at):
    ctx.graph = graph
    with mock.patch.object(PluginContext, "now", lambda self: at):   # (the scan works with a copy of the context)
        return SignInThreatsPlugin().run(ctx)


def rejudge(pm, at, hours=72):
    """The re-run of the rules after an update (App.settle_after_update): the stored sign-ins, no Graph."""
    with mock.patch.object(PluginContext, "now", lambda self: at):
        return SignInThreatsPlugin().reevaluate(context(pm), hours)


def plugin_setup(tmp_path, now, settings=None):
    return setup(tmp_path, [AccountInfo(user_id=UID, upn=UPN, display_name="Dana", enabled=True)], now - timedelta(hours=6),
                 settings=settings)


def test_a_re_run_after_an_update_judges_a_proven_registration_as_the_scan_did(tmp_path):
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now, KEPT_AS_LONG)
    when = now - timedelta(hours=2)
    found = registration_findings(scan(ctx, Graph(home(now) + [registration("r1", when, "c1")],
                                                  [audit(when + timedelta(seconds=20))], {DEVICE_ID: AUTOPILOT_DEVICE}), now))
    assert len(found) == 1 and found[0].fields["Enrolment"] == AUTOPILOT
    kept_as_long(ctx.data_dir, now)
    again = registration_findings(rejudge(pm, now + timedelta(hours=20)))
    assert len(again) == 1
    assert again[0].fields == found[0].fields and again[0].score == found[0].score
    assert again[0].factors == found[0].factors


def test_a_re_run_does_not_judge_a_registration_scanned_before_its_outcome_was_kept(tmp_path):
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now, KEPT_AS_LONG)
    when = now - timedelta(hours=2)
    scan(ctx, Graph(home(now) + [registration("r1", when, "c1")], [audit(when + timedelta(seconds=20))],
                    {DEVICE_ID: AUTOPILOT_DEVICE}), now)
    context(pm).state.delete(signin_plugin.REGISTRATION_OUTCOMES)          # (as a scan of the version before left it)
    kept_as_long(ctx.data_dir, now)
    assert registration_findings(rejudge(pm, now + timedelta(hours=20))) == []


def test_a_registration_still_waiting_for_its_audit_entry_is_not_judged_by_a_re_run_either(tmp_path):
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now, KEPT_AS_LONG)
    found = scan(ctx, Graph(home(now) + [registration("r1", now - timedelta(minutes=3), "c1")]), now)
    assert registration_findings(found) == []                              # it waits for the audit entry
    assert "r1" in (context(pm).state.get(signin_plugin.REGISTRATION_STATE) or {})
    kept_as_long(ctx.data_dir, now)
    again = rejudge(pm, now + timedelta(minutes=5))
    assert registration_findings(again) == []
    assert not any(r.get("Sign-in ID") == "r1" for f in again for r in f.evidence)   # (no rule sees it: as in a scan)


def test_the_device_seen_signing_in_is_still_named_when_its_sign_in_is_no_longer_kept(tmp_path):
    # no audit entry came; the scan saw the new device sign in right after it (a background sign-in - kept for
    # a few hours only)
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now)
    when = now - timedelta(minutes=90)
    rows = home(now) + [registration("r1", when, "c1"),
                        raw("d1", when + timedelta(minutes=2), interactive=False, device_id=OTHER_ID,
                            device_name="NEW-PC", correlation="c1")]
    found = registration_findings(scan(ctx, Graph(rows), now))
    assert found[0].fields["Device"] == "NEW-PC" and found[0].fields[linkify.DEVICE_ID_FIELD] == OTHER_ID
    c = AlertCenter(Store(":memory:"))
    c.ingest(PLUGIN, found, now=now)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        history.purge(now - timedelta(days=30), now)                       # the background sign-ins are gone
        assert history.get("d1") is None
    finally:
        history.close()
    # (the history no longer holds the background sign-ins as far back as the others: the re-run judges nothing again
    # - test_rerun_background - and the alert stays as the scan left it)
    again = rejudge(pm, now + timedelta(hours=20))
    assert registration_findings(again) == []
    as_read = c.open_as_stored()
    for f in again:   # (as settle_after_update applies them)
        c.replace_assessment(f, Severity.LOW, as_read)
    alert = next(a for a in c.recent() if a.rule_id == "sensitive_app")
    assert alert.fields["Device"] == "NEW-PC" and alert.fields[linkify.DEVICE_ID_FIELD] == OTHER_ID


def test_the_alert_keeps_its_device_when_a_later_scan_judges_another_registration_of_the_day(tmp_path):
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now)
    c = AlertCenter(Store(":memory:"))
    first = now - timedelta(minutes=100)
    rows = home(now) + [registration("r1", first, "c1")]
    c.ingest(PLUGIN, scan(ctx, Graph(rows, [audit(first + timedelta(seconds=20))], {DEVICE_ID: AUTOPILOT_DEVICE}), now))
    # the next scan: a second registration of the account that day, nothing in the audit log about it (it is past the
    # waiting time already: judged at once)
    rows = rows + [registration("r2", now - timedelta(minutes=40), "c2")]
    second = registration_findings(scan(context(pm), Graph(rows), now + timedelta(minutes=5)))
    assert len(second) == 1 and second[0].fields[linkify.DEVICE_ID_FIELD] == DEVICE_ID
    c.ingest(PLUGIN, second)
    alert = next(a for a in c.recent() if a.rule_id == "sensitive_app")
    assert alert.fields["Device"] == "WS-00001" and alert.fields[linkify.DEVICE_ID_FIELD] == DEVICE_ID
    assert alert.fields["Enrolment"] == AUTOPILOT


def test_the_kept_outcomes_live_in_the_plugins_state_and_go_with_their_age(tmp_path):
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now)
    when = now - timedelta(hours=2)
    stale = {"old": {"at": (now - timedelta(days=45)).isoformat(), "kind": REGISTERED, "device": "GONE",
                     "device_id": OTHER_ID, "proof": ""}}
    ctx.state.set(signin_plugin.REGISTRATION_OUTCOMES, stale)
    scan(ctx, Graph(home(now) + [registration("r1", when, "c1")], [audit(when + timedelta(seconds=20))],
                    {DEVICE_ID: AUTOPILOT_DEVICE}), now)
    kept = context(pm).state.get(signin_plugin.REGISTRATION_OUTCOMES)
    assert set(kept) == {"r1"}
    assert registrations.recall(kept)["r1"] == Match(REGISTERED, "WS-00001", DEVICE_ID, AUTOPILOT)
