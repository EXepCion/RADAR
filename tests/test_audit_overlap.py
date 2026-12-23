"""How far back each scan of the audit check reads (overlap_minutes): Graph's audit entries carry only when they happened
(activityDateTime), not when they were listed - and Microsoft lists them minutes to an hour late. A scan reads from its
bookmark (the newest entry read) minus the overlap: an entry listed later than that after a newer one was read is never
read. The overlap is an hour and a half by default; a longer one is the setting's. Example data only."""
import json
import logging
import re
from datetime import datetime, timedelta, timezone

import pytest

from radar import account_events
from radar.alerts import AlertCenter
from radar.graph import Page
from radar.plugin_api import PluginContext, Severity
from radar.plugins.directory_audit import DirectoryAuditPlugin, consent_findings, parse_consent
from radar.store import Store
from test_audit_watch_gaps import (ADMIN, EXCLUDED, GRAPH_SP, MFA_POLICY, ROLE_GROUP, Graph, Watch, entry, group, pim,
                                   role, user)

DAY = datetime(2026, 11, 3, tzinfo=timezone.utc)


def at(hour, minute):
    return DAY.replace(hour=hour, minute=minute)


def within(rows, flt):
    """The rows whose time the filter lets through (ge / le), as Graph keeps to them."""
    bounds = re.findall(r"activityDateTime (ge|le) (\S+?Z)", flt)
    return [r for r in rows if all(r["activityDateTime"][:19] >= v[:19] if op == "ge" else r["activityDateTime"][:19]
                                   <= v[:19] for op, v in bounds)]


class Listed(Graph):
    """The audit log as Graph lists it: an entry from when it is listed on (``listed``: entry id -> that time; not
    named: listed when it happened), newest first, within the times the filter asks for. ``clock``: the time now."""

    def __init__(self, page_size=None):
        super().__init__()
        self.entries: list[dict] = []
        self.listed: dict[str, datetime] = {}
        self.clock = DAY
        self.page_size = page_size  # (None: the whole listing as one page, never cut)
        if page_size:
            self.get_pages = self._pages

    def get_all(self, path, params=None, max_pages=None):
        flt = dict(params or {}).get("$filter", "")
        if path == "/v1.0/auditLogs/directoryAudits" and "category eq" in flt:
            self.asked.append((path, dict(params or {})))
            there = [e for e in self.entries
                     if self.listed.get(e["id"], datetime.fromisoformat(e["activityDateTime"])) <= self.clock]
            yield from sorted(within(there, flt), key=lambda e: e["activityDateTime"], reverse=True)
        else:
            yield from super().get_all(path, params, max_pages)

    def _pages(self, path, params=None, max_pages=None):
        """The listing in pages of ``page_size``, cut after ``max_pages`` (0: no limit) - as GraphClient.get_pages."""
        rows = list(self.get_all(path, params, max_pages))
        pages = [rows[k:k + self.page_size] for k in range(0, len(rows), self.page_size)]
        for n, rows_of_page in enumerate(pages, 1):
            page = Page(rows_of_page)
            page.cut = bool(max_pages) and n == max_pages and n < len(pages)
            yield page
            if page.cut:
                return


def quarter_hour_scans(tmp_path, monkeypatch, late_by, **settings):
    """An admin adds a member to a group that can hold admin roles at 14:05; Graph lists that entry ``late_by``
    minutes later. Other changes - one every five minutes, listed two minutes after they happened - keep the bookmark
    moving. A scan every 15 minutes, 13:09 to 18:09. Returns {scan time: the findings about the late entry}."""
    graph = Listed()
    late = entry(1, "Add member to group", targets=[group(ROLE_GROUP), user("eve@contoso.com")],
                 category="GroupManagement", at=at(14, 5))
    graph.entries = [late] + [
        entry(100 + k, "Update user", targets=[user(f"user{k}@contoso.com")], category="UserManagement",
              who="helpdesk@contoso.com", at=at(13, 0) + timedelta(minutes=5 * k)) for k in range(60)]
    graph.listed = {late["id"]: at(14, 5) + timedelta(minutes=late_by),
                    **{e["id"]: datetime.fromisoformat(e["activityDateTime"]) + timedelta(minutes=2)
                       for e in graph.entries[1:]}}
    watch = Watch(tmp_path, graph, **settings)
    told = {}
    for k in range(21):
        graph.clock = at(13, 9) + timedelta(minutes=15 * k)
        monkeypatch.setattr(PluginContext, "now", lambda self, now=graph.clock: now)
        found = watch.scan()
        told[graph.clock] = [f for f in found if any(r.get("Audit ID") == late["id"] for r in f.evidence)]
    return told


def first_told(told):
    return next((when for when, found in told.items() if found), None)


@pytest.mark.parametrize("late_by, first_scan", [(0, at(14, 9)), (65, at(15, 24)), (85, at(15, 39))])
def test_an_entry_listed_late_is_told_by_the_first_scan_after_it_is_listed(tmp_path, monkeypatch, late_by, first_scan):
    # (the world of the whole-app simulation: logged 14:05, listed 15:10 - the 15:09 scan had read one logged 14:58,
    # and with a 30-minute overlap the scans after it read from 14:28 on: never told)
    told = quarter_hour_scans(tmp_path, monkeypatch, late_by)
    assert first_told(told) == first_scan, {k.strftime("%H:%M"): len(v) for k, v in told.items()}
    finding = told[first_scan][0]
    assert finding.rule_id == "privileged_group" and finding.key == "privgroup|e1"


def test_an_entry_listed_later_than_the_overlap_after_newer_ones_were_read_is_not_told_by_default(tmp_path, monkeypatch):
    # the limit, on record: two hours late, with newer entries read meanwhile, is behind every scan's reading (the
    # bookmark had passed 14:05 + 90 minutes before it was listed at 16:05)
    assert DirectoryAuditPlugin.default_settings["overlap_minutes"] == 90
    assert first_told(quarter_hour_scans(tmp_path, monkeypatch, 120)) is None


def test_a_longer_overlap_set_by_the_user_reads_an_entry_listed_two_hours_late(tmp_path, monkeypatch):
    assert first_told(quarter_hour_scans(tmp_path, monkeypatch, 120, overlap_minutes=180)) == at(16, 9)


def test_an_entry_read_again_by_every_scan_of_the_overlap_is_told_once(tmp_path, monkeypatch):
    # (read by the six scans of the hour and a half after it was listed: the alert is one, and each scan after the
    # first finds it held - the store sees by its key)
    told = quarter_hour_scans(tmp_path, monkeypatch, 0)
    assert [when.strftime("%H:%M") for when, found in told.items() if found] == ["14:09"]


# ------------------------------------------------- reading an hour and a half back instead of half an hour: the same
def at_(when, i, activity, who=ADMIN, resultReason=None, **kw):
    made = entry(i, activity, who, at=when, **kw)
    return made | ({"resultReason": resultReason} if resultReason else {})


def consent_entry(i, when, sp, app, scopes, who=ADMIN):
    perms = (f"[] => [[Id: abc, ClientId: {sp}, PrincipalId: , ResourceId: {GRAPH_SP}, ConsentType: AllPrincipals, "
             f"Scope: {scopes}, CreatedDateTime: , LastModifiedDateTime ]]; ")
    props = [("ConsentContext.IsAdminConsent", True), ("ConsentContext.IsAppOnly", False),
             ("ConsentContext.OnBehalfOfAll", True), ("ConsentAction.Permissions", perms)]
    return at_(when, i, "Consent to application", who, category="ApplicationManagement",
               targets=[{"id": sp, "type": "ServicePrincipal", "displayName": app,
                         "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}])


OPS = "ops.admin@contoso.com"
CLEANER = "cleanup@contoso.com"
SP_CRM = "aaaaaaaa-0000-4000-8000-0000000000c1"


def mixed_day():
    """A working day of the audit log (UTC): what the scans of both runs read - the changes 35 to 50 minutes apart
    lie farther apart than half an hour and nearer than an hour and a half."""
    def assigned(i, hour, minute, to, name="Global Administrator", activity="Add member to role", who=ADMIN):
        return at_(at(hour, minute), i, activity, who, targets=[role(name), user(to)])
    return [
        # several role assignments by one admin on one day - and its PIM settings changed
        assigned(1, 9, 5, "alice@contoso.com"),
        assigned(2, 9, 40, "bob@contoso.com", "Exchange Administrator"),
        assigned(3, 10, 30, "carol@contoso.com", "Privileged Authentication Administrator",
                 "Add eligible member to role in PIM completed (permanent)"),
        at_(at(10, 31), 4, "Update role setting in PIM", targets=[role("Global Administrator")],
            resultReason="Setting changes in this session: Approval requirement disabled."),
        assigned(5, 11, 0, "dave@contoso.com", "Application Administrator", who=OPS),
        # PIM for Groups: one assignment, logged as requested and completed
        pim(10, "Add member to role in PIM requested (timebound)", "mallory@contoso.com") | {
            "activityDateTime": at(11, 20).strftime("%Y-%m-%dT%H:%M:%SZ")},
        pim(11, "Add member to role in PIM completed (timebound)", "mallory@contoso.com") | {
            "activityDateTime": at(11, 21).strftime("%Y-%m-%dT%H:%M:%SZ")},
        # a guest invited
        at_(at(11, 45), 20, "Invite external user", OPS, category="UserManagement",
            targets=[{"type": "User", "id": "guest-1", "userPrincipalName": "partner_fabrikam.example#EXT#@contoso.com",
                      "displayName": "partner@fabrikam.example", "modifiedProperties": []}]),
        # six accounts deleted by one actor over the day: from the fifth on many (it crosses its limit at 13:20)
        *[at_(at(12, 0) + timedelta(minutes=20 * k), 30 + k, "Delete user", CLEANER, category="UserManagement",
              targets=[user(f"leaver{k}@contoso.com")]) for k in range(6)],
        # a consent to an application
        consent_entry(40, at(12, 10), SP_CRM, "Contoso CRM", "Mail.Read Files.Read.All"),
        # a member added to a group excluded from MFA, one to a group that can hold admin roles
        at_(at(13, 5), 50, "Add member to group", OPS, category="GroupManagement",
            targets=[user("eve@contoso.com"), group(EXCLUDED)]),
        at_(at(14, 5), 51, "Add member to group", OPS, category="GroupManagement",
            targets=[group(ROLE_GROUP), user("eve@contoso.com")]),
        # an account disabled, enabled again; sessions revoked, a password reset
        at_(at(14, 30), 60, "Disable account", category="UserManagement", targets=[user("frank@contoso.com")]),
        at_(at(15, 10), 61, "Enable account", category="UserManagement", targets=[user("frank@contoso.com")]),
        at_(at(15, 12), 62, "Update StsRefreshTokenValidFrom Timestamp", category="UserManagement",
            targets=[user("frank@contoso.com")]),
        at_(at(15, 40), 63, "Reset password (by admin)", "helpdesk@contoso.com", category="UserManagement",
            targets=[user("grace@contoso.com")]),
    ]


def filler():
    """A busy tenant: a change no check watches every five minutes - it moves the bookmark on."""
    return [at_(at(8, 0) + timedelta(minutes=5 * k), 1000 + k, "Update user", "helpdesk@contoso.com",
                category="UserManagement", targets=[user(f"user{k}@contoso.com")]) for k in range(130)]


def shape(f):
    """A finding as it is delivered - everything the alert store is handed."""
    return json.loads(json.dumps({
        "rule": f.rule_id, "severity": int(f.severity), "score": f.score, "title": f.title, "summary": f.summary,
        "fields": f.fields, "factors": [list(x) for x in f.factors], "evidence": f.evidence, "signal": f.signal,
        "occurred": f.occurred_at.isoformat() if f.occurred_at else None, "subjects": sorted(f.subjects),
        "reopen": bool(f.new_entries_reopen), "supersedes": list(f.supersedes),
        "keys": sorted(json.dumps([str(k.kind), str(k.value), str(k.at), bool(k.own), str(k.source)]) for k in f.keys),
        "recommendation": f.recommendation, "links": [list(x) for x in f.links]}, default=str))


def stored(store, folder):
    """What the alert store holds - each alert (but when a finding of it was stored last), the keys its findings
    carried, the ties between them - and the live map's feed of account events."""
    alerts = {r["key"]: {k: r[k] for k in r.keys() if k not in ("id", "last_seen")}
              for r in store.query("SELECT * FROM alerts ORDER BY key")}
    keys = sorted(tuple(r) for r in store.query("SELECT alert_key, kind, value, at, own, source FROM alert_keys"))
    ties = sorted(tuple(r) for r in store.query("SELECT * FROM alert_ties"))
    return alerts, keys, ties, account_events.load(folder / "directory_audit" / account_events.FILE)


def run_day(tmp_path, monkeypatch, overlap, busy, entries=None, page_size=None, **settings):
    """The day's scans (``entries``: the mixed day), every 15 minutes, with ``overlap`` minutes read again before the
    bookmark - each delivered to an alert store as the app delivers it. Returns [(scan time, {key: finding}, announced
    keys, statuses)] and what the store holds at the end (stored)."""
    graph = Listed(page_size)
    graph.policies = [MFA_POLICY]
    graph.entries = (mixed_day() if entries is None else entries) + (filler() if busy else [])
    graph.listed = {e["id"]: datetime.fromisoformat(e["activityDateTime"]) + timedelta(minutes=2)
                    for e in graph.entries}
    folder = tmp_path / f"overlap-{overlap}-{page_size}"
    watch = Watch(folder, graph, overlap_minutes=overlap, **settings)
    store = Store(":memory:")
    center = AlertCenter(store)
    scans = []
    for k in range(38):
        graph.clock = at(8, 39) + timedelta(minutes=15 * k)
        monkeypatch.setattr(PluginContext, "now", lambda self, now=graph.clock: now)
        found = watch.scan()
        popped = center.ingest("directory_audit", found, Severity.LOW, now=graph.clock, quiet=[])
        statuses = {r["key"]: (r["status"], r["severity"], r["score"])
                    for r in store.query("SELECT key, status, severity, score FROM alerts")}
        scans.append((graph.clock, {f.key: shape(f) for f in found}, sorted(a.key for a in popped), statuses))
    return scans, stored(store, folder)


#: what a finding takes from the entries its scan read - not from what the scans before kept: the rows of a role or
#: settings day (its title, summary and rating are the whole day's) and when its earliest one happened
FROM_THE_BATCH = {"evidence", "occurred"}


def rows(f):
    return {json.dumps(r, sort_keys=True) for r in f["evidence"]}


@pytest.mark.parametrize("busy", [True, False], ids=["busy tenant", "quiet tenant"])
def test_reading_an_hour_and_a_half_back_tells_the_day_as_half_an_hour_did(tmp_path, monkeypatch, busy):
    # every scan of the 90-minute run delivers what the 30-minute run delivers - as it delivers it but for the rows of
    # entries read again, and when the earliest of them happened -, and besides only findings read again: as the run
    # delivered them before, again but for those rows. No row is new to the alert store: the 30-minute run delivered
    # it by then. So the store holds, announces and rates the same, scan by scan and at the end.
    short, short_end = run_day(tmp_path, monkeypatch, 30, busy)
    long, long_end = run_day(tmp_path, monkeypatch, 90, busy)
    before_long: dict[str, dict] = {}      # key -> the finding the 90-minute run delivered last
    rows_short: dict[str, set] = {}        # key -> every row the 30-minute run delivered so far
    first_short: dict[str, str] = {}       # key -> the earliest "occurred" the 30-minute run delivered so far
    differs = []
    for (when, found_short, popped_short, status_short), (_, found_long, popped_long, status_long) in zip(short, long):
        hhmm = when.strftime("%H:%M")
        for key, f in found_short.items():
            rows_short.setdefault(key, set()).update(rows(f))
            first_short[key] = min(first_short.get(key, f["occurred"]), f["occurred"])
        differs += [(hhmm, key, "only with 30") for key in set(found_short) - set(found_long)]
        for key, f in found_long.items():
            like = found_short.get(key) or before_long.get(key)
            if like is None:
                differs.append((hhmm, key, "new only with 90"))
                continue
            other = {k for k in f if f[k] != like[k]}
            if other - FROM_THE_BATCH:
                differs.append((hhmm, key, {k: (like[k], f[k]) for k in other}))
            if key in found_short and not rows(found_short[key]) <= rows(f):
                differs.append((hhmm, key, "a row the 30-minute run delivers is missing"))
            if not rows(f) <= rows_short.get(key, set()) or f["occurred"] < first_short.get(key, f["occurred"]):
                differs.append((hhmm, key, "a row the 30-minute run had not delivered by then"))
        before_long.update(found_long)
        assert popped_long == popped_short, hhmm
        assert status_long == status_short, hhmm
    assert differs == []
    assert long_end == short_end
    assert any(len(found) > len(short[k][1]) for k, (_w, found, _p, _s) in enumerate(long))   # (read again: proof)


# ------------------------------------------- a grant read together with an earlier one, then alone: still a first grant
def app_grant(i, when, permission, sp=SP_CRM, name="Contoso CRM"):
    props = [("AppRole.Value", permission), ("ServicePrincipal.ObjectID", sp), ("ServicePrincipal.DisplayName", name)]
    return at_(when, i, "Add app role assignment to service principal", category="ApplicationManagement",
               targets=[{"id": GRAPH_SP, "type": "ServicePrincipal", "displayName": "Microsoft Graph",
                         "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}])


def test_a_first_grant_read_with_an_earlier_one_is_no_re_grant_when_it_is_read_alone():
    # the memory of grants kept each permission as first granted when the earliest grant of the batch was made: one
    # granted 50 minutes after it, read together with it, counted as granted before itself once a scan read it alone
    granted: dict[str, str] = {}
    mail, files = parse_consent(app_grant(1, at(10, 0), "Mail.Read")), parse_consent(app_grant(2, at(10, 50), "Files.Read.All"))
    consent_findings([mail, files], [], False, granted)
    alone = consent_findings([files], [], False, granted)[0]
    assert not alone.signal and not any("re-grant" in reason for _p, reason in alone.factors), alone.factors
    assert consent_findings([mail], [], False, granted)[0].factors == consent_findings([mail], [], False, {})[0].factors


@pytest.mark.parametrize("overlap", [30, 90])
@pytest.mark.parametrize("busy", [True, False], ids=["busy tenant", "quiet tenant"])
def test_two_dangerous_grants_to_one_application_stay_an_alert_whatever_the_scans_read_together(tmp_path, monkeypatch,
                                                                                               busy, overlap):
    # Mail.Read at 10:00, Files.Read.All at 10:50 - each a first grant that alerts on its own: read together by one
    # scan and the later one alone by the next, the alert was taken for a re-grant and muted (with 30 minutes in a
    # quiet tenant, with 90 in a busy one)
    scans, (alerts, *_rest) = run_day(tmp_path, monkeypatch, overlap, busy, entries=[
        app_grant(1, at(10, 0), "Mail.Read"), app_grant(2, at(10, 50), "Files.Read.All")])
    alert = alerts["consent|Contoso CRM|2026-W45"]
    assert (alert["status"], alert["signal"]) == ("active", ""), alert["factors"]
    assert [when.strftime("%H:%M") for when, _found, popped, _s in scans if popped] == ["10:09"]


# -------------------------------------------------- the page limit: reached sooner with the longer reading, nothing lost
def test_a_reading_cut_by_the_page_limit_loses_nothing_and_tells_nothing_twice(tmp_path, monkeypatch, caplog):
    # a busy tenant whose hour and a half before the bookmark holds more than the page limit lets a scan read (here
    # 4 pages of 5 entries - half an hour of it would fit): the scan reads the newest, owes the rest (the backlog) and
    # the scans after it read that too - entries read twice are told once. The day ends as without a page limit.
    with caplog.at_level(logging.WARNING, logger="test"):
        cut, cut_end = run_day(tmp_path, monkeypatch, 90, True, page_size=5, max_pages=4, backlog_pages_per_run=4)
    whole, whole_end = run_day(tmp_path, monkeypatch, 90, True)
    assert any("were more than one scan reads" in r.getMessage() for r in caplog.records)     # (it was cut)
    assert [p for _w, _f, p, _s in cut] == [p for _w, _f, p, _s in whole]
    assert [s for _w, _f, _p, s in cut] == [s for _w, _f, _p, s in whole]
    assert cut_end == whole_end


def test_what_the_version_before_kept_of_two_grants_read_together_judges_them_as_it_did():
    # 1.0.15 kept both permissions as first granted at 10:00 (the earlier grant's time): read together again after
    # the update - the first scans read an hour and a half back - neither is a re-grant, as in 1.0.15
    mail, files = parse_consent(app_grant(1, at(10, 0), "Mail.Read")), parse_consent(app_grant(2, at(10, 50), "Files.Read.All"))
    holder = f"id:{SP_CRM.lower()}|application"
    kept_by_1015 = {f"{holder}|mail.read": "2026-11-03T10:00:00+00:00", f"{holder}|files.read.all": "2026-11-03T10:00:00+00:00"}
    again = consent_findings([mail, files], [], False, dict(kept_by_1015))[0]
    first = consent_findings([mail, files], [], False, {})[0]
    assert (again.factors, again.signal, again.score) == (first.factors, first.signal, first.score)
