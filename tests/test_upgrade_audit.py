"""The update in place from the release before to this version as a whole - the release before run from its own code
(read from git, see earlier_version) and this version's, each in a process of its own on a copy of the same data
folder the release before left behind, with the same entries read from a stand-in for Microsoft Graph that keeps to the
times a request asks for (as Graph does: a scan re-reads the 30 minutes before its bookmark). Skipped where git or the
release commit is not at hand.

What the release before itself does with the same entries is what this version does: an alert the user already decided
about before the update is not announced again by the first scan after it - neither the same alert re-rated by a rule
that rates it otherwise now, nor the same log entry under a key of a new check. (Example data only.)"""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from earlier_version import RELEASE, REPO, earlier_version  # noqa: F401  (the release before, run side by side)

EARLIER, NOW_VERSION = "1.0.15", "1.0.16"  # (the release before - RELEASE - and this version)

# ------------------------------------------------------------------------------------------------ run in either version
HARNESS = r'''
import json
import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import radar

NOW = datetime.fromisoformat(os.environ["H_NOW"])
ADMIN = "admin@contoso.com"
ANNA, BOB = "anna@contoso.com", "bob@contoso.com"
ROLE_GROUP = "aaaaaaaa-0000-4000-8000-000000000001"
GA_ID = "eeeeeeee-0000-4000-8000-0000000000e1"
LOG = []


class Catch(logging.Handler):
    def emit(self, record):
        if record.levelno >= logging.WARNING:
            LOG.append(f"{record.levelname} {record.name}: {record.getMessage()}"[:300])


logging.getLogger().addHandler(Catch())
logging.getLogger().setLevel(logging.INFO)


def ago(minutes):
    return (NOW - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def user(upn):
    return {"type": "User", "id": f"id-{upn.split('@')[0]}", "userPrincipalName": upn, "modifiedProperties": []}


def role(name, rid=GA_ID):
    return {"type": "Role", "id": rid, "displayName": name,
            "modifiedProperties": [{"displayName": "Role.DisplayName", "newValue": f'"{name}"'},
                                   {"displayName": "Role.TemplateId", "newValue": f'"{rid}"'}]}


def audit(i, activity, minutes, targets=(), category="RoleManagement", who=ADMIN, **kw):
    return {"id": f"a{i}", "activityDateTime": ago(minutes), "activityDisplayName": activity, "category": category,
            "result": "success", "initiatedBy": {"user": {"userPrincipalName": who, "id": "id-admin",
                                                          "ipAddress": "198.51.100.10"}},
            "correlationId": f"c{i}", "targetResources": list(targets), **kw}


def given(i, minutes, to="new.hire@contoso.com", name="Add member to role"):
    return audit(i, name, minutes, [role("Global Administrator"), user(to)])


def pim_setting(i, minutes, reason="Setting changes in this session: Approval requirement disabled."):
    return audit(i, "Update role setting in PIM", minutes, [role("Global Administrator")], resultReason=reason)


def group_member(i, minutes, member="eve@contoso.com"):
    return audit(i, "Add member to group", minutes,
                 [{"type": "Group", "id": ROLE_GROUP, "displayName": "Tier0 Admins", "modifiedProperties": []},
                  user(member)], category="GroupManagement")


def deleted(i, minutes, upn):
    return audit(i, "Delete user", minutes, [user(upn)], category="UserManagement")


def revoke(i, minutes, upn):
    return audit(i, "Update StsRefreshTokenValidFrom Timestamp", minutes, [user(upn)], category="UserManagement")


def app_grant(i, minutes, perm="Mail.Read", sp="aaaaaaaa-0000-4000-8000-0000000000c1"):
    props = [("AppRole.Value", perm), ("ServicePrincipal.ObjectID", sp), ("ServicePrincipal.DisplayName", "Contoso CRM")]
    return audit(i, "Add app role assignment to service principal", minutes,
                 [{"id": "aaaaaaaa-0000-4000-8000-000000000008", "type": "ServicePrincipal",
                   "displayName": "Microsoft Graph",
                   "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}],
                 category="ApplicationManagement")


def ca_change(i, minutes, name="Require MFA"):
    return audit(i, "Update conditional access policy", minutes,
                 [{"type": "Policy", "id": f"pol-{name}", "displayName": name, "modifiedProperties": []}],
                 category="Policy")


def signin(i, minutes, upn, ip, code=50126, country="BR"):
    return {"id": f"s{i}", "createdDateTime": (NOW - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z"),
            "userId": f"u-{upn.split('@')[0]}", "userPrincipalName": upn, "ipAddress": ip,
            "status": {"errorCode": code}, "location": {"countryOrRegion": country, "city": "Somewhere"},
            "clientAppUsed": "Browser", "isInteractive": True, "appDisplayName": "Office 365"}


def guessing(upn, start, first_ip, minutes, n=8):
    """n wrong passwords for ``upn``, each from another address (a password attack from rotating addresses)."""
    return [signin(f"{upn}-{start}-{k}", minutes + k * 5, upn, f"203.0.113.{first_ip + k}") for k in range(n)]


class FakeGraph:
    """Graph as both plug-ins ask it: the sign-in and audit logs - only what the filter's times let through -, the
    role-assignable group Tier0 Admins holding Global Administrator for the whole tenant."""

    def __init__(self):
        self.audits, self.signins = [], []

    @staticmethod
    def within(rows, flt, field):
        bounds = re.findall(field + r" (ge|gt|le|lt) (\S+?Z)", flt)
        return [r for r in rows if all({"ge": r[field][:19] >= v[:19], "gt": r[field][:19] > v[:19],
                                        "le": r[field][:19] <= v[:19], "lt": r[field][:19] < v[:19]}[op]
                                       for op, v in bounds)]

    def get_pages(self, path, params=None, max_pages=None):
        flt = (params or {}).get("$filter", "")
        if "auditLogs/signIns" in path:
            rows = self.within(self.signins, flt, "createdDateTime")
            if "'interactiveUser'" in flt and rows:
                yield rows
        elif "directoryAudits" in path and "category eq" in flt:
            rows = self.within(self.audits, flt, "activityDateTime")
            if rows:
                yield rows

    def get_all(self, path, params=None, max_pages=None):
        if path == "/v1.0/groups":
            yield {"id": ROLE_GROUP, "displayName": "Tier0 Admins"}
        elif path.endswith("/roleDefinitions"):
            yield {"id": GA_ID, "displayName": "Global Administrator", "templateId": GA_ID}
        elif path.endswith("/roleAssignments"):
            yield {"principalId": ROLE_GROUP, "roleDefinitionId": GA_ID, "directoryScopeId": "/"}
        elif not path.endswith("/roleEligibilitySchedules"):
            for page in self.get_pages(path, params, max_pages):
                yield from page

    def get(self, path, params=None):
        if "conditionalAccess/policies" in path:
            return {"value": []}
        if "authorizationPolicy" in path:
            return {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": []}}
        if path.startswith("/v1.0/groups/"):
            return {"displayName": "Tier0 Admins"}
        return {"value": []}


GRAPH = FakeGraph()
POPPED = []


def start():
    """RADAR as it starts (App, demo: no update check, no window), with Graph stood in for."""
    from radar.app import App

    app = App(demo=True)
    app.cfg.set("general", "setup_done", value=True)
    app.shown = []
    app.reminders = SimpleNamespace(show=lambda attention=False: app.shown.append(attention), visible=False,
                                    refresh=lambda: None)
    app.ui_call = lambda fn, *a: fn(*a)
    app.tray = None
    app.plugins._graph_factory = lambda: GRAPH
    deliver = app.deliver

    def counted(plugin_id, findings):
        popped = deliver(plugin_id, findings)
        POPPED.extend(a.key for a in popped)
        return popped
    app.deliver = counted
    return app


def close(app):
    app.stop_event.set()
    app.store.close()


def scan(app, plugin_id, audits=None, signins=None):
    """One scan as the scheduler runs it: what it announced (popped up)."""
    if audits is not None:
        GRAPH.audits = list(audits)
    if signins is not None:
        GRAPH.signins = list(signins)
    del POPPED[:]
    ok = app.run_plugin(plugin_id)
    return {"ok": ok, "popped": sorted(POPPED), "error": app.last_error}


def alerts(app):
    out = {}
    for r in app.store.query("SELECT * FROM alerts ORDER BY id"):
        out[r["key"]] = {"status": r["status"], "severity": r["severity"], "score": r["score"], "title": r["title"],
                         "rule": r["rule_id"], "seen": r["seen_at"], "snooze": r["snooze_until"],
                         "fields": json.loads(r["fields"] or "{}"), "rows": len(json.loads(r["evidence"] or "[]"))}
    return out


def statuses(app):
    return {k: [v["status"], v["severity"], v["score"]] for k, v in alerts(app).items()}


def kv(app, ns):
    return {r["key"]: r["value"] for r in app.store.query("SELECT key, value FROM kv WHERE namespace=?", (ns,))}


def by_key(app, key):
    return next(a for a in app.alerts.recent(5000) if a.key == key)


def syn(key, score, who=(ANNA,), title=None, **kw):
    """A finding of the sign-in plug-in made up for the store: for merges of every kind."""
    from radar.plugin_api import Finding, Severity
    sev = (Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25
           else Severity.INFO)
    return Finding(key=key, rule_id="brute_force", severity=sev, score=score, title=title or f"Example alert {key}",
                   occurred_at=NOW - timedelta(hours=5), fields={"Accounts": ", ".join(who)}, subjects=list(who),
                   factors=[(score, f"rated {score}")], **kw)


def done(**out):
    print(json.dumps({**out, "log": LOG}, default=str))


# ---- the entries of the whole scenario: the release before read the first ones, the steps after the update the rest
A1 = [given(1, 50), given(2, 49, name="Add member to role outside of PIM (permanent)"), pim_setting(3, 45),
      group_member(4, 40), deleted(5, 35, "x1@contoso.com"), deleted(6, 34, "x2@contoso.com"),
      deleted(7, 33, "x3@contoso.com")]
A2 = A1 + [given(8, 30, to="temp.admin@contoso.com")]
A3 = A2 + [revoke(9, 25, ANNA)]
BASE = [signin(f"ok-{u}-{k}", 6000 + k * 60, f"{u}@contoso.com", "198.51.100.10", code=0, country="CA")
        for u in ("anna", "bob", "carol", "dave", "erin", "frank") for k in range(5)]
S1 = BASE + guessing(ANNA, 1, 1, 600)
S2 = S1 + guessing(BOB, 2, 20, 400) + guessing("carol@contoso.com", 3, 40, 200)
S3 = S2 + guessing("dave@contoso.com", 4, 60, 150)
NEW_A = A3 + [given(20, 10, to="evil@contoso.com"),
              given(21, 9, to="evil@contoso.com", name="Add member to role outside of PIM (permanent)"),
              pim_setting(22, 8, "Setting changes in this session: Multi-factor authentication on activation disabled."),
              group_member(23, 7, member="mallory@contoso.com"),
              deleted(24, 6, "x4@contoso.com"), deleted(25, 5, "x5@contoso.com")]
NEW_S = S3 + guessing("erin@contoso.com", 5, 80, 30)
MORE_A = NEW_A + [pim_setting(30, 4, "Setting changes in this session: Approval requirement disabled. Maximum "
                                      "activation duration updated."), given(31, 3, to="intruder@contoso.com")]
MORE_S = NEW_S + guessing("frank@contoso.com", 6, 100, 20)
'''

# the release before: a data folder as a user leaves it - tuned settings, alerts in every status, merges of every kind
BUILD = '''
from radar.plugin_api import PluginState
app = start()
s = app.cfg
s.set("general", "notify_min_severity", value="low")
s.set("plugins", "signin_threats", "settings", "judge_per_scan", value="50000")         # a number as text
s.set("plugins", "signin_threats", "settings", "behind_warn_hours", value=0)            # 0 = never
s.set("plugins", "signin_threats", "settings", "rule_timeout_seconds", value=0)         # 0 = no limit
s.set("plugins", "signin_threats", "settings", "download_seconds_per_scan", value="0")  # 0 = no limit, as text
s.set("plugins", "signin_threats", "settings", "download_streams", value=2.5)           # a fraction, whole number meant
s.set("plugins", "signin_threats", "settings", "non_interactive_max_catchup_hours", value=-1)   # a negative number
s.set("plugins", "signin_threats", "settings", "slow_spray", value={"min_accounts": 0, "network_min_accounts": "30"})
s.set("plugins", "directory_audit", "settings", "overlap_minutes", value="30")
s.set("plugins", "directory_audit", "settings", "mass_deletion", value={"users": 5, "groups": 0, "applications": "5"})
scan(app, "directory_audit", A1)
ra = next(k for k in alerts(app) if k.startswith("diraudit|role_assignment"))
app.alerts.dismiss([by_key(app, ra).id])
app.alerts.snooze([by_key(app, "privgroup|a4").id], 7 * 24 * 60)
scan(app, "directory_audit", A2)                             # it comes back for another assignment ("Came back for")
app.alerts.dismiss([by_key(app, ra).id])
scan(app, "signin_threats", signins=S1)
scan(app, "signin_threats", signins=S2)                      # a campaign: anna's alert is merged into it
scan(app, "signin_threats", signins=S3)                      # ... and its title changes
scan(app, "directory_audit", A3)                             # a response on record
app.deliver("signin_threats", [syn("syn-m1", 50)])
app.deliver("signin_threats", [syn("syn-hd", 60, supersedes=["syn-m1"])])
app.alerts.dismiss([by_key(app, "syn-hd").id])               # merged into a dismissed one
app.deliver("signin_threats", [syn("syn-m2", 50, who=(BOB,))])
app.deliver("signin_threats", [syn("syn-hq", 60, who=(BOB,), supersedes=["syn-m2"])])
app.quiet_alert(by_key(app, "syn-hq"), BOB, 30)              # into one switched off
app.deliver("signin_threats", [syn("syn-m3", 50, who=("carol@contoso.com",))])
app.deliver("signin_threats", [syn("syn-hl", 10, who=("carol@contoso.com",), supersedes=["syn-m3"])])   # below the level
app.deliver("signin_threats", [syn("syn-m4", 50, who=("dave@contoso.com",))])
app.deliver("signin_threats", [syn("syn-ht", 60, who=("dave@contoso.com",), title="Campaign on 1 account",
                                   supersedes=["syn-m4"])])
app.deliver("signin_threats", [syn("syn-ht", 60, who=("dave@contoso.com",), title="Campaign on 2 accounts")])
app.deliver("signin_threats", [syn("syn-low", 15, who=("erin@contoso.com",))])
entries = s.get("general", "quiet_reminders", default=[])    # a switch-off entry without a start date (by hand)
entries.append({"rule": "new_country", "subject": "erin@contoso.com", "until": (NOW + timedelta(days=60)).isoformat(),
                "severity": 3})
s.set("general", "quiet_reminders", value=entries)
PluginState(app.store, "directory_audit").set("audit_backlog", [[ago(2000), ago(1900)]])
app.settle_after_update()                                    # (done once by the release before at its own update)
done(alerts=alerts(app), version=radar.__version__)
close(app)
'''

# the steps after the update (sys.argv[1]: "one" - one start for all of them - or "restart" before each)
STEPS = '''
import time
mode = sys.argv[1]
out = {}
began = time.time()
app = start()
out["start_seconds"] = time.time() - began
out["P0"] = alerts(app)
out["P0_log"] = list(LOG)


def step(name, fn):
    global app
    if mode == "restart":
        close(app)
        app = start()
    before = len(LOG)
    out[name] = {"r": fn(), "after": statuses(app), "log": LOG[before:], "full": alerts(app)}


step("settle", lambda: {"changed": app.settle_after_update(), "shown": list(app.shown)})
step("audit_again", lambda: scan(app, "directory_audit", A3))
step("signins_again", lambda: scan(app, "signin_threats", signins=S3))
step("audit_new", lambda: scan(app, "directory_audit", NEW_A))
step("signins_new", lambda: scan(app, "signin_threats", signins=NEW_S))
step("audit_same", lambda: scan(app, "directory_audit", NEW_A))
step("signins_same", lambda: scan(app, "signin_threats", signins=NEW_S))
out["version"] = radar.__version__
done(**out)
close(app)
'''


@pytest.fixture(scope="module")
def versions(tmp_path_factory):
    """Runs a script with the code of the release before or this version's on a data folder (``home``) - in a process
    of its own, with
    RADAR_HOME set to that folder; returns the script's last printed line, read as JSON."""
    root = tmp_path_factory.mktemp("radar-upgrade")
    try:
        tar = subprocess.run(["git", "archive", RELEASE, "src"], cwd=REPO, capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(tar)).extractall(root / EARLIER, filter="data")
    except (OSError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        pytest.skip(f"the code of the release before could not be read from git: {exc}")
    (root / "harness").mkdir()
    (root / "harness" / "upgrade_harness.py").write_text(HARNESS, encoding="utf-8")
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()   # (the same entries in every process)

    def run(version: str, home: Path, script: str, *args: str):
        src = root / EARLIER / "src" if version == EARLIER else REPO / "src"
        env = {**os.environ, "RADAR_HOME": str(home), "PYTHONPATH": str(src), "H_NOW": now}
        prelude = (f"import sys\nsys.path.insert(0, {str(root / 'harness')!r})\nfrom upgrade_harness import *\n"
                   f"assert radar.__version__ == {version!r}, radar.__version__\n")
        ran = subprocess.run([sys.executable, "-c", prelude + textwrap.dedent(script), *args], env=env,
                             capture_output=True, text=True, timeout=300, cwd=str(root))
        assert ran.returncode == 0, ran.stderr[-4000:]
        return json.loads(ran.stdout.strip().splitlines()[-1])

    def folder(name: str, like: Path | None = None) -> Path:
        path = root / name
        if like is not None:
            shutil.copytree(like, path)
        else:
            path.mkdir()
        return path

    return SimpleNamespace(run=run, folder=folder)


@pytest.fixture(scope="module")
def left_by_the_release_before(versions):
    home = versions.folder(f"left-by-{EARLIER}")
    built = versions.run(EARLIER, home, BUILD)
    return home, built


# ============================================== an alert decided about before the update, and the first scan after it
DECIDED = '''
app = start()
scan(app, "directory_audit", [ENTRY()])
key = next(k for k in alerts(app) if k.startswith(PREFIX))
if sys.argv[1] == "dismiss":
    app.alerts.dismiss([by_key(app, key).id])
else:
    app.alerts.snooze([by_key(app, key).id], 7 * 24 * 60)
done(key=key, alerts=statuses(app))
close(app)
'''
FIRST_SCAN = '''
app = start()
r = scan(app, "directory_audit", [ENTRY()])        # the first scan re-reads the half hour before its bookmark
done(popped=r["popped"], alerts=statuses(app))
close(app)
'''
GROUP = 'ENTRY, PREFIX = (lambda: group_member(4, 12)), "privgroup|"\n'
SETTING = 'ENTRY, PREFIX = (lambda: pim_setting(3, 12)), "diraudit|role_assignment|"\n'


def decided_then_updated(versions, name: str, entry: str, how: str):
    """The release before raises an alert for one audit entry, the user dismisses (snoozes) it; the first scan after
    the update reads the entry again - as Graph gives it, within the scan's overlap. What the release before and this
    version each do then."""
    home = versions.folder(f"decided-{name}-{how}")
    before = versions.run(EARLIER, home, entry + DECIDED, how)
    stayed = versions.run(EARLIER, versions.folder(f"{home.name}-{EARLIER}", home), entry + FIRST_SCAN)
    updated = versions.run(NOW_VERSION, versions.folder(f"{home.name}-{NOW_VERSION}", home), entry + FIRST_SCAN)
    return before, stayed, updated


@pytest.mark.parametrize("how", ["dismiss", "snooze"])
def test_a_group_membership_alert_decided_before_the_update_is_not_announced_again_by_the_first_scan(versions, how):
    # the release before: "Member added to a group that can hold admin roles" (60, Medium) - dismissed or snoozed. The
    # first scan of this version reads the same entry again (the overlap: in a quiet tenant the last entry is read by
    # every scan); rated with the group's roles (Global Administrator: +25 -> 85, High) it would come back - a burst of
    # what was handled before the update, on no new entry. It is rated as the release before rated it: nothing comes
    # back, as the release before itself announces nothing for it.
    before, stayed, updated = decided_then_updated(versions, "group", GROUP, how)
    key = before["key"]
    assert before["alerts"][key][:3] != [] and stayed["popped"] == []                   # (the release before: nothing)
    assert updated["popped"] == [], f"announced again after the update: {updated['popped']} {updated['alerts'][key]}"
    assert updated["alerts"][key][0] == before["alerts"][key][0]


CONSENT = 'ENTRY, PREFIX = (lambda: app_grant(4, 12)), "consent|"\n'
DAY_ALERT = 'ENTRY, PREFIX = (lambda: ca_change(4, 12)), "diraudit|conditional_access|"\n'


@pytest.mark.parametrize("name, entry", [("consent", CONSENT), ("day", DAY_ALERT)], ids=["consent week", "day alert"])
def test_a_consent_week_or_a_day_alert_decided_before_the_update_is_not_announced_again(versions, name, entry):
    # (this version remembers what a consent week and an admin's day said - consent_weeks, watch_days -
    # which the release before did not keep. The first scan after the update reads the entry again with no such memory:
    # it starts it from what it reads, tells the alert as the release before told it and announces nothing, without a
    # warning)
    before, stayed, updated = decided_then_updated(versions, name, entry, "dismiss")
    key = before["key"]
    assert stayed["popped"] == []
    assert updated["popped"] == [], f"announced again after the update: {updated['popped']}"
    assert updated["alerts"][key][0] == before["alerts"][key][0]
    assert updated["log"] == [], updated["log"]


def test_a_pim_settings_change_seen_before_the_update_is_not_announced_again_as_a_new_alert(versions):
    # the release before reports "Update role setting in PIM" as a role assignment (diraudit|role_assignment|admin|
    # day); the user dismisses it. This version reads the same entry again in its first scan: filed under the new check
    # (diraudit|role_settings|admin|day) it would be a key the store has never seen - a new High alert for a change the
    # user has already dismissed. It stays in the alert it was told in. (The release before reading it again: nothing.)
    before, stayed, updated = decided_then_updated(versions, "setting", SETTING, "dismiss")
    assert stayed["popped"] == []
    assert updated["popped"] == [], f"announced again after the update: {updated['popped']}"


# ========================================================================= the whole update, step by step, both versions
@pytest.fixture(scope="module")
def stepped(versions, left_by_the_release_before):
    home, built = left_by_the_release_before
    return {(version, mode): versions.run(version, versions.folder(f"steps-{version}-{mode}", home), STEPS, mode)
            for version, mode in ((EARLIER, "one"), (NOW_VERSION, "one"), (NOW_VERSION, "restart"))}, built


HIDDEN = ("_Merged into (key)", "_Came out of (key)")


def test_the_first_start_changes_no_status_announces_nothing_and_keeps_every_field_shown(stepped):
    runs, built = stepped
    after = runs[(NOW_VERSION, "one")]
    assert after["P0_log"] == [] and after["start_seconds"] < 30
    for stage in (after["P0"], after["settle"]["full"]):
        for key, was in built["alerts"].items():
            now = stage[key]
            assert [now[x] for x in ("status", "severity", "score", "title", "seen", "snooze", "rows")] == \
                   [was[x] for x in ("status", "severity", "score", "title", "seen", "snooze", "rows")], key
            assert {k: v for k, v in now["fields"].items() if k not in HIDDEN} == was["fields"], key
    assert after["settle"]["r"]["shown"] == [] and after["settle"]["log"] == []


def test_restarts_between_the_steps_end_the_same(stepped):
    runs, _built = stepped
    one, restarted = runs[(NOW_VERSION, "one")], runs[(NOW_VERSION, "restart")]
    for step in ("settle", "audit_again", "signins_again", "audit_new", "signins_new", "audit_same", "signins_same"):
        assert one[step]["r"] == restarted[step]["r"], step
        assert one[step]["after"] == restarted[step]["after"], step


def test_genuinely_new_entries_are_announced_as_the_release_before_announces_them(stepped):
    # a role assignment pair, a PIM change of the rules, a member added to a role-assignable group, the rest of a mass
    # deletion the release before had counted three of, a password attack going on: the same alerts pop up (the PIM
    # change of the rules goes into the alert of that day's role assignments, which the release before had filed a
    # change of PIM settings under - see the test above)
    local = datetime.now().astimezone()
    if (local - timedelta(minutes=75)).date() != local.date():
        # the entries lie up to 50 minutes back: just after midnight the day's role alert is yesterday's, and a
        # PIM change of today is rightly an alert of its own day - another case than this one
        pytest.skip("the entries lie on two days (local midnight less than 75 minutes ago)")
    runs, _built = stepped
    earlier, now = runs[(EARLIER, "one")], runs[(NOW_VERSION, "one")]
    assert now["audit_new"]["r"]["popped"] == earlier["audit_new"]["r"]["popped"]
    assert now["signins_new"]["r"]["popped"] == earlier["signins_new"]["r"]["popped"]
    assert now["audit_same"]["r"]["popped"] == now["signins_same"]["r"]["popped"] == []
    deletion = next(v for k, v in now["audit_same"]["full"].items() if k.startswith("diraudit|mass_deletion"))
    assert "5 users" in deletion["title"] and deletion["rows"] == 5                     # one alert for the whole day
    warnings = [line for step in ("audit_new", "signins_new", "audit_same", "signins_same") for line in now[step]["log"]]
    assert warnings == []                                                               # (said once, at the first scan)


# ================================================================================================ the keys, rule by rule
KEYS = '''
names = [("Add member to role", "RoleManagement"), ("Add eligible member to role in PIM completed (permanent)", "RoleManagement"),
         ("Add member to role in PIM requested (timebound)", "RoleManagement"), ("Add scoped member to role", "RoleManagement"),
         ("Add member to role outside of PIM (permanent)", "RoleManagement"), ("Add eligible member to role", "RoleManagement"),
         ("Update role setting in PIM", "RoleManagement"),
         ("Update application - Certificates and secrets management ", "ApplicationManagement"),
         ("Add service principal credentials", "ApplicationManagement"), ("Delete conditional access policy", "Policy"),
         ("Update conditional access policy", "Policy"), ("Set domain authentication", "DirectoryManagement"),
         ("Reset password (by admin)", "UserManagement"), ("Read BitLocker key", "KeyManagement"),
         ("Add owner to application", "ApplicationManagement"),
         ("User has elevated their access to User Access Administrator for their Azure Resources",
          "AzureRBACRoleManagementElevateAccess"),
         ("Add named location", "Policy"), ("Update authentication methods policy", "Policy"),
         ("Update security defaults", "Policy"), ("Invite external user", "UserManagement"), ("Register device", "Device"),
         ("Disable account", "UserManagement"), ("Enable account", "UserManagement"), ("Reset user password", "UserManagement"),
         ("Update StsRefreshTokenValidFrom Timestamp", "UserManagement"), ("Add member to group", "GroupManagement")]
batch = [audit(100 + i, n, 40 - i, [role("Global Administrator") if cat != "GroupManagement" else
                                    {"type": "Group", "id": ROLE_GROUP, "displayName": "Tier0 Admins"},
                                    user(f"target{i}@contoso.com")], category=cat, who=f"actor{i}@contoso.com",
               resultReason="Setting changes in this session: Approval requirement disabled.")
         for i, (n, cat) in enumerate(names)]
batch += [deleted(200 + k, 10 - k, f"gone{k}@contoso.com") for k in range(5)]
app = start()
app.cfg.set("general", "notify_min_severity", value="info")
scan(app, "directory_audit", batch)
done(keys={k: v["rule"] for k, v in alerts(app).items()})
close(app)
'''


def test_every_rule_keys_an_entry_as_the_release_before_did_but_a_pim_role_setting_change(versions):
    earlier = versions.run(EARLIER, versions.folder(f"keys-{EARLIER}"), KEYS)["keys"]
    now = versions.run(NOW_VERSION, versions.folder(f"keys-{NOW_VERSION}"), KEYS)["keys"]
    moved = {k: earlier[k] for k in set(earlier) - set(now)}, {k: now[k] for k in set(now) - set(earlier)}
    assert len(earlier) > 20
    assert moved == ({"diraudit|role_assignment|actor6@contoso.com|" + k.rsplit("|", 1)[1]: "role_assignment"
                      for k in now if k.startswith("diraudit|role_settings|")},
                     {k: "role_settings" for k in now if k.startswith("diraudit|role_settings|")})


# ====================================================== going back to the release before, and forward to this version again
AGAIN = '''
app = start()
out = {"settle": app.settle_after_update()}
out["audit"] = scan(app, "directory_audit", MORE_A)
out["signins"] = scan(app, "signin_threats", signins=MORE_S)
out["alerts"] = statuses(app)
done(**out)
close(app)
'''


def test_going_back_to_the_release_before_and_forward_again_scans_without_an_error(versions, left_by_the_release_before):
    home, _built = left_by_the_release_before
    updated = versions.folder("updated", home)
    versions.run(NOW_VERSION, updated, STEPS, "one")
    back = versions.run(EARLIER, updated, AGAIN)
    assert back["audit"]["ok"] and back["signins"]["ok"] and not back["log"], back
    forward = versions.run(NOW_VERSION, updated, AGAIN)
    assert forward["audit"]["ok"] and forward["signins"]["ok"], forward
    assert forward["audit"]["popped"] == [] and forward["signins"]["popped"] == []
    assert all(v[0] == back["alerts"][k][0] for k, v in forward["alerts"].items() if k in back["alerts"])


# ========================================================================================= an interrupted first start
INTERRUPTED = '''
import radar.store as store_mod
where = sys.argv[1]
real_kv_set, real_execute = store_mod.Store.kv_set, store_mod.Store.execute


class Kill(BaseException):
    pass


def kv_set(self, ns, key, value):
    if key == where:
        raise Kill(key)
    return real_kv_set(self, ns, key, value)


def execute(self, sql, params=()):
    if where == "first merged alert" and sql.startswith("UPDATE alerts SET fields"):
        raise Kill(sql)
    return real_execute(self, sql, params)


store_mod.Store.kv_set, store_mod.Store.execute = kv_set, execute
try:
    start()
    killed = False
except Kill:
    killed = True
store_mod.Store.kv_set, store_mod.Store.execute = real_kv_set, real_execute
app = start()
app.settle_after_update()
done(killed=killed, alerts=alerts(app),
     core={k: v for k, v in kv(app, "core").items() if k not in ("switched_off_updated", "switched_off_seen")})
close(app)
'''


@pytest.mark.parametrize("where", ["first merged alert", "hidden_at_update", "switched_off_updated", "merged_hosts_known"])
def test_a_first_start_stopped_inside_its_one_time_step_leaves_nothing_half_done(versions, left_by_the_release_before,
                                                                                 where):
    home, _built = left_by_the_release_before
    clean = versions.run(NOW_VERSION, versions.folder(f"clean-{where}", home), INTERRUPTED, "none")
    stopped = versions.run(NOW_VERSION, versions.folder(f"stopped-{where}", home), INTERRUPTED, where)
    assert stopped["killed"] and not clean["killed"]
    assert stopped["alerts"] == clean["alerts"] and stopped["core"] == clean["core"]


# ============================================ what the audit check of the release before kept, at the first scan after
#: a scenario that has the audit check write every key it keeps - run by either version (AT: the same time in both)
EVERY_KEY = r'''
import json
import re
from datetime import datetime, timedelta

from radar.graph import Page
from radar.plugin_api import PluginContext, PluginState
from radar.plugins.directory_audit import DirectoryAuditPlugin

AT = datetime.fromisoformat(AT_TEXT)
ADMIN = "admin@contoso.com"
ROLE_GROUP = "aaaaaaaa-0000-4000-8000-000000000001"
EXCLUDED = "aaaaaaaa-0000-4000-8000-000000000003"
NESTED = "aaaaaaaa-0000-4000-8000-000000000004"
GRAPH_SP = "aaaaaaaa-0000-4000-8000-000000000008"
CONSENT_SP = "aaaaaaaa-0000-4000-8000-0000000000c1"
PIM_SP = "aaaaaaaa-0000-4000-8000-0000000000d1"
ASSIST_SP = "00000000-0000-4000-8000-000000000006"
SUPPORT_TENANT = "b4c546a4-7dac-46a6-a7dd-ed822a11efd3"     # (Microsoft's support tenant, as the check knows it)
PARTNER = "ba3b31d8-0000-4000-8000-0000000000aa"
GA = "62e90394-69f5-4237-9190-012177145e10"
MS_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"          # (Microsoft's own tenant, as the check knows it)


def ago(minutes):
    return (AT - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def user(upn):
    return {"type": "User", "id": f"id-{upn.split('@')[0]}", "userPrincipalName": upn, "modifiedProperties": []}


def entry(i, activity, minutes, targets=(), category="RoleManagement", who=ADMIN, app=None, **kw):
    by = {"app": app} if app else {"user": {"userPrincipalName": who, "id": f"id-{who.split('@')[0]}",
                                            "ipAddress": "198.51.100.10"}}
    return {"id": f"a{i}", "activityDateTime": ago(minutes), "activityDisplayName": activity, "category": category,
            "result": "success", "initiatedBy": by, "correlationId": f"c{i}", "targetResources": list(targets), **kw}


def role_target():
    return {"type": "Role", "id": GA, "displayName": "Global Administrator",
            "modifiedProperties": [{"displayName": "Role.DisplayName", "newValue": '"Global Administrator"'},
                                   {"displayName": "Role.TemplateId", "newValue": f'"{GA}"'}]}


def consent(i, minutes):
    perms = (f"[] => [[Id: abc, ClientId: {CONSENT_SP}, PrincipalId: , ResourceId: {GRAPH_SP}, ConsentType: "
             f"AllPrincipals, Scope: Mail.Read Files.Read.All, CreatedDateTime: , LastModifiedDateTime ]]; ")
    props = [("ConsentContext.IsAdminConsent", True), ("ConsentContext.IsAppOnly", False),
             ("ConsentContext.OnBehalfOfAll", True), ("ConsentAction.Permissions", perms)]
    return entry(i, "Consent to application", minutes, [{"id": CONSENT_SP, "type": "ServicePrincipal", "displayName": None,
                 "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}],
                 category="ApplicationManagement")


MFA_TRUST = '{"IsMfaAccepted":true,"IsCompliantDeviceAccepted":false,"IsHybridAzureADJoinedDeviceAccepted":false}'
ENTRIES = [
    *[entry(10 + k, "Delete user", 40 - k, [user(f"gone{k}@contoso.com")], category="UserManagement") for k in range(6)],
    entry(20, "Add a partner to cross-tenant access setting", 39, [{"type": "Policy", "displayName": "CrossTenantAccessPolicy",
          "modifiedProperties": [{"displayName": "tenantId", "newValue": f'"{SUPPORT_TENANT}"'},
                                 {"displayName": "isServiceProvider", "newValue": "true"}]}],
          category="CrossTenantAccessSettings", additionalDetails=[{"key": "User-Agent", "value": "O365AdminPortal"}]),
    entry(21, "Add member to role", 38, [{"type": "Group", "id": "g1", "modifiedProperties": [
          {"displayName": "Role.DisplayName", "newValue": '"Microsoft 365 Support Engineer"'},
          {"displayName": "Role.TemplateId", "newValue": '"00cf5c54-4693-4f59-a0ac-ab79ef0a974d"'}]}],
          app={"displayName": "AssistAPI", "servicePrincipalId": ASSIST_SP},
          additionalDetails=[{"key": "Principal Tenant ID", "value": SUPPORT_TENANT}]),
    consent(22, 37),
    *[entry(30 + k, "Read BitLocker key", 36 - k, [{"type": "Device", "id": f"dev{k}", "displayName": f"PC{k}"}],
            who="helpdesk@contoso.com", category="KeyManagement") for k in range(3)],
    entry(40, "Update a partner cross-tenant access setting", 33,
          [{"id": "x", "displayName": "CrossTenantAccessPolicy", "type": "Policy",
            "modifiedProperties": [{"displayName": "inboundTrust", "oldValue": None, "newValue": MFA_TRUST}]}],
          category="CrossTenantAccessSettings"),
    entry(41, "Add member to group", 32, [{"type": "Group", "id": EXCLUDED, "displayName": "MFA exceptions"},
                                          user("eve@contoso.com")], category="GroupManagement"),
    entry(42, "Add member to group", 31, [{"type": "Group", "id": ROLE_GROUP, "displayName": "Tier0 Admins"},
                                          user("mallory@contoso.com")], category="GroupManagement"),
    entry(43, "Add member to role", 30, [role_target(), user("new.hire@contoso.com")],
          app={"displayName": "MS-PIM", "servicePrincipalId": PIM_SP}),
    entry(44, "Add member to role", 29, [role_target(), user("temp.admin@contoso.com")]),
    entry(45, "Update role setting in PIM", 28, [role_target()],
          resultReason="Setting changes in this session: Approval requirement disabled."),
    entry(46, "Disable account", 27, [user("anna@contoso.com")], category="UserManagement"),
    entry(47, "Enable account", 26, [user("anna@contoso.com")], category="UserManagement"),
]


def within(rows, flt):
    bounds = re.findall(r"activityDateTime (ge|gt|le|lt) (\S+?Z)", flt)
    return [r for r in rows if all({"ge": r["activityDateTime"][:19] >= v[:19], "gt": r["activityDateTime"][:19] > v[:19],
                                    "le": r["activityDateTime"][:19] <= v[:19], "lt": r["activityDateTime"][:19] < v[:19]}[op]
                                   for op, v in bounds)]


class Graph:
    """Graph as the audit check asks it; the first reading of the log cut after 8 entries when ``cut`` (a backlog)."""

    def __init__(self, cut=False):
        self.cut, self.calls = cut, 0

    def get_pages(self, path, params=None, max_pages=None):
        flt = (params or {}).get("$filter", "")
        if "directoryAudits" in path and "category eq" in flt:
            rows = sorted(within(ENTRIES, flt), key=lambda r: r["activityDateTime"], reverse=True)
            self.calls += 1
            cut = self.cut and self.calls == 1 and "activityDateTime le" not in flt and len(rows) > 8
            page = Page(rows[:8] if cut else rows)
            page.cut = cut
            yield page
        else:
            yield Page(list(self.get_all(path, params, max_pages)))

    def get_all(self, path, params=None, max_pages=None):
        flt = (params or {}).get("$filter", "")
        if path == "/v1.0/groups":
            yield {"id": ROLE_GROUP, "displayName": "Tier0 Admins"}
        elif path.endswith("/roleDefinitions"):
            yield {"id": GA, "displayName": "Global Administrator", "templateId": GA}
        elif path.endswith("/roleAssignments"):
            yield {"principalId": ROLE_GROUP, "roleDefinitionId": GA, "directoryScopeId": "/"}
        elif "/transitiveMembers" in path:
            if EXCLUDED in path:
                yield {"id": NESTED, "displayName": "Contractors", "@odata.type": "#microsoft.graph.group"}
        elif "directoryAudits" in path:
            if "category eq" in flt:
                for page in self.get_pages(path, params, max_pages):
                    yield from page
            else:
                yield from within(ENTRIES, flt) if "activityDisplayName eq" not in flt else [
                    e for e in ENTRIES if e["activityDisplayName"] in flt]

    def get(self, path, params=None):
        if path == "/v1.0/identity/conditionalAccess/policies":
            return {"value": [{"id": "p1", "displayName": "MFA for all", "state": "enabled",
                               "conditions": {"users": {"includeUsers": ["All"], "excludeGroups": [EXCLUDED]}},
                               "grantControls": {"builtInControls": ["mfa"]}}]}
        if path.startswith("/v1.0/groups/"):
            return {"displayName": {EXCLUDED: "MFA exceptions", ROLE_GROUP: "Tier0 Admins"}.get(path.rsplit("/", 1)[-1],
                                                                                                 "a group")}
        if "authorizationPolicy" in path:
            return {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": ["ManagePermissionGrantsForSelf.x"]}}
        if path == "/v1.0/servicePrincipals":
            return {"value": [{"id": ASSIST_SP}]}
        if path == f"/v1.0/servicePrincipals/{PIM_SP}":
            return {"appOwnerOrganizationId": MS_TENANT, "servicePrincipalType": "Application"}
        if path == f"/v1.0/servicePrincipals/{CONSENT_SP}":
            return {"displayName": "Contoso CRM"}
        if path == "/v1.0/policies/crossTenantAccessPolicy/partners":
            return {"value": [{"tenantId": PARTNER, "inboundTrust": {"isMfaAccepted": True, "isCompliantDeviceAccepted": False,
                                                                     "isHybridAzureADJoinedDeviceAccepted": False}}]}
        if "findTenantInformationByTenantId" in path:
            return {"displayName": "Northwind Traders", "defaultDomainName": "northwind.example.com"}
        return {"value": []}


def audit_ctx(store, graph, folder, log):
    return PluginContext(plugin_id="directory_audit", graph=graph,
                         settings={**DirectoryAuditPlugin.default_settings, "max_pages": 1},
                         enabled_rules=frozenset(r.id for r in DirectoryAuditPlugin.rules if r.default_enabled),
                         state=PluginState(store, "directory_audit"), data_dir=folder, log=log)


def kept(store):
    return {r["key"]: json.loads(r["value"]) for r in store.query("SELECT key, value FROM kv WHERE namespace=?",
                                                                    ("plugin:directory_audit",))}
'''
#: the release before: two scans of the entries, a third whose first reading of the log is cut (it leaves a backlog)
SCANS_BEFORE = '''
import logging
from pathlib import Path
store = Store(sys.argv[1])
folder = Path(sys.argv[1]).parent / "directory_audit"
folder.mkdir(exist_ok=True)
for cut in (False, False, True):
    DirectoryAuditPlugin().run(audit_ctx(store, Graph(cut), folder, logging.getLogger("radar-earlier")))
print(json.dumps(kept(store)))
'''
#: what the audit check keeps that the release before did not
NEW_KEYS = {"told_line", "group_told", "role_group_news", "role_groups_failed", "role_groups_seen", "consent_weeks",
            "watch_days"}


def test_what_the_audit_check_of_the_release_before_kept_is_read_as_it_is_and_its_first_scan_warns_of_nothing(
        earlier_version, tmp_path):
    """The release before's audit check keeps every key it has (a deletion count, a support case, the Assist API's
    id, consent, BitLocker reads, a partner tenant's name, the exclusion groups and those inside them, an application's
    owner, a role group, the one-time look backs, a backlog): this version reads all of it as it is - nothing written
    back, nothing let go, no warning -, and its first scan on it warns of nothing and lets nothing go."""
    import logging

    from radar.plugins import directory_audit as da
    from radar.plugins.directory_audit import DirectoryAuditPlugin
    from radar.store import Store

    db = tmp_path / "radar.db"
    scenario = EVERY_KEY.replace("AT_TEXT", repr(datetime.now(timezone.utc).replace(microsecond=0).isoformat()))
    left = earlier_version(scenario + SCANS_BEFORE, db)
    assert set(da.STATE_SHAPES) - NEW_KEYS <= set(left), set(da.STATE_SHAPES) - NEW_KEYS - set(left)
    assert {"role_groups", "enables_backfilled", "resets_backfilled"} <= set(left) and left["audit_backlog"]
    names: dict = {}
    exec(scenario, names)  # noqa: S102  (the same scenario, in this version)
    said = []

    class Said(logging.Handler):
        def emit(self, record):
            if record.levelno >= logging.WARNING:
                said.append(f"{record.name}: {record.getMessage()}")

    catch = Said()
    logging.getLogger().addHandler(catch)
    try:
        store = Store(db)
        ctx = names["audit_ctx"](store, names["Graph"](), tmp_path / "directory_audit", logging.getLogger("radar-now"))
        da._clean_state(ctx)
        assert names["kept"](store) == left and said == []
        DirectoryAuditPlugin().run(ctx)
        after = names["kept"](store)
    finally:
        logging.getLogger().removeHandler(catch)
    assert said == []
    assert set(left) <= set(after)
    for key in ("app_owners", "assist_sp", "ca_exclusion_groups", "consent_granted", "sp_names", "tenant_names",
                "user_consent", "enables_backfilled", "resets_backfilled"):     # (read only by this scan)
        assert after[key] == left[key], key
