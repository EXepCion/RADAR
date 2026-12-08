"""An application is its id, not its name.

Two applications - two service principals - can carry the same display name: the organisation's own add-in and an
attacker's multi-tenant app made to look like it. What an alert says about "the application" holds for the one it is
about, never for another of that name:

- "repeated ... same application as before", and the earlier alert a reminder row stands for, only for the same one
- "Don't remind again" for an application keeps quiet that application, not every application of its name
- the "Open in Entra" links open the application the alert is about - and when only a name is known and several
  applications carry it, they say so instead of opening the first one Graph lists

Alerts stored before applications were told apart by their id carry no id: for them the careful answer holds (not
"the same application", a link that says there are several). An entry "Don't remind again" made by name is held to
the application by its id when the directory holds exactly one of that name; when it holds several, the entry keeps
none of them quiet (which one was meant is not known); when the directory cannot be asked, it works by name as before.

Made-up data only (contoso.com, documentation addresses, made-up GUIDs)."""
import sqlite3
import types
from datetime import datetime, timedelta, timezone

from radar import quiet as quiet_rules
from radar.alerts import ACTIVE, MUTED, AlertCenter
from radar.app import App
from radar.config import ConfigManager
from radar.graph import GraphError
from radar.linkify import Entity
from radar.plugin_api import Finding, Severity
from radar.plugins.directory_audit import consent_findings, parse_consent
from radar.plugins.signin_threats.apps import AppSignIn, AppStore, app_findings
from radar.resolver import Resolver
from radar.store import Store
from radar.ui import story
from radar.ui.details import quick_links
from test_main_window import app  # noqa: F401  (a real App on an empty data folder)
from test_ui import root  # noqa: F401

ALICE, BOB, CAROL = "alice@contoso.com", "bob@contoso.com", "carol@contoso.com"
GRAPH_SP = "00000000-0000-4000-8000-000000000008"
LEGIT_SP = "11111111-2222-4333-8444-555555555555"   # the organisation's own "Mail Helper"
EVIL_SP = "99999999-8888-4777-8666-555555555555"    # another service principal, another publisher, the same name


# ------------------------------------------------------------------ consents, as the audit log has them
def _consent(i, actor, sp, day, scopes="Mail.Read", app="Mail Helper"):
    perms = (f"[] => [[Id: abc{i}, ClientId: {sp}, PrincipalId: u{i}, ResourceId: {GRAPH_SP}, ConsentType: Principal, "
             f"Scope: {scopes}, CreatedDateTime: , LastModifiedDateTime ]]; ")
    props = [("ConsentContext.IsAdminConsent", False), ("ConsentContext.IsAppOnly", False),
             ("ConsentContext.OnBehalfOfAll", False), ("ConsentAction.Permissions", perms)]
    return {"id": f"x{i}", "activityDateTime": f"{day}T09:{i:02d}:00Z", "activityDisplayName": "Consent to application",
            "category": "ApplicationManagement", "result": "success",
            "initiatedBy": {"user": {"userPrincipalName": actor}}, "correlationId": f"c{i}",
            "targetResources": [{"id": sp, "type": "ServicePrincipal", "displayName": app,
                                 "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}]}


def consented(granted, i, actor, sp, day, scopes="Mail.Read"):
    """The finding of one user's consent (a reminder of its own: Low, the illicit consent grant pattern)."""
    out = consent_findings([parse_consent(_consent(i, actor, sp, day, scopes))], [], True, granted)
    assert len(out) == 1 and not out[0].signal and out[0].severity == Severity.LOW, out
    return out


def at(day):
    return datetime.fromisoformat(day).replace(hour=10, tzinfo=timezone.utc)


def row_of(rows, who):
    """The reminder row led by the alert about ``who`` - it has one of its own unless another row stands for it."""
    found = [r for r in rows if who in r.lead.title]
    assert found, f"{who}'s alert has no row of its own: {[(r.lead.title, [m.title for m in r.members]) for r in rows]}"
    return found[0]


# ------------------------------------------------------------------ n26: "same application as before"
def test_another_application_of_the_same_name_is_not_the_same_application(tmp_path):
    center = AlertCenter(Store(tmp_path / "radar.db"))
    granted: dict = {}
    center.ingest("directory_audit", consented(granted, 1, ALICE, LEGIT_SP, "2026-11-03"), now=at("2026-11-03"))
    # the same application again, consented by another user: repeated, the same application, one decision
    center.ingest("directory_audit", consented(granted, 2, CAROL, LEGIT_SP, "2026-11-12", "Mail.Read Files.Read"),
                  now=at("2026-11-12"))
    carol = row_of(story.rows(center), CAROL)
    assert any("same application as before" in n for n in carol.notes), carol.notes
    assert len(carol.members) == 2, [m.title for m in carol.members]

    # an attacker's application that only carries the name: not "the same application", and a decision on it is a
    # decision on it alone (a Dismiss does not take the organisation's own app's consents along)
    center.ingest("directory_audit", consented(granted, 3, BOB, EVIL_SP, "2026-11-20"), now=at("2026-11-20"))
    bob = row_of(story.rows(center), BOB)
    assert not any("same application" in n for n in bob.notes), bob.notes
    assert [m.title for m in bob.members] == [bob.lead.title], [m.title for m in bob.members]


def _stored_before(key, actor, day):
    """A consent alert as RADAR stored it before applications carried their id: the application by its name only."""
    return Finding(key=key, rule_id="consent_grant", severity=Severity.LOW, score=40,
                   factors=[(25, "Delegated access to user data: Mail.Read"), (-5, "Granted for a single user only"),
                            (20, "User consent to mail/file access (illicit consent grant pattern)")],
                   subjects=sorted({actor, "app:mail helper"}), title=f"Permissions granted to Mail Helper by {actor}",
                   summary=f"{actor} granted Mail Helper delegated permissions (Mail.Read).", occurred_at=at(day),
                   fields={"Initiated by": actor, "App": "Mail Helper", "Application permissions": "-",
                           "Delegated permissions": "Mail.Read", "For": "one user"})


def test_alerts_stored_without_an_id_are_never_the_same_application(tmp_path):
    center = AlertCenter(Store(tmp_path / "radar.db"))
    for key, actor, day in (("consent|Mail Helper|2026-W45", ALICE, "2026-11-03"),
                            ("consent|Mail Helper|2026-W46", BOB, "2026-11-12"),
                            ("consent|Mail Helper|2026-W47", ALICE, "2026-11-20")):
        center.ingest("directory_audit", [_stored_before(key, actor, day)], now=at(day))
    rows = story.rows(center)
    # which application each one was is not known: bob's is not alice's, by name alone
    bob = row_of(rows, BOB)
    assert [m.title for m in bob.members] == [bob.lead.title], [m.title for m in bob.members]
    assert not any("same application" in n for n in bob.notes), bob.notes
    # alice's second consent is repeated (her account), but not "the same application" - that is not known
    alice = next(r for r in rows if ALICE in r.lead.title and r.lead.key.endswith("W47"))
    assert any(n.startswith("repeated: 2nd time") for n in alice.notes), alice.notes
    assert not any("same application" in n for n in alice.notes), alice.notes


# ------------------------------------------------------------------ n31: "Don't remind again" for an application
def test_dont_remind_again_for_an_application_spares_another_application_of_that_name(tmp_path):
    store = Store(tmp_path / "radar.db")
    center = AlertCenter(store)
    cfg = ConfigManager(tmp_path / "config.json")
    granted: dict = {}
    popped = center.ingest("directory_audit", consented(granted, 1, ALICE, LEGIT_SP, "2026-11-03"), now=at("2026-11-03"),
                           quiet=quiet_rules.active(cfg, at("2026-11-03")))
    alert, = popped
    choice = next(c for c in quiet_rules.choices(alert) if c.startswith("app:"))
    assert quiet_rules.label(choice) == "the application mail helper"          # (what the menu and Settings show)
    quiet_rules.add(cfg, alert, choice, 365, at("2026-11-03"))

    # the same application, consented again by somebody else: switched off, as the user asked
    again = consented(granted, 2, CAROL, LEGIT_SP, "2026-11-10", "Mail.Read Files.Read")
    assert center.ingest("directory_audit", again, now=at("2026-11-10"), quiet=quiet_rules.active(cfg, at("2026-11-10"))) == []
    assert store.query_one("SELECT status FROM alerts WHERE key=?", (again[0].key,))["status"] == MUTED

    # another service principal that only carries the name: comes up
    other = consented(granted, 3, BOB, EVIL_SP, "2026-11-17")
    popped = center.ingest("directory_audit", other, now=at("2026-11-17"), quiet=quiet_rules.active(cfg, at("2026-11-17")))
    row = store.query_one("SELECT status, fields FROM alerts WHERE key=?", (other[0].key,))
    assert [a.key for a in popped] == [other[0].key] and popped[0].status == ACTIVE, (row["status"], row["fields"])
    assert quiet_rules.NOTE_FIELD not in popped[0].fields


# ------------------------------------------------------------------ n31: an entry made by name before 1.0.15
class Directory:
    """Graph as far as the question "which applications are named Mail Helper?" asks it."""

    def __init__(self, *ids, fail=None):
        self.ids, self.fail, self.asked = ids, fail, []

    def get(self, path, params=None):
        self.asked.append((path, dict(params or {})))
        if self.fail is not None:
            raise self.fail
        if path == "/v1.0/servicePrincipals" and (params or {}).get("$filter") == "displayName eq 'Mail Helper'":
            return {"value": [{"id": i} for i in self.ids]}
        return {"value": []}

    def names_asked(self):
        return sum(1 for path, params in self.asked if "displayName" in params.get("$filter", ""))


def by_name(cfg, now):
    """What an earlier version wrote into the settings file when the organisation's own "Mail Helper" was switched
    off: the application by its name."""
    cfg.set(*quiet_rules.KEY, value=[{
        "rule": "consent_grant", "subject": "app:mail helper", "until": (now + timedelta(days=300)).isoformat(),
        "severity": int(Severity.LOW), "since": (now - timedelta(days=20)).isoformat(),
        "title": f"Permissions granted to Mail Helper by {CAROL}"}])


def deliver(center, cfg, findings, now, directory):
    """As App.deliver does it: an entry made by name asks the directory first, then the findings are stored."""
    quiet_rules.pin(cfg, findings, now, named=Resolver(lambda: directory).apps_named)
    return center.ingest("directory_audit", findings, now=now, quiet=quiet_rules.active(cfg, now))


def test_an_entry_made_by_name_is_held_to_the_one_application_of_that_name(app):  # noqa: F811
    app.reminders = types.SimpleNamespace(show=lambda *args, **kw: None, refresh=lambda *args, **kw: None,
                                          visible=False)
    directory = Directory(LEGIT_SP)                       # the directory holds one "Mail Helper": the one meant
    app._resolver = Resolver(lambda: directory)
    by_name(app.cfg, datetime.now(timezone.utc))
    granted: dict = {}
    # still switched off: the routine app is not back on screen after the update
    assert app.deliver("directory_audit", consented(granted, 1, ALICE, LEGIT_SP, "2026-11-03")) == []
    entry, = app.quiet_entries()
    assert (entry.ids, entry.shared) == ((LEGIT_SP,), False) and directory.names_asked() == 1
    assert quiet_rules.label(entry.subject) == "the application mail helper"     # (Settings shows it as before)
    # another application of that name comes up; the one it was made for stays switched off
    other = consented(granted, 2, BOB, EVIL_SP, "2026-11-12")
    assert [a.key for a in app.deliver("directory_audit", other)] == [other[0].key]
    assert app.deliver("directory_audit", consented(granted, 3, CAROL, LEGIT_SP, "2026-11-20", "Mail.Read Files.Read")) == []
    assert directory.names_asked() == 1                   # (held to it: not asked again)


def test_an_entry_made_by_a_name_several_applications_carry_keeps_none_of_them_quiet(tmp_path):
    center = AlertCenter(Store(tmp_path / "radar.db"))
    cfg = ConfigManager(tmp_path / "config.json")
    directory = Directory(LEGIT_SP, EVIL_SP)              # the look-alike is in the directory too
    by_name(cfg, at("2026-11-03"))
    granted: dict = {}
    # the look-alike's consent comes first after the update: which one the entry was made for is not known - it
    # keeps neither quiet and is held to neither
    evil = consented(granted, 1, BOB, EVIL_SP, "2026-11-03")
    assert [a.key for a in deliver(center, cfg, evil, at("2026-11-03"), directory)] == [evil[0].key]
    entry, = quiet_rules.load(cfg)
    assert (entry.ids, entry.shared, entry.subject) == ((), True, "app:mail helper")   # (Settings: as it is, by name)
    # the organisation's own app comes up once as well ...
    legit = consented(granted, 2, ALICE, LEGIT_SP, "2026-11-10")
    popped = deliver(center, cfg, legit, at("2026-11-10"), directory)
    assert [a.key for a in popped] == [legit[0].key]
    # ... what names no application's id it still keeps quiet, by the name (it never covers more than it did)
    old = _stored_before("consent|Mail Helper|2026-W47", CAROL, "2026-11-17")
    assert deliver(center, cfg, [old], at("2026-11-17"), directory) == []
    # "Don't remind again" on the organisation's own app: from now on by its id
    quiet_rules.add(cfg, popped[0], "app:mail helper", 365, at("2026-11-10"))
    entry, = quiet_rules.load(cfg)
    assert (entry.ids, entry.shared) == ((LEGIT_SP,), False)
    again = consented(granted, 3, CAROL, LEGIT_SP, "2026-11-24", "Mail.Read Files.Read")
    assert deliver(center, cfg, again, at("2026-11-24"), directory) == []
    evil = consented(granted, 4, BOB, EVIL_SP, "2026-12-01", "Mail.Read Files.Read")
    assert [a.key for a in deliver(center, cfg, evil, at("2026-12-01"), directory)] == [evil[0].key]
    assert directory.names_asked() == 1


def _both():
    """A consent to the look-alike (earlier) and one to the organisation's own app (later), as the plugin makes them
    in one run: one finding per application name and week, oldest first."""
    return consent_findings([parse_consent(_consent(1, BOB, EVIL_SP, "2026-11-10")),
                             parse_consent(_consent(2, ALICE, LEGIT_SP, "2026-11-17"))], [], True, {})


def _statuses(tmp_path, name, directory_ids, batches):
    center = AlertCenter(Store(tmp_path / f"{name}.db"))
    cfg = ConfigManager(tmp_path / f"{name}.json")
    by_name(cfg, at("2026-11-10"))
    directory = Directory(*directory_ids)
    for i, batch in enumerate(batches):
        deliver(center, cfg, batch, at("2026-11-20") + timedelta(hours=i), directory)
    return ({r["key"]: r["status"] for r in center._store.query("SELECT key, status FROM alerts")},
            directory.names_asked())


def test_two_applications_of_one_name_in_one_delivery_are_judged_as_in_two(tmp_path):
    evil_key, legit_key = (f.key for f in _both())
    for ids, expected in (((LEGIT_SP, EVIL_SP), {evil_key: ACTIVE, legit_key: ACTIVE}),   # which one: not known
                          ((LEGIT_SP,), {evil_key: ACTIVE, legit_key: MUTED})):          # the one there is
        together, asked = _statuses(tmp_path, f"together{len(ids)}", ids, [_both()])
        apart, _asked = _statuses(tmp_path, f"apart{len(ids)}", ids, [_both()[:1], _both()[1:]])
        reversed_, _asked = _statuses(tmp_path, f"reversed{len(ids)}", ids, [_both()[1:], _both()[:1]])
        assert together == apart == reversed_ == expected, (ids, together, apart, reversed_)
        assert asked == 1                                 # one question per name and scan


def test_when_the_directory_cannot_be_asked_the_entry_keeps_working_by_name(tmp_path):
    center = AlertCenter(Store(tmp_path / "radar.db"))
    cfg = ConfigManager(tmp_path / "config.json")
    by_name(cfg, at("2026-11-03"))
    granted: dict = {}
    for i, (day, scopes, failure) in enumerate((
            ("2026-11-03", "Mail.Read", GraphError(403, "Authorization_RequestDenied", "denied")),   # no right
            ("2026-11-10", "Files.Read", ConnectionError("no connection")))):
        found = consented(granted, i + 1, BOB, EVIL_SP, day, scopes)
        assert deliver(center, cfg, found, at(day), Directory(LEGIT_SP, fail=failure)) == []   # by name, as before
        entry, = quiet_rules.load(cfg)
        assert (entry.ids, entry.shared) == ((), False)   # nothing decided: asked again with the next scan
    # the next scan can ask: the one application of that name is what the entry is held to
    legit = consented(granted, 5, ALICE, LEGIT_SP, "2026-11-17")
    assert deliver(center, cfg, legit, at("2026-11-17"), Directory(LEGIT_SP)) == []
    assert quiet_rules.load(cfg)[0].ids == (LEGIT_SP,)


# ------------------------------------------------------------------ n32: the links into Entra
T = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)
SP_PROD = "aaaaaaaa-1111-4111-8111-111111111111"    # the app whose secret is used from elsewhere
APP_PROD = "aaaaaaaa-2222-4222-8222-222222222222"
SP_OTHER = "bbbbbbbb-1111-4111-8111-111111111111"   # another app of the tenant with the same display name
APP_OTHER = "bbbbbbbb-2222-4222-8222-222222222222"
TWINS = [{"id": SP_OTHER, "appId": APP_OTHER, "displayName": "Contoso Sync"},   # (Graph defines no order)
         {"id": SP_PROD, "appId": APP_PROD, "displayName": "Contoso Sync"}]


class FakeGraph:
    """Graph as far as the resolver asks it: two service principals carry the name 'Contoso Sync'."""

    def __init__(self):
        self.asked = []

    def get(self, path, params=None):
        self.asked.append((path, dict(params or {})))
        flt = (params or {}).get("$filter", "")
        if path == "/v1.0/servicePrincipals":
            if flt == "displayName eq 'Contoso Sync'":
                return {"value": list(TWINS)}
            if flt.startswith("appId eq '"):
                return {"value": [sp for sp in TWINS if sp["appId"] == flt.split("'")[1]]}
            return {"value": []}
        if path.startswith("/v1.0/servicePrincipals/"):
            found = next((sp for sp in TWINS if sp["id"] == path.rsplit("/", 1)[1]), None)
            if found is None:
                raise GraphError(404, "Request_ResourceNotFound", "not found")
            return dict(found)
        if path == "/v1.0/applications":
            return {"value": [{"id": "reg"}]}   # both are registered in this tenant
        return {"value": []}


def _open(entity, action):
    """What a click on the link does (App._resolve_and_open, its background work run at once)."""
    opened, said = [], []
    graph = FakeGraph()
    fake = types.SimpleNamespace(resolver=Resolver(lambda: graph), ui_call=lambda fn, *a: fn(*a),
                                 _background=lambda fn, *a, name="": fn(*a), open_link=opened.append)
    App._resolve_and_open(fake, entity, action, lambda text, error=False: said.append(text))
    return opened, said


def _sign_in(i, hours, ip="198.51.100.5", country="DE"):
    return AppSignIn(id=f"{SP_PROD}-{i}-{hours}", created=T + timedelta(hours=hours), sp_id=SP_PROD, app_id=APP_PROD,
                     app="Contoso Sync", ip=ip, country=country, key_id="k1")


def test_the_links_of_an_app_alert_open_the_app_it_is_about():
    store = AppStore(sqlite3.connect(":memory:"))
    store.learn([_sign_in(i, -24 * 5 + i) for i in range(20)])
    out = app_findings(store, [_sign_in(99, 1, ip="203.0.113.50", country="BR")], T + timedelta(hours=1))
    finding, = out
    assert SP_PROD in finding.key
    links = {action: e for e, action, _text in quick_links(types.SimpleNamespace(fields=finding.fields))}
    opened, said = _open(links["app_credentials"], "app_credentials")
    assert opened and opened[0].endswith(f"/Credentials/appId/{APP_PROD}"), (opened, said)
    opened, said = _open(links["app"], "app")
    assert opened and f"/objectId/{SP_PROD}/" in opened[0], (opened, said)


def test_the_link_of_a_consent_alert_names_the_consented_service_principal():
    finding, = consented({}, 1, BOB, EVIL_SP, "2026-11-17")
    apps = [e for e, action, _text in quick_links(types.SimpleNamespace(fields=finding.fields)) if action == "app"]
    assert [(e.value, e.ref.lower()) for e in apps] == [("Mail Helper", EVIL_SP)], apps


def test_a_name_that_several_applications_carry_is_not_opened_at_random():
    # an alert stored before applications carried their id: only the name is known
    for action in ("app_credentials", "app"):
        opened, said = _open(Entity("app", "Contoso Sync"), action)
        assert opened == [], f"{action}: opened {opened} although two applications are named Contoso Sync"
        assert "more than one" in said[-1].lower() and "Contoso Sync" in said[-1], said
