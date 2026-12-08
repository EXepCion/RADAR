"""What a finding about a change in the directory saw: the address the audit log names (source "audit"), the one
session the account had from that address around then (source "matched"), the admin who did it to somebody else
(actor), and what the change added - a device, an application's credential (source "registered"). And the field
"Change made from" says where the change was made from: the audit entry's address when it names one, the nearest
sign-in only when it says so."""
import logging
from datetime import datetime, timedelta, timezone

from conftest import T0, make_signin
from radar.plugin_api import PluginContext, PluginState, Severity
from radar.plugins.directory_audit import DirectoryAuditPlugin
from radar.plugins.signin_threats import proofkeys, rules
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.models import ROLE_KIND, AccountChange
from radar.store import Store
from test_attacker_discounts import DAY, FRESH, HOME, LAPTOP, MYSIGNINS, USER, at_home, build, factor

ATTACKER = dict(ip="203.0.113.90", asn=64520, country="CA", city="Montreal", os="Linux", browser="Firefox 140.0")
HELPDESK = "Helpdesk.Admin@contoso.com"
STAFF = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="alice@contoso.com"),
                          "u9": AccountInfo(user_id="u9", upn=HELPDESK.lower())})


def keys(f, kind, source=None):
    return {k.value: k for k in f.keys if k.kind == kind and (source is None or k.source == source)}


def change(minute=0, ip="", detail="User registered security info (Authenticator app)", kind="method_added", by=""):
    return AccountChange(id=f"chg-{minute}-{kind}", created=T0 + timedelta(minutes=minute), user_id="u1",
                         upn="alice@contoso.com", kind=kind, detail=detail, actor=by or "alice@contoso.com",
                         by_admin=bool(by), actor_ip=ip, app_id=MYSIGNINS)


def judged(history, *changes, minutes=60, accounts=None):
    history.add_changes(list(changes))
    rc = build(history, minutes=minutes, accounts=accounts)
    found = rules.mfa_change(rc)
    proofkeys.attach(rc, found)
    assert len(found) == 1
    return found[0]


# ------------------------------------------------------------------ mfa_change: the audit entry's address
def test_the_audit_entrys_address_and_the_one_session_from_it(history):
    at_home(history)
    there = make_signin(-10, **USER, **ATTACKER, app_id=MYSIGNINS, session_id="S-att", **FRESH)
    history.add([there])
    f = judged(history, change(0, ATTACKER["ip"]))
    address = keys(f, "address", "audit")[ATTACKER["ip"]]
    assert (address.own, address.at) == (False, T0)
    matched = keys(f, "session", "matched")["S-att"]
    assert (matched.own, matched.at) == (False, there.created)
    assert keys(f, "actor") == {}                                                # the user made it himself
    assert f.fields["Change made from"].startswith("Montreal, CA (203.0.113.90")


def test_several_sessions_from_that_address_give_no_matched_session(history):
    at_home(history)
    history.add([make_signin(-20, **USER, **ATTACKER, session_id="S-a"),
                 make_signin(-5, **USER, **ATTACKER, app_id=MYSIGNINS, session_id="S-b")])
    f = judged(history, change(0, ATTACKER["ip"]))
    assert keys(f, "session", "matched") == {}
    assert ATTACKER["ip"] in keys(f, "address", "audit")


def test_only_the_accounts_sessions_from_that_address_in_the_hour_before_count(history):
    at_home(history)
    history.add([make_signin(-90, **USER, **ATTACKER, session_id="S-early"),             # before the hour
                 make_signin(-10, user_id="u2", upn="bob@contoso.com", **ATTACKER, session_id="S-bob"),
                 make_signin(-8, **USER, **ATTACKER, session_id="S-mine"),
                 make_signin(10, **USER, **ATTACKER, session_id="S-late")])                # after the 5 minutes
    f = judged(history, change(0, ATTACKER["ip"]))
    assert set(keys(f, "session", "matched")) == {"S-mine"}


def test_the_persons_own_address_is_own_and_so_is_its_session(history):
    at_home(history)
    history.add([make_signin(-3, **USER, **HOME, **LAPTOP, app_id=MYSIGNINS, session_id="S-home")])
    f = judged(history, change(0, HOME["ip"]))
    assert keys(f, "address", "audit")[HOME["ip"]].own is True
    assert keys(f, "session", "matched")["S-home"].own is True


def test_an_admins_change_names_the_admin_and_the_admins_session(history):
    at_home(history)
    history.add([make_signin(-10, user_id="u9", upn=HELPDESK.lower(), ip="203.0.113.91", asn=64521, session_id="S-adm")])
    f = judged(history, change(0, "203.0.113.91", "Admin registered security info", "admin_method_added", by=HELPDESK),
               accounts=STAFF)
    actor = keys(f, "actor")[HELPDESK.lower()]
    assert (actor.own, actor.source, actor.at) == (False, "audit", T0)
    assert keys(f, "address", "audit")["203.0.113.91"].own is False
    assert keys(f, "session", "matched")["S-adm"].own is False
    assert "Change made from" not in f.fields                                    # (an admin's change: not the user's place)


def test_an_admin_at_the_admins_own_desk(history):
    at_home(history)
    desk = dict(user_id="u9", upn=HELPDESK.lower(), ip="198.51.100.40", asn=64522)
    history.add([make_signin(-DAY * d, **desk) for d in range(1, 6)] + [make_signin(-10, **desk, session_id="S-desk")])
    f = judged(history, change(0, "198.51.100.40", "Admin registered security info", "admin_method_added", by=HELPDESK),
               accounts=STAFF)
    assert keys(f, "address", "audit")["198.51.100.40"].own is True              # where the admin always works
    assert keys(f, "session", "matched")["S-desk"].own is True
    assert HELPDESK.lower() in keys(f, "actor")


def test_the_gateway_address_entra_names_for_an_ipv6_client_is_own(history):
    v6 = {**HOME, **LAPTOP, "ip": "2001:db8:a::10"}
    history.add([make_signin(-DAY * d, **USER, **v6) for d in range(1, 11)])
    history.add([make_signin(-5, **USER, **{**v6, "ip": "2001:db8:a::4d2"}, app_id=MYSIGNINS, session_id="S-v6")])
    f = judged(history, change(0, "192.0.2.250"))                                # one of Microsoft's own addresses
    assert keys(f, "address", "audit")["192.0.2.250"].own is True
    assert keys(f, "session", "matched") == {}


# ------------------------------------------------------------------ mfa_change: "Change made from"
def test_the_change_is_judged_by_the_address_the_audit_log_names(history):
    # the old way judged the change by the account's nearest sign-in - here the laptop at home refreshing its tokens
    # a minute before - although the audit log names the address the change was made from
    at_home(history)
    history.add([make_signin(-20, **USER, **ATTACKER, **FRESH),
                 make_signin(-1, **USER, **HOME, **LAPTOP, interactive=False)])
    f = judged(history, change(0, ATTACKER["ip"]))
    assert f.fields["Change made from"].startswith("Montreal, CA (203.0.113.90")
    assert factor(f, "Change made from", "203.0.113.90")[0] > 0
    assert not factor(f, "Change made from", HOME["ip"])


def test_an_address_without_a_sign_in_from_it_is_named_with_the_nearest_sign_in(history):
    at_home(history)
    history.add([make_signin(-1, **USER, **HOME, **LAPTOP, app_id=MYSIGNINS)])
    f = judged(history, change(0, "203.0.113.93"))
    made = f.fields["Change made from"]
    assert made.startswith("203.0.113.93 (by the audit log); nearest sign-in: Toronto, CA (198.51.100.10"), made
    assert factor(f, "Change made from 203.0.113.93 (by the audit log); nearest sign-in")


def test_without_an_address_in_the_audit_log_the_field_says_it_is_the_nearest_sign_in(history):
    at_home(history)
    history.add([make_signin(-1, **USER, **HOME, **LAPTOP, app_id=MYSIGNINS)])
    f = judged(history, change(0))
    assert f.fields["Change made from"].startswith("nearest sign-in: Toronto, CA (198.51.100.10")
    assert keys(f, "address", "audit") == {}


def test_an_address_and_no_sign_in_at_all(history):
    at_home(history)
    f = judged(history, change(0, "203.0.113.94"))
    assert f.fields["Change made from"] == "203.0.113.94 (by the audit log)"
    assert keys(f, "address", "audit")["203.0.113.94"].own is False


def test_a_role_activation_carries_the_address_the_audit_log_names(history):
    at_home(history)
    history.add([make_signin(55, **USER, ip="203.0.113.80", asn=64500, country="CA", city="Toronto", session_id="S-pim",
                             **FRESH)])
    history.add_changes([AccountChange(id="pim-60", created=T0 + timedelta(minutes=60), user_id="u1",
                                       upn="alice@contoso.com", kind=ROLE_KIND, detail="Global Administrator",
                                       actor="alice@contoso.com", actor_ip="203.0.113.80")])
    rc = build(history, minutes=180)
    found = [f for f in rules.role_activation(rc)]
    proofkeys.attach(rc, found)
    f = found[0]
    assert keys(f, "address", "audit")["203.0.113.80"].own is False
    assert keys(f, "session", "matched")["S-pim"].own is False


# ------------------------------------------------------------------ the directory audit watch
DEVICE = "8a1b2c3d-0000-4000-8000-00000000d001"
KEY_A = "9b2c3d4e-0000-4000-8000-00000000c00a"
KEY_B = "9b2c3d4e-0000-4000-8000-00000000c00b"
WHEN = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)


def stamp(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def entry(i, activity, who="alice@contoso.com", uid="u1", ip="", targets=(), details=(), category="RoleManagement",
          at=None, app=False):
    by = {"app": {"displayName": who, "servicePrincipalId": "sp-1"}} if app else \
        {"user": {"id": uid, "userPrincipalName": who, **({"ipAddress": ip} if ip else {})}}
    return {"id": f"e{i}", "activityDateTime": stamp(at or WHEN + timedelta(minutes=i)), "activityDisplayName": activity,
            "category": category, "result": "success", "correlationId": f"c{i}", "initiatedBy": by,
            "targetResources": list(targets), "additionalDetails": list(details)}


def user(upn, uid):
    return {"type": "User", "id": uid, "userPrincipalName": upn, "modifiedProperties": []}


def role(name):
    return {"type": "Role", "id": f"role-{name}", "displayName": name,
            "modifiedProperties": [{"displayName": "Role.DisplayName", "newValue": f'"{name}"'}]}


def application(old, new):
    return {"type": "Application", "id": "app-obj-1", "displayName": "Payroll Sync",
            "modifiedProperties": [{"displayName": "KeyDescription", "oldValue": old, "newValue": new}]}


def described(*key_ids, kind="Password"):
    return "[" + ",".join(f'"[KeyIdentifier={k},KeyType={kind},KeyUsage=Verify,DisplayName=secret]"'
                          for k in key_ids) + "]"


class Graph:
    def __init__(self, batch):
        self.batch = list(batch)

    def get_all(self, path, params=None, max_pages=None):
        if "category eq" in (params or {}).get("$filter", ""):
            yield from self.batch

    def get(self, path, params=None):
        raise RuntimeError(path)


def watch(tmp_path, *entries, signins=(), hostile=()):
    """One scan of the audit watch; ``signins``: the sign-in checks' history next to it."""
    folder = tmp_path / "directory_audit"
    folder.mkdir(parents=True, exist_ok=True)
    if signins or hostile:
        (tmp_path / "signin_threats").mkdir(exist_ok=True)
        h = SignInHistory(tmp_path / "signin_threats" / "signins.db")
        h.add(list(signins))
        h.add_indicators([Indicator("ip", ip, "session_theft", "a stolen session", 25, "u7", "bob@contoso.com",
                                    WHEN - timedelta(hours=1), WHEN + timedelta(days=7)) for ip in hostile])
        h.close()
    plugin = DirectoryAuditPlugin()
    ctx = PluginContext(plugin_id="directory_audit", graph=Graph(entries),
                        settings={**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False},
                        enabled_rules=frozenset(r.id for r in plugin.rules if r.default_enabled),
                        state=PluginState(Store(":memory:"), "directory_audit"), data_dir=folder,
                        log=logging.getLogger("test"))
    return plugin.run(ctx)


def one(findings, rule_id):
    found = [f for f in findings if f.rule_id == rule_id]
    assert len(found) == 1, [f.key for f in findings]
    return found[0]


def test_a_device_registration_is_a_registered_device_key_with_the_address_it_was_made_from(tmp_path):
    reg = entry(1, "Register device", ip="203.0.113.140", category="Device",
                targets=[{"type": "Device", "id": "obj-1", "displayName": "DESKTOP-NEW"}],
                details=[{"key": "Device Id", "value": DEVICE}])
    f = one(watch(tmp_path, reg), "device_registration")
    device = keys(f, "device", "registered")[DEVICE]
    assert (device.own, device.at) == (False, f.occurred_at)
    address = keys(f, "address", "audit")["203.0.113.140"]
    assert (address.own, address.at) == (False, f.occurred_at)
    assert keys(f, "actor") == {}                                                # (his own device, for himself)


def test_a_role_given_to_somebody_else_names_the_admin(tmp_path):
    given = entry(2, "Add member to role", who="admin@contoso.com", uid="u5", ip="203.0.113.141",
                  targets=[role("Global Administrator"), user("bob@contoso.com", "u2")])
    f = one(watch(tmp_path, given), "role_assignment")
    actor = keys(f, "actor")["admin@contoso.com"]
    assert (actor.own, actor.source, actor.at) == (False, "audit", f.occurred_at)
    assert keys(f, "address", "audit")["203.0.113.141"].own is False


def test_a_role_given_to_oneself_names_no_actor(tmp_path):
    own = entry(3, "Add member to role", who="admin@contoso.com", uid="u5", ip="203.0.113.142",
                targets=[role("Global Administrator"), user("admin@contoso.com", "u5")])
    f = one(watch(tmp_path, own), "role_assignment")
    assert keys(f, "actor") == {} and "203.0.113.142" in keys(f, "address", "audit")


def test_an_app_does_not_become_an_actor(tmp_path):
    by_app = entry(4, "Add member to role", who="Provisioning Bot", app=True,
                   targets=[role("Global Administrator"), user("bob@contoso.com", "u2")])
    f = one(watch(tmp_path, by_app), "role_assignment")
    assert keys(f, "actor") == {} and keys(f, "address") == {}


def test_a_secret_added_to_an_application_is_a_registered_credential(tmp_path):
    added = entry(5, "Update application – Certificates and secrets management ", ip="203.0.113.143",
                  category="ApplicationManagement", targets=[application(described(KEY_A), described(KEY_A, KEY_B))])
    f = one(watch(tmp_path, added), "app_credentials")
    assert set(keys(f, "credential", "registered")) == {KEY_B}                  # only the one that was added
    assert keys(f, "credential")[KEY_B].own is False
    assert "alice@contoso.com" in keys(f, "actor")                               # (done to an application)


def test_credentials_added_to_a_service_principal(tmp_path):
    added = entry(6, "Add service principal credentials", ip="203.0.113.144", category="ApplicationManagement",
                  targets=[{**application(None, described(KEY_A, kind="AsymmetricX509Cert")), "type": "ServicePrincipal"}])
    f = one(watch(tmp_path, added), "app_credentials")
    assert set(keys(f, "credential", "registered")) == {KEY_A}


def test_no_credential_key_without_a_reliable_key_id(tmp_path):
    vague = entry(7, "Update application – Certificates and secrets management ", category="ApplicationManagement",
                  targets=[application("[]", '["[KeyIdentifier=key-9,KeyType=Password]"]')])
    unknown_before = entry(8, "Update application – Certificates and secrets management ",
                           category="ApplicationManagement",
                           targets=[application(None, described(KEY_A))])            # (what was there before: not said)
    f = one(watch(tmp_path, vague, unknown_before), "app_credentials")
    assert keys(f, "credential") == {}


def test_an_address_three_accounts_regularly_sign_in_from_is_own(tmp_path):
    office = [make_signin(0, created=WHEN - timedelta(days=5, minutes=i), user_id=f"u{20 + i}",
                          upn=f"user{20 + i}@contoso.com", ip="198.51.100.150") for i in range(3)]
    given = entry(9, "Add member to role", who="admin@contoso.com", uid="u5", ip="198.51.100.150",
                  targets=[role("Global Administrator"), user("bob@contoso.com", "u2")])
    f = one(watch(tmp_path, given, signins=office), "role_assignment")
    assert keys(f, "address", "audit")["198.51.100.150"].own is True


def test_the_actors_own_address_is_own(tmp_path):
    desk = [make_signin(0, created=WHEN - timedelta(days=d), user_id="u5", upn="admin@contoso.com", ip="198.51.100.151")
            for d in range(1, 6)]
    given = entry(10, "Add member to role", who="admin@contoso.com", uid="u5", ip="198.51.100.152",
                  targets=[role("Global Administrator"), user("bob@contoso.com", "u2")])
    f = one(watch(tmp_path, given, signins=desk), "role_assignment")
    assert keys(f, "address", "audit")["198.51.100.152"].own is True             # (its /24)


def test_a_known_attacker_address_of_the_actor_is_an_attacker_key(tmp_path):
    given = entry(11, "Add member to role", who="admin@contoso.com", uid="u5", ip="203.0.113.145",
                  targets=[role("Global Administrator"), user("bob@contoso.com", "u2")])
    f = one(watch(tmp_path, given, hostile=["203.0.113.145"]), "role_assignment")
    assert f.fields["Known attacker address"].startswith("203.0.113.145")
    attacker = keys(f, "attacker")["203.0.113.145"]
    assert (attacker.own, attacker.source, attacker.at) == (False, "audit", f.occurred_at)


def test_responses_carry_no_keys(tmp_path):
    revoked = entry(12, "Update StsRefreshTokenValidFrom Timestamp", who="admin@contoso.com", uid="u5",
                    ip="203.0.113.146", category="UserManagement", targets=[user("bob@contoso.com", "u2")])
    f = one(watch(tmp_path, revoked), "session_revocations")
    assert f.signal == "sessions_revoked" and f.keys == []
    assert f.severity == Severity.INFO
