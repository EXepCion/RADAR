"""Directory audit watch: alerts on sensitive tenant changes (roles, app secrets, consent, CA, federation, guests).

In a typical tenant most audit events are provisioning/sync, role events are dominated by the
PIM activation lifecycle and app events by Microsoft-internal services. Those are filtered out; what remains
is scored (0-100) and grouped per actor, rule and day.
"""
from __future__ import annotations

from .. import linkify, timefmt
from pathlib import Path
import bisect
import fnmatch
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
import dataclasses
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from .. import entra
from ..graph import GraphError, page_cut
from ..plugin_api import Finding, OperationCancelled, Plugin, PluginContext, Rule, Severity, StagedState
from .signin_threats.models import graph_time, parse_time
from .. import account_events
from .signin_threats import netintel
from .signin_threats.scoring import severity_for
from .signin_threats.setting import as_before

# audit activities that give an account a new password WITHOUT needing the old one (see _password_signal).
# "Change user password" is also what Entra logs when people change their OWN password - which needs nothing but the
# current one: it counts only when somebody else made it (an admin, the sync account bringing an on-premises change).
PASSWORD_RESET_ACTIVITIES = {
    "reset password (self-service)": "self-service reset",
    "reset password (by admin)": "reset by an admin",
    "reset user password": "reset",
    "change user password": "changed",
}
OWN_CHANGE_ACTIVITIES = {"change user password"}


def _own_change(audit: dict) -> bool:
    """A password the account changed itself (whoever knows the password can do that: no response to anything)."""
    return (audit.get("activityDisplayName") or "").strip().lower() in OWN_CHANGE_ACTIVITIES and _self_assigned(audit)


AUDIT_URL = "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/Audit"
CATEGORIES = ("RoleManagement", "ApplicationManagement", "UserManagement", "Policy", "PolicyManagement",
              "DirectoryManagement", "GroupManagement", "CrossTenantAccessSettings", "KeyManagement", "Device",
              "AzureRBACRoleManagementElevateAccess", "ResourceManagement",
              "DelegatedAdminServiceProviderConstraints")

# ---- Microsoft 365 support cases (learn.microsoft.com/microsoft-365/admin/support-diagnostic-information-collection)
# Opening a case in the admin center adds the Microsoft Support tenant as cross-tenant service provider (actor: the
# admin); when an engineer works on it, Microsoft's Assist API adds support-tenant groups to the read-only
# "Microsoft 365 Support Engineer" role. Access ends when the case closes, at the latest 30 days after it was opened.
MS_SUPPORT_TENANT = "b4c546a4-7dac-46a6-a7dd-ed822a11efd3"
ASSIST_API_APP_ID = "2b8844d8-6c87-4fce-97a0-fbec9006e140"
SUPPORT_ENGINEER_ROLE = "00cf5c54-4693-4f59-a0ac-ab79ef0a974d"
SUPPORT_CASE_DAYS = 30
EXCLUSION_CACHE_HOURS = 6
BACKLOG_DAYS = 7  # audit entries a page limit left unread are read afterwards up to this far back
# how far before its bookmark - the newest entry read - a scan reads again (overlap_minutes): the audit log carries only
# when an entry happened, and Microsoft lists entries minutes to an hour after that - one listed later than this after a
# newer one was read is never read (up to 1.0.15: 30 - an existing settings file that still holds it gets this, once:
# config.MOVED_DEFAULTS)
OVERLAP_MINUTES = 90

# Microsoft-internal actors whose audit entries are consequences, not decisions (shell wildcards, lower case) - an
# entry counts as theirs only when the application behind it is Microsoft's (_system_actor): any name can be copied.
SYSTEM_INITIATORS = [
    "ms-pim", "azure ad pim", "aad app management", "azure ad application proxy",
    "microsoft azure ad internal - jit provisioning", "azure ad cloud sync", "microsoft approval management",
    "microsoft substrate management", "azure mfa strongauthenticationservice", "device registration service",
    "microsoft azure ad verified domain change*", "connectsyncprovisioning_*", "microsoft b2b admin worker",
    "azure credential configuration endpoint service", "intune *", "microsoft intune*",
]
PIM_LIFECYCLE = ("pim activation", "activation expired")
PIM_ACTORS = ["ms-pim", "azure ad pim"]  # PIM carrying out what it logged itself, with the admin who asked for it
# PIM for Groups: Entra words a group's membership or ownership like a role ("Add eligible member to role in PIM
# completed (permanent)", category GroupManagement, the access - "Member" or "Owner" - as the role, the group as a
# target; see learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities). "... to group in PIM
# ..." is matched as well. Activations ("... (PIM activation)") are not assignments and do not match.
_GROUP_PIM = re.compile(r"^add (eligible )?(member|owner) to (role|group) in pim (requested|completed) "
                        r"\((permanent|timebound)\)$")
WEEKLY_RULES = {"app_credentials", "admin_credential_reset", "sensitive_reads", "app_owner_change", "tenant_changes"}
# help-desk routine: a dismissed reminder of these is not brought back by more of the same (a bulk of key reads
# raises the score, and that brings it back)
ROUTINE_RULES = {"admin_credential_reset", "sensitive_reads"}

# ---- application consent: judged by WHAT is granted, not by who clicked "Accept" ----
CONSENT_ACTIVITIES = ("consent to application", "add delegated permission grant",
                      "add app role assignment to service principal")
# permissions that hand out control of the tenant (an app holding one can make itself/anyone an admin)
TIER0_PERMISSIONS = {
    "rolemanagement.readwrite.directory", "approleassignment.readwrite.all", "application.readwrite.all",
    "delegatedpermissiongrant.readwrite.all", "directory.readwrite.all", "domain.readwrite.all",
    "userauthenticationmethod.readwrite.all", "policy.readwrite.authenticationmethod",
    "policy.readwrite.conditionalaccess", "policy.readwrite.permissiongrant", "privilegedaccess.readwrite.azuread",
    "organization.readwrite.all", "group.readwrite.all", "groupmember.readwrite.all", "directory.accessasuser.all",
    "full_access_as_app", "exchange.manageasapp",
    # PIM itself: who is (eligible for) an admin role or a group that holds one
    "roleassignmentschedule.readwrite.directory", "roleeligibilityschedule.readwrite.directory",
    "privilegedassignmentschedule.readwrite.azureadgroup", "privilegedeligibilityschedule.readwrite.azureadgroup",
    "privilegedaccess.readwrite.azureadgroup",
}
# content of mailboxes, files, chats, calendars ... and security data
CONTENT_PERMISSION = re.compile(r"^(mail|mailboxsettings|files|sites|calendars|contacts|chat|channelmessage|notes|"
                                r"tasks|onlinemeeting\w*|callrecords|ediscovery|threathunting|securityevents|"
                                r"auditlog|ews)\.", re.I)
BASIC_SCOPES = {"openid", "profile", "email", "offline_access", "user.read", "user.readbasic.all"}
CONSENT_NAMES_PER_SCAN = 25  # application names of an earlier version's consent memory looked up per scan
USER_CONSENT_POLICY_PREFIX = "managepermissiongrantsforself"

TOP_ROLES = {"global administrator", "privileged role administrator", "privileged authentication administrator",
             "security administrator", "conditional access administrator", "hybrid identity administrator",
             "domain name administrator", "external identity provider administrator", "partner tier2 support"}

# rule id -> list of (lower-case activity substring, base score, reason)
WATCHLIST: dict[str, list[tuple[str, int, str]]] = {
    # what was given: how - directly or through PIM - and for how long is what the entry says (_given_how): "add
    # member to role" is also the beginning of PIM's names
    "role_assignment": [
        ("add eligible member to role", 45, "Made eligible for an admin role"),
        ("add scoped member to role", 55, "Assigned a scoped admin role"),
        ("add member to role", 55, "Assigned an admin role"),
    ],
    # a role's settings in PIM (who may activate it, for how long, with whose approval, who is told): rated by what
    # the entry says was done (score_audit: _setting_factors), not here
    "role_settings": [
        ("update role setting in pim", 0, ""),
    ],
    "app_credentials": [
        ("certificates and secrets management", 50, "Added/changed application secrets or certificates"),
        ("add service principal credentials", 55, "Added service principal credentials"),
    ],
    # consent_grant: scored by permission, see consent_findings()
    "conditional_access": [
        ("delete conditional access policy", 70, "Deleted a Conditional Access policy"),
        ("conditional access policy", 55, "Changed a Conditional Access policy"),
    ],
    "domain_federation": [
        ("set domain authentication", 80, "Changed domain authentication (federation)"),
        ("set federation settings on domain", 80, "Changed federation settings of a domain"),
    ],
    "admin_credential_reset": [
        ("reset password (by admin)", 30, "Admin reset a password"),
        ("admin registered security info", 35, "Admin registered MFA for a user"),
        ("admin deleted security info", 35, "Admin deleted MFA of a user"),
        ("admin updated security info", 35, "Admin changed MFA of a user"),
    ],
    # secrets that unlock devices: routine for the help desk, interesting in bulk or from an unusual reader
    "sensitive_reads": [
        ("read bitlocker key", 20, "Read a BitLocker recovery key (help-desk routine: logged; alert in bulk)"),
        ("recover device local administrator password", 25, "Read a device's local administrator password (LAPS)"),
    ],
    # an app owner can add secrets to the app and act with all its permissions
    "app_owner_change": [
        ("add owner to application", 40, "Added an owner to an application (owners can add secrets)"),
        ("add owner to service principal", 40, "Added an owner to an enterprise app (owners can add secrets)"),
    ],
    "elevate_access": [
        ("elevated their access", 80, "A Global Administrator elevated to User Access Administrator over ALL Azure "
                                      "subscriptions"),
    ],
    # the networks Conditional Access - and RADAR - take for the organisation's own
    "named_locations": [
        ("delete named location", 40, "Deleted a named location (policies that name it apply differently now)"),
        ("add named location", 45, "Added a named location"),
        ("update named location", 45, "Changed a named location"),
    ],
    # what counts as a sign-in method / as strong enough, for everybody
    "auth_methods_policy": [
        ("authentication methods policy", 50, "Changed which sign-in methods the tenant allows (authentication "
                                              "methods policy)"),
        ("authentication strength", 45, "Changed an authentication strength (what Conditional Access accepts as a "
                                        "strong sign-in)"),
        ("update security defaults", 60, "Changed the security defaults (the tenant's basic MFA protection)"),
    ],
}
TRUSTED_LOCATION_REASON = ("Marked as trusted: Conditional Access policies that leave out trusted locations no longer "
                           "apply to sign-ins from it, and they count as coming from the organisation's own network")

# ---- rare changes of the tenant itself: each is ordinary work once in a while, and a way to stay for an intruder ----
DOMAIN_ACTIVITIES = {
    "add unverified domain": (25, "Started adding a domain to the tenant"),
    "add verified domain": (35, "Added a verified domain (a domain can be federated: sign-ins for it are then decided "
                                "by whoever runs its identity provider)"),
    "verify domain": (35, "Verified a domain of the tenant (a domain can be federated: sign-ins for it are then decided "
                          "by whoever runs its identity provider)"),
    "promote sub domain to root domain": (35, "Made a sub-domain a domain of its own (it can then be federated "
                                              "separately)"),
}
CONNECTOR_ACTIVITIES = {
    "register connector": (35, "Registered a private network connector: a path from the internet to the network it "
                               "runs in"),
}
_ADDRESS = re.compile(r'"Address"\s*:\s*"([^"]+)"')
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")


def _reply_addresses(value) -> set[str]:
    return set(_ADDRESS.findall(str(value or "")))


def tenant_change_factors(audit: dict) -> list[tuple[int, str]] | None:
    """Score factors of a rare change of the tenant itself, or None when the entry is none: a domain added or
    verified, a private network connector registered, and on an application that exists already: a new reply
    address (where its sign-in tokens are sent) or public client flows switched on (sign-in with a password or a
    device code, without the application's secret)."""
    activity = (audit.get("activityDisplayName") or "").strip().lower()
    for table in (DOMAIN_ACTIVITIES, CONNECTOR_ACTIVITIES):
        if activity in table:
            return [table[activity]]
    if "authorization policy" in activity:
        if user_consent_enabled(audit):  # said by the consent watch, in its own words
            return None
        names = sorted({str(p.get("displayName")) for t in audit.get("targetResources") or []
                        for p in t.get("modifiedProperties") or []
                        if p.get("displayName") and not str(p.get("displayName")).startswith(_NOISE_PROPS)})
        return [(30, "Changed what every user may do without an admin (authorization policy: inviting guests, "
                     "registering applications, consenting to applications)"
                     + (": " + ", ".join(names[:5]) if names else ""))]
    if activity != "update application":  # ("Update service principal" repeats the same change)
        return None
    factors: list[tuple[int, str]] = []
    for t in audit.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            name = p.get("displayName")
            if name == "AppAddress":
                added = sorted(_reply_addresses(p.get("newValue")) - _reply_addresses(p.get("oldValue")))
                if not added:
                    continue
                factors.append((20, f"Added {'a reply address' if len(added) == 1 else 'reply addresses'} to an "
                                    "existing application - where its sign-in tokens are sent: "
                                    + ", ".join(added[:4]) + (" ..." if len(added) > 4 else "")))
                plain = [a for a in added if a.lower().startswith("http://")
                         and not a.lower().split("//", 1)[1].startswith(_LOCAL_HOSTS)]
                if plain:
                    factors.append((20, "Not encrypted (http://) to another machine: " + ", ".join(plain[:3])))
                if any("*" in a for a in added):
                    factors.append((20, "Wildcard address: any host that matches receives the tokens"))
            elif name == "PublicClient" and "true" in str(p.get("newValue") or "").lower() \
                    and "true" not in str(p.get("oldValue") or "").lower():
                factors.append((30, "Allowed public client flows for an existing application: sign-in with a password "
                                    "or a device code, without the application's secret"))
    return factors or None


# ---- outside organisations that can act as administrators here (partners, service providers) ----
# template ids of built-in roles: the same in every tenant
ROLE_TEMPLATES = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "729827e3-9c14-49f7-bb1b-9608f156bbb8": "Helpdesk Administrator",
    SUPPORT_ENGINEER_ROLE: "Microsoft 365 Support Engineer",
}
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def partner_access_factors(audit: dict) -> list[tuple[int, str]] | None:
    """Score factors when an outside organisation is given a way to act as administrator of this tenant, or None:
    a partner with delegated administration, or a service provider and the admin roles it may be given. Microsoft
    Support during a support case is not one (that is recorded with the case)."""
    activity = (audit.get("activityDisplayName") or "").strip().lower()
    if activity == "add partner to company":
        return [(70, "Gave a partner organisation delegated administration: its staff can act as administrators of "
                     "this tenant")]
    if (audit.get("category") or "").lower() != "delegatedadminserviceproviderconstraints":
        return None
    new: set[str] = set()
    tenant = ""
    for t in audit.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            name = (p.get("displayName") or "").lower()
            if name == "allowedroletemplateids":
                new |= ({g.lower() for g in _GUID.findall(str(p.get("newValue") or ""))}
                        - {g.lower() for g in _GUID.findall(str(p.get("oldValue") or ""))})
            elif name == "tenantid":
                tenant = "".join(_GUID.findall(str(p.get("newValue") or ""))[:1]).lower() or tenant
        if not tenant and _GUID.fullmatch(str(t.get("id") or "")):  # (the entry names the organisation as its target)
            tenant = str(t["id"]).lower()
    if not new or tenant == MS_SUPPORT_TENANT:
        return None
    roles = sorted(ROLE_TEMPLATES.get(r, r) for r in new)
    factors = [(50, f"An outside organisation ({tenant or 'tenant not named'}) can now be given admin roles in this "
                    f"tenant as a service provider: {', '.join(roles[:6])}" + (" ..." if len(roles) > 6 else ""))]
    top = [r for r in roles if r.lower() in TOP_ROLES]
    if top:
        factors.append((25, f"Highly privileged: {', '.join(top)}"))
    return factors


# ---- many objects deleted at once: a clean-up, or someone destroying what they can reach ----
# activity -> (kind, deleted for good)
DELETIONS = {
    "delete user": ("users", False), "delete external user": ("users", False), "hard delete user": ("users", True),
    "delete group": ("groups", False), "hard delete group": ("groups", True),
    "delete application": ("applications", False), "hard delete application": ("applications", True),
    "remove service principal": ("applications", False), "hard delete service principal": ("applications", True),
}
MASS_DELETION = {"users": 5, "groups": 10, "applications": 5}  # by one actor in a day, from this count on (0 = off)

# ---- the number settings of the watch: none of them ends a scan ----
#: the longest time a setting says, or a time kept is from now: 50 years (as the sign-in check counts a setting) back is
#: still a date - ten thousand years back is none, and timedelta(days=10 ** 10) is an error
LONGEST = timedelta(days=50 * 365)
_SETTINGS_SAID: set[tuple[str, str]] = set()  # (a setting, its value as logged) said in the log already


def _as_logged(value) -> str:
    """``value`` as a log line says it: its repr, cut short. (A setting is read from JSON: no whole number in it is
    too long for its repr.)"""
    text = repr(value)
    return text if len(text) <= 80 else f"{text[:50]}... ({len(text):,} characters)"


def _not_usable(ctx: PluginContext, name: str, value, wanted: str, default) -> None:
    """Say in the log that the setting ``name`` is no ``wanted`` and its default is used - once for each value it
    has, not at every scan."""
    said = _as_logged(value)
    if (name, said) not in _SETTINGS_SAID:
        _SETTINGS_SAID.add((name, said))
        ctx.log.warning("Directory audit watch: the setting %s is %s, not %s - the default, %s, is used",
                        name, said, wanted, _as_logged(default))


def setting_number(ctx: PluginContext, settings, key: str, default, was, within: str = ""):
    """The number the setting ``key`` of ``settings`` says - ``default`` when it is missing -, read as the version
    before this one read it (``was``: int or float - signin_threats.setting.as_before): what it could read means what it
    meant then - true is 1 and false 0, a number below 0 is that number, text of a number is that number ("6"), and of a
    whole number (int) a fraction is its whole part (2.5: 2; text of one, "2.5", it could not read), one larger than any
    count is the largest (setting.MOST). What it failed on counts as ``default``, said in the log once by its name
    (``within``: the setting it is part of): text that is no number ("abc"), null, a list, nan or infinity, a whole
    number too large for a float where a float was read."""
    value = settings.get(key, default) if isinstance(settings, dict) else default
    fit = as_before(value, was)
    if fit is None or not math.isfinite(fit):
        _not_usable(ctx, f"{within}.{key}" if within else key, value,
                    "a whole number" if was is int else "a number", default)
        return default
    return fit


def setting_minutes(ctx: PluginContext, key: str, default: float, per: float = 1) -> timedelta:
    """A setting that says a time (in minutes; ``per``: minutes in its unit), as setting_number reads it (a float, as
    the version before read it: below 0 too) - at most LONGEST, and as far below 0: a time much longer than that is no
    date any more."""
    longest = LONGEST / timedelta(minutes=1)
    return timedelta(minutes=max(-longest, min(setting_number(ctx, ctx.settings, key, default, float) * per, longest)))


def deletion_limits(ctx: PluginContext) -> dict[str, int]:
    """The setting ``mass_deletion``: from what count on each kind is many - read as the version before read it:
    {kind: count}, or what dict() makes one of (a list of [kind, count] pairs); null, false, "" or [] is the defaults. A
    count as setting_number reads a whole number - and nothing (0, false, null, "", 0.5: its whole part is 0) is not
    watched, below 0 every deletion is many, as then. A count, or the setting, that version failed on counts as its
    default, said once."""
    value = ctx.settings.get("mass_deletion", MASS_DELETION) if isinstance(ctx.settings, dict) else MASS_DELETION
    try:
        limits = dict(value or {})
    except (TypeError, ValueError):
        _not_usable(ctx, "mass_deletion", value, "counts by kind", MASS_DELETION)
        limits = {}
    return {kind: setting_number(ctx, limits, kind, n, int, within="mass_deletion") if limits.get(kind, n) else 0
            for kind, n in MASS_DELETION.items()}


def setting_names(ctx: PluginContext, key: str, default: list[str]) -> list[str]:
    """A setting that names actors - names or shell wildcards (ignore_initiators, automation_initiators,
    system_initiators) -, read as the version before read it: a list, or {name: a note} by its names; ``default`` when
    it is missing or null. One of another kind counts as ``default``, said in the log once: a number, true or false -
    and a text, whose letters are no names (one "*" among them matched every actor); an empty text names nobody, as
    before. In the list a number counts as its text; an entry that is no text (null, true, a list ...) is left out,
    said once. Never an error: a setting of the wrong kind ended every scan before."""
    value = ctx.settings.get(key, default) if isinstance(ctx.settings, dict) else default
    if value is None:
        return list(default)
    if value == "":
        return []
    if not isinstance(value, (list, dict)):
        _not_usable(ctx, key, value, "a list of names", default)
        return list(default)
    out = []
    for entry in value:
        if isinstance(entry, str):
            out.append(entry)
        elif isinstance(entry, (int, float)) and not isinstance(entry, bool):
            out.append(_as_logged(entry))
        elif (key, _as_logged(entry)) not in _SETTINGS_SAID:
            _SETTINGS_SAID.add((key, _as_logged(entry)))
            ctx.log.warning("Directory audit watch: the setting %s has %s in it, which is no name - it is left out",
                            key, _as_logged(entry))
    return out


def mass_deletion_findings(deleted: dict[tuple[str, str], list[dict]], limits: dict,
                           automation: list[str], earlier: dict | None = None) -> list[Finding]:
    """One finding per actor and day that deleted many accounts, groups or applications. An application and its
    enterprise application, and an object deleted and then deleted for good, are one thing. ``limits``: from what
    count on a kind is many, a whole number each (0: not watched - the setting as deletion_limits reads it).

    ``earlier`` ({"actor|day": what the scans before saw}) is kept across scans and updated in place: twelve
    accounts deleted over three scans are as many as twelve in one, and an entry read again counts once - and with
    each entry kept as a row of the alert, how it was made (_made_by: "made"): the alert raised by a later scan has
    the keys of the deletions read before it, too (where the first of them came from). The known attacker addresses
    the day's alert was rated with ("attacker") stay as they were kept (DirectoryAuditPlugin._remembered_deletions).
    No ``deleted`` entry for a day (an empty list): the day as kept, made again."""
    earlier = earlier if earlier is not None else {}
    out: list[Finding] = []
    for (who, day), audits in deleted.items():
        seen = earlier.get(f"{who}|{day}") or {}
        things: dict[str, set[str]] = defaultdict(set, {k: set(v) for k, v in (seen.get("things") or {}).items()})
        for_good: set[str] = set(seen.get("hard") or [])
        rows = {r.get("Audit ID") or json.dumps(r, sort_keys=True): r for r in seen.get("rows") or []}
        made = dict(seen.get("made") or {})
        for a in audits:
            if a.get("id"):
                made[str(a["id"])] = _made_by(a)
            kind, hard = DELETIONS[(a.get("activityDisplayName") or "").strip().lower()]
            for t in (a.get("targetResources") or [])[:1]:
                things[kind].add(str(t.get("displayName") or t.get("userPrincipalName") or t.get("id") or "").lower())
            if hard:
                for_good.add(kind)
            row = {"Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
                   "Activity": a.get("activityDisplayName", ""), "Category": a.get("category", ""),
                   "Initiated by": _initiator(a), "Targets": _targets(a), "Correlation ID": a.get("correlationId", ""),
                   "Audit ID": a.get("id", "")}
            rows[row["Audit ID"] or json.dumps(row, sort_keys=True)] = row
        rows_now = sorted(rows.values(), key=lambda r: r.get("Time") or "", reverse=True)
        first = min([parse_time(a["activityDateTime"]) for a in audits]
                    + ([parse_time(seen["first"])] if seen.get("first") else []))
        shown = {r.get("Audit ID") for r in rows_now[:50]}
        made = {k: v for k, v in made.items() if k in shown}  # (of the rows kept)
        earlier[f"{who}|{day}"] = {"things": {k: sorted(v) for k, v in things.items()}, "hard": sorted(for_good),
                                   "rows": rows_now[:50], "first": first.isoformat(), **({"made": made} if made else {}),
                                   **({"attacker": dict(seen["attacker"])} if seen.get("attacker") else {})}
        limit = {k: limits.get(k, MASS_DELETION.get(k, 0)) for k in things}
        over = {k: len(v) for k, v in things.items() if limit[k] and len(v) >= limit[k]}
        if not over:
            continue
        what = ", ".join(_counted(n, k.removesuffix("s")) for k, n in sorted(over.items(), key=lambda kv: -kv[1]))
        ratio = max(n / limit[k] for k, n in over.items())
        factors = [(70 if ratio >= 3 else 50, f"{what} deleted by one actor in a day")]
        if for_good & set(over):
            factors.append((10, "Deleted for good (hard delete): cannot be restored"))
        if len(over) > 1:
            factors.append((10, "Several kinds of objects"))
        if _matches(who, automation):
            factors.append((-30, f"Known automation of the tenant ({who})"))
        score = max(0, min(100, sum(p for p, _ in factors)))
        activities = sorted({r.get("Activity", "") for r in rows_now} | {a.get("activityDisplayName", "") for a in audits})
        out.append(Finding(
            key=f"diraudit|mass_deletion|{who}|{day}", rule_id="mass_deletion", severity=severity_for(score),
            score=score, factors=factors, subjects=_subject(who),
            title=f"Many objects deleted at once: {who} ({what})",
            summary=(f"{who} deleted {what} on {day}. A planned clean-up looks like this - and so does someone "
                     f"destroying what an account can reach."),
            occurred_at=first,
            fields={"Initiated by": who, "Deleted": what, "Activities": ", ".join(activities)},
            evidence=[dict(r) for r in rows_now[:50]],
            recommendation=("Check that the clean-up was planned. If not: secure the account that did it, and restore "
                            "what was deleted - accounts, Microsoft 365 groups and applications can be restored for "
                            "30 days unless they were deleted for good."),
            links=[("Open audit logs", AUDIT_URL)]))
    return out


SENSITIVE_READS_BULK = 5  # secrets read by one person in a week from this count on: +25 (a few a week are routine)

# ---- cross-tenant access settings: whose MFA / devices / users this tenant trusts ----
TRUST_FLAGS = {"ismfaaccepted": "MFA", "iscompliantdeviceaccepted": "compliant-device",
               "ishybridazureadjoineddeviceaccepted": "hybrid-joined-device"}

# ---- app-only actions: the audit log names the app, not the person behind it ----
APP_ORIGIN_LOOKBACK = timedelta(minutes=75)  # app tokens live 60-90 min: the sign-in behind an action is in here
APP_ORIGIN_MAX_PER_RUN = 5
SELF_GRANT_USE_WINDOW = timedelta(minutes=10)
CREDENTIAL_KINDS = {"clientsecret": "client secret", "clientassertion": "certificate",
                    "federatedidentitycredential": "federated credential (workload identity)",
                    "managedidentity": "managed identity"}

# (private mailboxes: the mail services used everywhere, then well-known home providers of many countries, by name)
FREEMAIL = ("gmail.", "googlemail.", "outlook.", "hotmail.", "live.", "msn.", "yahoo.", "ymail.", "icloud.", "me.com",
            "mac.com", "gmx.", "proton.me", "protonmail.", "pm.me", "aol.", "yandex.", "zoho.", "tutanota.", "tuta.io",
            "fastmail.", "126.com", "163.com", "a1.net", "abv.bg", "att.net", "bigpond.com", "bluewin.ch",
            "btinternet.com", "comcast.net", "daum.net", "foxmail.com", "free.fr", "freemail.hu", "freenet.de",
            "inbox.lv", "laposte.net", "libero.it", "mail.ru", "naver.com", "online.no", "orange.fr", "qq.com",
            "rediffmail.com", "rogers.com", "sapo.pt", "seznam.cz", "shaw.ca", "sky.com", "t-online.de", "telefonica.net",
            "telenet.be", "telia.com", "terra.com.br", "ukr.net", "uol.com.br", "verizon.net", "virgilio.it", "web.de",
            "wp.pl", "xtra.co.nz", "ziggo.nl")


def guest_email(audit: dict) -> str:
    """Invited address from the guest UPN, e.g. 'jane_gmail.com#EXT#@contoso.onmicrosoft.com' -> 'jane@gmail.com'."""
    for t in audit.get("targetResources") or []:
        upn = t.get("userPrincipalName") or ""
        if "#EXT#" in upn:
            local = upn.split("#EXT#")[0]
            if "_" in local:
                head, _, domain = local.rpartition("_")
                return f"{head}@{domain}".lower()
    return ""


def _name_tokens(upn: str) -> set[str]:
    local = upn.split("@")[0].lower()
    return {t for t in local.replace("-", ".").replace("_", ".").split(".") if len(t) >= 3}


def classify_invite(inviter: str, email: str) -> tuple[int, str]:
    """(score, reason) for a guest invite: private mailbox of the inviter > private mailbox > business partner."""
    if not email:
        return 25, "Guest invited"
    domain = email.split("@")[-1]
    private = any(domain.startswith(f) or domain == f for f in FREEMAIL)
    own = private and len(_name_tokens(inviter) & {t.rstrip("0123456789") for t in _name_tokens(email)}) >= 2
    if own:
        return 65, "Invited what looks like their own private mailbox (possible data exfiltration channel)"
    if private:
        return 50, f"Invited a private mailbox ({domain})"
    return 20, f"Invited an external business contact ({domain})"


def _initiator(audit: dict) -> str:
    by = audit.get("initiatedBy") or {}
    user = by.get("user") or {}
    app = by.get("app") or {}
    return user.get("userPrincipalName") or app.get("displayName") or app.get("servicePrincipalName") or "unknown"


def _role(audit: dict) -> str:
    for t in audit.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            if p.get("displayName") in ("Role.DisplayName", "RoleDefinition.DisplayName"):
                return str(p.get("newValue") or "").strip().strip('"')
    # PIM names the role as a target of its own (directory roles and the roles on Azure resources alike)
    return next((str(t.get("displayName")).strip() for t in audit.get("targetResources") or []
                 if str(t.get("type", "")).lower() == "role" and t.get("displayName")), "")


#: what a role can be given on outside the directory (PIM for Azure resources), by the target's type
AZURE_SCOPES = {"subscription": "Azure subscription", "managementgroup": "Azure management group",
                "resourcegroup": "Azure resource group", "resource": "Azure resource"}
#: roles on Azure resources that can hand out access to them - to others, and to themselves
GRANTING_ROLES = {"owner", "user access administrator", "role based access control administrator"}


def _scope(audit: dict) -> tuple[str, str] | None:
    """(kind, name) of the Azure resource a role was given on; None for a role in the directory."""
    for t in audit.get("targetResources") or []:
        kind = str(t.get("type", "")).replace(" ", "").lower()
        if kind in AZURE_SCOPES and t.get("displayName"):
            return AZURE_SCOPES[kind], str(t["displayName"]).strip()
    return None


def _pim_group(audit: dict) -> str:
    """The group a PIM for Groups entry is about ('' for any other entry)."""
    if str(audit.get("category") or "").lower() != "groupmanagement":
        return ""
    return next((str(t.get("displayName") or t.get("id")).strip() for t in audit.get("targetResources") or []
                 if str(t.get("type", "")).lower() == "group" and (t.get("displayName") or t.get("id"))), "")


def group_pim_grant(audit: dict) -> tuple[bool, bool] | None:
    """(eligible, owner) when the entry gives a membership or an ownership of a group through PIM for Groups (see
    _GROUP_PIM); None for anything else."""
    found = _GROUP_PIM.match((audit.get("activityDisplayName") or "").strip().lower())
    if not found or not _group_id(audit) or (found.group(3) == "role" and not _pim_group(audit)):
        return None  # (a directory role assigned through PIM: the role_assignment rule)
    return bool(found.group(1)), found.group(2) == "owner" or _role(audit).lower() == "owner"


def _member(audit: dict) -> str:
    """The account a group change was made for."""
    return next((t.get("userPrincipalName") or t.get("displayName") for t in audit.get("targetResources") or []
                 if str(t.get("type", "")).lower() in ("user", "serviceprincipal", "device")
                 and (t.get("userPrincipalName") or t.get("displayName"))), None) or "an account"


GROUP_ROLES_SHOWN = 500  # characters of the roles a role-assignable group holds, in the alert about it


#: template ids of the highly privileged roles (TOP_ROLES) among the built-in roles whose template ids RADAR knows: such
#: a role is known by its template id whatever it is called (the rest by its name)
TOP_ROLE_TEMPLATES = {t for t, name in ROLE_TEMPLATES.items() if name.lower() in TOP_ROLES}


def _top_role(name: str, template: str = "") -> bool:
    """A highly privileged role: by its template id where RADAR knows it (ROLE_TEMPLATES), else by its name."""
    template = str(template or "").lower()
    if template in ROLE_TEMPLATES:
        return template in TOP_ROLE_TEMPLATES
    return str(name).lower() in TOP_ROLES


def _group_held(role_groups: dict, gid: str) -> dict:
    """What one group holds, of what _role_groups read: {"active": [[role, scope, template], ...], "eligible": [...],
    "at": when they were read (None: not known)} - None for what could not be read; a group the listing does not name
    holds nothing."""
    return {**{kind: None if role_groups.get(kind) is None else list(role_groups[kind].get(gid) or [])
               for kind in ("active", "eligible")}, "at": role_groups.get("at")}


# ---- the copy of the role-assignable groups and their roles (DirectoryAuditPlugin._role_groups) ----
ROLE_READ_RETRY = timedelta(minutes=15)  # after a passing failure read again at the next scan, then after this, doubled


def _held_rows(value) -> dict[str, list[list[str]]]:
    """{group id: [[role, scope, template], ...]} as kept. _Unreadable for anything else: a copy RADAR cannot read is
    read again, never an error."""
    if not isinstance(value, dict):
        raise _Unreadable("roles")
    out = {}
    for gid, rows in value.items():
        if not isinstance(gid, str) or not isinstance(rows, list):
            raise _Unreadable("roles")
        out[gid] = []
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) != 3 or not all(isinstance(x, str) for x in row):
                raise _Unreadable("roles")
            out[gid].append(list(row))
    return out


def role_copy(raw, now: datetime) -> dict:
    """The copy of the role-assignable groups as kept, as far as it can be read: {"at": when it was read (None: not
    known - missing, unreadable, or ahead of the clock), "groups": {id: name}, "active" / "eligible": {id: rows} or None
    (not read, not readable), "whole": every part read and readable, "retry": a part failed for a passing reason}. A
    copy dated ahead of the clock counts as read at an unknown time: it would be "younger than its hours" for good."""
    copy: dict = {"at": None, "groups": {}, "active": None, "eligible": None, "whole": False, "retry": False}
    if not isinstance(raw, dict):
        return copy
    try:
        at = parse_time(raw["at"])
        copy["at"] = at if at <= now else None
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        pass
    groups = raw.get("groups")
    if isinstance(groups, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in groups.items()):
        copy["groups"] = dict(groups)
    else:
        return copy
    readable = True
    for kind in ("active", "eligible"):
        try:
            copy[kind] = None if raw.get(kind) is None else _held_rows(raw[kind])
        except _Unreadable:
            readable = False
    copy["retry"] = raw.get("retry") is True
    # (eligibilities kept as None: not readable here - most installations; roles kept as None: a read that failed)
    copy["whole"] = (readable and copy["at"] is not None and isinstance(copy["active"], dict) and "eligible" in raw
                     and not copy["retry"])
    return copy


#: of the times after "held" a copy listed no role of a group, how many "later" keeps besides "none" (the first ones)
SEEN_LATER_KEPT = 10


def observe_copy(seen: dict, copy: dict) -> None:
    """Take into ``seen`` ({"held": {group id: time}, "none": {group id: time}[, "later": {group id: [time, ...]}]})
    what a copy of the role groups says of each group it lists: "held" - the latest time a copy listed a role of it
    (active or eligible); of the times a copy listed none of its roles that lie after that "held", the earliest as
    "none" (the group is known to hold none from then on, as far as copies tell) and the next SEEN_LATER_KEPT, in
    order, as "later". A copy taken later that listed a role at a time after "held" moves "held" there: the times kept
    at or before it are let go, and the earliest left is "none". A copy that listed none at or before "held" says
    nothing new. So what is kept is the same whatever order the copies are taken in, as long as no more than 1 +
    SEEN_LATER_KEPT such times lie after the "held" known when each copy is taken. Of more, the latest of them are left
    out: once "held" moves past every time kept that lies before one left out, "none" is a later time than it would
    be, or not known - never an earlier one (nothing more is taken off an alert for it). A copy whose roles could not
    be read, or read at a time not known, says nothing."""
    at = copy.get("at")
    if at is None or copy.get("active") is None:
        return
    later_kept = seen.setdefault("later", {})
    for gid in copy.get("groups") or {}:
        lists = bool(copy["active"].get(gid)) or bool((copy.get("eligible") or {}).get(gid))
        held = seen["held"].get(gid)
        nones = ([seen["none"][gid]] if gid in seen["none"] else []) + list(later_kept.get(gid) or [])
        if lists:
            if held is None or at > held:
                seen["held"][gid] = held = at
        elif held is None or at > held:
            nones.append(at)
        nones = sorted({t for t in nones if held is None or t > held})[:1 + SEEN_LATER_KEPT]
        seen["none"].pop(gid, None)
        later_kept.pop(gid, None)
        if nones:
            seen["none"][gid] = nones[0]
        if nones[1:]:
            later_kept[gid] = nones[1:]


def _refusal(exc: BaseException) -> bool:
    """Did Graph refuse the read - not allowed, not licensed, no such thing: what asking again soon does not change?
    Anything else (throttled, unavailable, timed out, the network) passes."""
    return isinstance(exc, GraphError) and exc.status in (400, 401, 403, 404)


def _floored(factors: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """``factors`` with what takes points off cut to what is left before it: the score is never below 0, and the
    points shown add up to it."""
    out, total = [], 0
    for points, text in factors:
        points = int(points)
        if points < 0 and total + points < 0:
            text, points = f"{text} (cut from {points} to {-total}: no more was left to take off)", -total
        out.append((points, text))
        total += points
    return out


_ROLE_CHANGE = re.compile(r"\b(?:add|remove)\b.*\b(?:to|from) role\b")


def _group_role_change(audit: dict) -> list[str]:
    """The groups a role was given to, taken from, or made eligible for by the entry (their ids) - [] for any other
    entry: PIM for Groups words a group's own members like a role (category GroupManagement), and is none."""
    if str(audit.get("category") or "").lower() == "groupmanagement" or not _ROLE_CHANGE.search(_said(audit)):
        return []
    return [str(t["id"]) for t in audit.get("targetResources") or []
            if str(t.get("type", "")).lower() == "group" and t.get("id")]


def _created_group(audit: dict) -> str:
    """The id of the group an "Add group" entry created - '' for any other entry, and for a group the entry says is not
    role-assignable (a role-assignable group can only be made so when it is created)."""
    if _said(audit) != "add group":
        return ""
    for t in audit.get("targetResources") or []:
        if str(t.get("type", "")).lower() == "group" and t.get("id"):
            said = {str(p.get("displayName") or "").replace(" ", "").lower(): str(p.get("newValue") or "").lower()
                    for p in t.get("modifiedProperties") or [] if isinstance(p, dict)}
            return "" if "false" in said.get("isassignabletorole", "") else str(t["id"])
    return ""


def _sortable_time(value: str) -> str:
    """A time kept as text, in UTC as isoformat writes it (sorts as text); '' for what is no time."""
    try:
        return parse_time(value).astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, AttributeError, OverflowError):
        return ""


def _group_key(audits: list[dict]) -> str:
    """The key of the alert about a member or owner added to a role-assignable group: the entry's id - or, for an
    assignment through PIM for Groups (logged more than once, and read again by the next scan), what was given to whom
    on which day."""
    audit = next((a for a in audits if (a.get("initiatedBy") or {}).get("user")), audits[0])
    when = min(parse_time(a["activityDateTime"]) for a in audits)
    grant = group_pim_grant(audit)
    if not grant:
        return f"privgroup|{audit.get('id')}"
    eligible, owner = grant
    what = ("eligible-owner" if owner else "eligible") if eligible else ("owner" if owner else "member")
    return f"privgroup|pim|{_group_id(audit)}|{str(_member(audit)).lower()}|{what}|{when.astimezone():%Y-%m-%d}"


def _group_advice(member: str, eligible: bool, owner: bool, holds: bool | None, active: bool, eligibles: bool) -> str:
    """What to do about a member or owner added to a role-assignable group - as true for the way in (member or owner,
    eligible or not) and for what the group holds (roles in force, roles it is only eligible for, none, not known)."""
    if holds is False:
        return ("The group holds no admin role now: check who can assign this group a role (Global Administrators, "
                "Privileged Role Administrators) - a role given to it applies to every member at once.")
    if owner:
        how = (("once the ownership is activated (PIM), the owner decides" if eligible else "the owner decides")
               + " who its members are - the group's roles go to whoever is added, the owner's own account included")
    elif eligible:
        how = f"they apply to {member} as soon as the eligibility is activated"
    elif holds is None:
        how = "a role it holds applies to the new member at once, one it is eligible for once activated (PIM)"
    elif active:
        how = "they apply to the new member at once" + (", those the group is only eligible for once activated (PIM)"
                                                        if eligibles else "")
    else:
        how = ("the group is only eligible for them: the new member can activate them (PIM), with what the role's "
               "settings ask for (MFA, an approval)")
    return ("Look at which roles the group holds (Entra ID > Roles and administrators) - " + how + "."
            + (" If it holds none, check who can assign this group a role." if holds is None else ""))


def _held_where(scope: str) -> str:
    """Where a group holds a role, as its alert says it: '' for the whole tenant ("/"), "in an administrative unit", or
    "scoped" (a part of the directory: an application, a device ...)."""
    if scope in ("", "/"):
        return ""
    return "in an administrative unit" if scope.lower().startswith("/administrativeunits/") else "scoped"


#: the reason that rates a change of before the update as the version before this one rated such changes
#: (DirectoryAuditPlugin._told_before) - whether that version read it or not: an entry Microsoft delivered late, after
#: that version's last scan, cannot be told apart from one it told of
RATED_BEFORE = ("Rated as the version of RADAR before this one rated such changes: the change was logged before the "
                "update (at or before the last entry that version read) - the group's roles are shown, not counted")


def group_roles_rating(held: dict | None, since: datetime | None = None, counted: bool = True, held_then: str = "",
                       gone: bool = False, dated: bool = False,
                       made: bool = False) -> tuple[tuple[int, str], str, str, bool | None]:
    """What a role-assignable group holds, for the alert of a member or owner added to it: (the factor - points and
    why they are given -, the field "Roles of the group" - what it holds, said there only -, a sentence for the
    summary, whether it holds a role - None: not known).

    ``held``: {"active": [[role, directory scope id, template id], ...], "eligible": [...], "at": when they were read}
    (entra.held_roles), None for what could not be read - the eligibilities, in most installations. A highly
    privileged role (TOP_ROLES; by its template id where RADAR knows it) held for the whole tenant adds 25 points, 15
    when the group is only eligible for it; held in an administrative unit or another part of the directory it counts
    like any other role - nothing added, as for a role assignment so scoped (score_audit). No role at all takes 25 off
    - the group is role-assignable only -, 10 when its eligibilities could not be read; roles that could not be read
    add nothing and take nothing off: the alert is rated as it was before RADAR read them. A role held and also
    eligible for is one role.

    "No role" takes points off only when RADAR knows the group held none when the change was made (``since``: its
    time): its roles were read after it, and nothing says it held one then (``held_then``: what says so - a copy read
    before that listed a role, a role taken from it after the change; see DirectoryAuditPlugin._held_then). Read
    before the change, a role given to the group in between is not among them. In both cases nothing is taken off, and
    the alert says why. Roles read before the change - or of a group that no longer exists (``gone``) - are said with
    when they were read: they are not what the group holds now - as are those of a change told again (``dated``: its
    second entry, read later, is told as the first was rated). Roles read after the change and taken back to it - a
    role the scans read given to the group or taken from it in between (``made``: DirectoryAuditPlugin._held_at) - are
    said as of the change. ``counted`` False: the roles are shown, not counted (RATED_BEFORE)."""
    held = held or {}
    active, eligible, read = held.get("active"), held.get("eligible"), held.get("at")
    if active is None:
        return ((0, "Not rated by what the group holds: its roles could not be read"), "Could not be read",
                "The roles the group holds could not be read", None)
    roles = {(str(row[0]), str(row[1]), str(row[2]), kind)
             for kind, rows in (("active", active), ("eligible", eligible or [])) for row in rows}

    def top(r):
        return not _held_where(r[1]) and _top_role(r[0], r[2])

    # most privileged first: a top role, held (not only eligible), for the whole tenant
    ordered = sorted(roles, key=lambda r: (not top(r), r[3] != "active", bool(_held_where(r[1])), r[0].lower(), r[1]))
    names = list(dict.fromkeys(f"{role} ({', '.join(p for p in (kind, _held_where(scope)) if p)})"
                               for role, scope, _template, kind in ordered))
    shown = linkify.cut_list(names, GROUP_ROLES_SHOWN, "; ")
    unread = eligible is None
    stale = since is not None and (read is None or read < since)
    when = f" at {timefmt.stamp_year(read)}" if read is not None else ""
    made = made and not stale
    as_of, then = ((" when this change was made", "When this change was made") if made else
                   (f" when last read{when}", f"When its roles were last read{when}"))
    dated = stale or gone or dated or made  # (not what the group holds now: said with when it was so)
    not_readable = "; eligible roles not readable" if unread else ""
    if not ordered:
        if made:  # (none known: a role given to it or taken from it since says what it held only of that role)
            field = f"None known{as_of}" + not_readable
            said = f"As far as the log shows, the group held no admin role{as_of}"
        elif dated:
            field = f"None{as_of}" + not_readable
            said = f"{then}, the group held no admin role"
        else:
            field = "No active role; eligible roles not readable" if unread else "None - role-assignable only"
            said = "The group holds no admin role now"
        if not counted:
            return (0, RATED_BEFORE), field, said, None
        if stale:  # (read before the change: what was given since is not in them - nothing is taken off)
            read_when = f"{when}, before this change" if when else " at a time RADAR cannot tell, maybe before this change"
            return ((0, f"Nothing taken off for holding no role: the group's roles were read{read_when} - a role "
                        "given to it since then is not among them"), field, said, None)
        if held_then:
            return (0, f"Nothing taken off for holding no role: {held_then}"), field, said, None
        if unread:
            return ((-10, "No active admin role: a member holds nothing until one is assigned - 10 off, not 25, as "
                          "the eligible roles (PIM) could not be read"),
                    field, said if dated else "The group holds no active admin role; its eligible roles could not be read",
                    None)
        # (held none when the change was made, but a role was given to it since: what to do is not "it holds none")
        return ((-25, "Role-assignable only: a member holds no admin role until one is assigned to the group"),
                field, said if dated else
                "The group holds no admin role now; a role assigned to it later applies to every member at once",
                None if made else False)
    # (a role held and also eligible for is one role, held)
    in_force = {r[:3] for r in ordered if r[3] == "active"}
    only_eligible = {r[:3] for r in ordered if r[3] == "eligible"} - in_force
    holds, was = ("held", "was") if dated else ("holds", "is")
    said = ((f"{then}, the group" if dated else "The group")
            + (f" {holds} {_counted(len(in_force), 'admin role')}" if in_force else f" {holds} no active admin role")
            + (f" and {was} eligible for {len(only_eligible)} more (PIM)" if in_force and only_eligible
               else f", but {was} eligible for {_counted(len(only_eligible), 'admin role')} (PIM)" if not in_force
               else "")
            + ("; its eligible roles could not be read" if unread else ""))
    field = shown + (as_of if dated else "") + not_readable
    if not counted:
        return (0, RATED_BEFORE), field, said, True
    if any(top(r) and r[3] == "active" for r in ordered):
        factor = (25, "Holds a highly privileged role for the whole tenant - and so does every member")
    elif any(top(r) for r in ordered):
        factor = (15, "Eligible for a highly privileged role for the whole tenant - one activation away (PIM)")
    else:
        factor = (0, "No highly privileged role for the whole tenant among them: counted like any other role")
    if made:
        factor = (factor[0], f"{factor[1]} (its roles when this change was made: a role given to it later is an "
                             "alert of its own)")
    elif dated:
        factor = (factor[0], f"{factor[1]} (its roles as last read{when})")
    return factor, field, said, True


#: "Update role setting in PIM": what the entry says was done (pim_setting)
SETTING_NEW, SETTING_NOTICES, SETTING_RULES = "new", "notifications", "rules"
SETTING_SCORES = {SETTING_NEW: 30, SETTING_NOTICES: 30, SETTING_RULES: 55}
#: Microsoft's text for a change of nothing but who is told by e-mail: sections "Notification updates in <when> -",
#: each with clauses "<Admin|Requestor|Approver> settings - <what>." - and a further change of the same group may
#: follow as a clause of its own, without the group's name ("... - Admin settings - Critical email settings enabled.
#: Default recipients settings disabled."). It is read by this build, not by a list of wordings (Microsoft publishes
#: none, and a tenant sees only those of the settings it uses): <what> is about notifications when it names them
#: (_NOTICE_WORDS), names nothing of a role's rules (_RULE_WORDS) and is one statement in plain English words
#: (_one_statement) - a clause that joins two ("... enabled, Approval requirement disabled.") must not pass as one.
#: What does not fit is a change of the rules. The <when> of a section's header is read too, to the same standard: words
#: of plain letters, nothing of a role's rules (_HEADER_RULE_WORDS) - it names what the notifications are sent for
#: ("eligible members activate the role"), and a change of the rules written there is no notification. (Where this
#: reading ends: two statements in another language joined by a word of it are plain words too - RADAR relies on
#: Microsoft's English wording and the words of _RULE_WORDS.)
_NOTICE_CLAUSE = re.compile(r"(?:Notification updates in (?P<when>[^-]*)-\s*)?(?:Admin|Requestor|Approver) settings\s*-"
                            r"(?P<what>.+)", re.I | re.S)
_SECTION = re.compile(r"Notification updates in\b", re.I)
_NOTICE_WORDS = re.compile(r"mail|recipient|notif", re.I)
#: the words a role's rules are named with - who may activate it, for how long, with what proof and whose approval, how
#: long an eligible or active assignment lasts
_RULE_STEMS = ("requir", "approv", "mfa", r"multi.?factor", "authenticat", "duration", "justif", "ticket", "activat",
               "expir", "permanent", "maximum", "eligib", "assign", "conditional", "context", "polic")
#: ... of which these name what a notification section is sent for, in its header: members made eligible or active,
#: eligible members who activate the role
_EVENT_STEMS = ("activat", "eligib", "assign")
_RULE_WORDS = re.compile("|".join(_RULE_STEMS), re.I)
_HEADER_RULE_WORDS = re.compile("|".join(s for s in _RULE_STEMS if s not in _EVENT_STEMS), re.I)
_LETTERS = re.compile(r"[A-Za-z]+")
_MAIL_CHARS = r"\w.!#$%&'*+/=?^`{|}~-"  # every character mail allows before the @
#: an e-mail address - begun only where a word begins (from anywhere inside a long word, the search took quadratic time)
_MAIL_ADDRESS = re.compile(rf"(?<![{_MAIL_CHARS}])[{_MAIL_CHARS}]+@[\w-]+(?:\.[\w-]+)+")
#: the part of an address before its @, and the side after it (for where a clause ends: _clauses)
_LOCAL_PART = re.compile(rf"(?<![{_MAIL_CHARS}])[{_MAIL_CHARS}]+(?=@)")
_DOMAIN_SIDE = re.compile(r"@[\w.-]+")
_FULL_STOP = re.compile(r"\.")
_MASKED_MAIL = "\x00"  # what an address stands as while a clause is read: neither a notification nor a rule
#: addresses one after the other - with list separators between and after them - are one thing named
_MAIL_LIST = re.compile(r"(?::\s*)?\x00(?:\s*[,;]\s*\x00)*(?:\s*[,;])*")
#: a plain word: ASCII letters and digits, with a hyphen or an apostrophe inside it ("e-mail")
_PLAIN_WORD = re.compile(r"[A-Za-z0-9]+(?:['-][A-Za-z0-9]+)*")


def _within(spans: list[tuple[int, int]], at: int) -> bool:
    """Is ``at`` inside one of ``spans`` (in order, none overlapping)?"""
    n = bisect.bisect_right(spans, at, key=lambda span: span[0]) - 1
    return n >= 0 and at < spans[n][1]


def _clauses(text: str) -> list[str]:
    """Microsoft's text cut into its clauses. A clause ends at a full stop before white space or the end - and at one
    on the domain side of an e-mail address before a capital letter ("... ops@contoso.com.Approvers removed." is
    two). A full stop in the part of an address before its @ ends nothing ("Anna.Smith@contoso.com"); any other full
    stop stays in its clause, where it is no plain word ("e.g.", "ops@Contoso.Com" cut at ".C")."""
    local = [m.span() for m in _LOCAL_PART.finditer(text)]
    domain = [m.span() for m in _DOMAIN_SIDE.finditer(text)]
    out, start = [], 0
    for stop in _FULL_STOP.finditer(text):
        at = stop.start()
        after = text[at + 1:at + 2]
        if not after or after.isspace() or (after.isupper() and _within(domain, at) and not _within(local, at)):
            out.append(text[start:at])
            start = at + 1
    out.append(text[start:])
    return [c.strip() for c in out if c.strip()]


def _one_statement(what: str) -> bool:
    """Is a clause (its addresses masked) plain words between ordinary spaces? Anything else may join two statements -
    a comma, a tab, a dash between words, an ideographic full stop ... - and a letter outside ASCII is a text RADAR
    cannot read: Microsoft writes it in English. After the last address no word follows (list separators are part of
    the list: _MAIL_LIST): an address that took a lower-case sentence after its full stop into its domain ("... updated
    to ops@contoso.com.approvers removed") is followed by the rest of it."""
    words = [word for word in what.split(" ") if word]
    if not all(word == _MASKED_MAIL or _PLAIN_WORD.fullmatch(word) for word in words):
        return False
    return _MASKED_MAIL not in words or words[-1] == _MASKED_MAIL


def _names_an_event(when: str) -> bool:
    """Is the <when> of a section's header ("Notification updates in <when> -") what notifications are sent for:
    words of plain letters between ordinary spaces, and nothing of a role's rules (_HEADER_RULE_WORDS)?"""
    words = [word for word in when.split(" ") if word]
    return bool(words) and all(_LETTERS.fullmatch(word) for word in words) and not _HEADER_RULE_WORDS.search(when)


def _only_notifications(text: str) -> bool:
    """Does Microsoft's text (what follows "Setting changes in this session:") tell of notifications only?"""
    if _MASKED_MAIL in text:
        return False  # (it could not be told from an address)
    clauses = _clauses(text)
    in_group = False  # a settings group of a notification section has begun: a clause without a name of its own is its
    for clause in clauses:
        clause = _MAIL_ADDRESS.sub(_MASKED_MAIL, clause)
        found = _NOTICE_CLAUSE.fullmatch(clause)
        if found:
            if found.group("when") is not None and not _names_an_event(found.group("when")):
                return False
            in_group = in_group or found.group("when") is not None
            what = found.group("what")
        elif _SECTION.match(clause):
            return False  # a section without a settings group RADAR knows
        else:
            what = clause
        if not in_group:
            return False
        what = _MAIL_LIST.sub(f" {_MASKED_MAIL} ", what)  # (a list of addresses is one thing named)
        if not _one_statement(what) or not _NOTICE_WORDS.search(what) or _RULE_WORDS.search(what):
            return False
    return bool(clauses)


SETTING_ROLES_SHOWN = 12   # role names kept for the day's alert (the rest is counted)
SETTING_QUOTES = 3         # changes of the rules quoted in it
SETTING_QUOTE_SHOWN = 300  # characters of Microsoft's text quoted for one change
SETTINGS_JUDGED = 2000     # changes of the rules remembered per actor and day (a scan reads the overlap again)
SETTING_ROLES_KEPT = 2000  # roles remembered per actor and day with what was done to each (beyond: "more than")
EVIDENCE_ROWS = 50         # entries a role or settings finding carries as its evidence


def _quoted(text: object, limit: int = SETTING_QUOTE_SHOWN) -> str:
    """Microsoft's text for a change, in one line and at most ``limit`` characters: cut at a word, and said so."""
    text = " ".join(str(text or "").split())
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0] if " " in text[:limit] else text[:limit]
    return f"{cut} ... (+{len(text) - len(cut)} more characters)"


def _rated(factors) -> int:
    """The score a rating's reasons add up to, as this plug-in rates (0 to 100)."""
    return max(0, min(100, sum(int(points) for points, _text in factors)))


def _quote_rank(quote: dict) -> tuple[int, str, str]:
    """How much a quoted change of the rules matters: by its rating, then the latest (role_settings_finding) - of
    changes at the same time, by their text: the same whatever order they were read in."""
    return _rated(quote["factors"]), quote["at"], quote["quote"]


def pim_setting(audit: dict) -> str | None:
    """What an "Update role setting in PIM" entry says was done (its ``resultReason``); None for any other entry.

    SETTING_NEW: PIM made its settings record for the role ("Creating new policy") - logged for every role the first
    time its settings are touched, and the entry does not say with which settings. SETTING_NOTICES: nothing but who
    is told by e-mail. SETTING_RULES: anything else - also what RADAR cannot read (a wording it does not know, no
    text at all): only what is known to be less is rated as less."""
    if "update role setting in pim" not in _said(audit):
        return None
    reason = str(audit.get("resultReason") or "").strip()
    if reason.lower().rstrip(". ") == "creating new policy":
        return SETTING_NEW
    head, _, rest = reason.partition(":")
    if head.strip().lower() == "setting changes in this session" and _only_notifications(rest):
        return SETTING_NOTICES
    return SETTING_RULES


def _setting_factors(audit: dict) -> list[tuple[int, str]]:
    """The points of one settings entry: what was done, and - where the rules may have changed - which role."""
    kind = pim_setting(audit)
    role, scope, text = _role(audit), _scope(audit), _role_text(audit)
    if kind == SETTING_NOTICES:
        return [(SETTING_SCORES[kind], "Changed who PIM tells about a role by e-mail (notifications only)")]
    if kind == SETTING_NEW:
        factors = [(SETTING_SCORES[kind], "PIM set up its settings for a role for the first time; the log does not say "
                                          "with which settings")]
    else:  # (what the log says was changed is quoted in the summary: said once)
        factors = [(SETTING_SCORES[kind], "Changed a role's settings in PIM: more than its notifications, or what RADAR "
                                          "cannot read as notifications only")]
    if scope and role.lower() in GRANTING_ROLES:
        factors.append((15, f"Settings of {text}: a role that can hand out access to everything in it"))
    elif not scope and role.lower() in TOP_ROLES:
        factors.append((25, f"Settings of a highly privileged role: {role}"))
    return factors


def _short(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


def _counted(n: int, one: str, many: str = "") -> str:
    """'1 role', '2 roles' (``many``: a plural that is not ``one`` + 's')."""
    return f"{n} {one if n == 1 else many or one + 's'}"


def _sentence(text: str) -> str:
    """``text`` ended by one full stop - none after a quote that ends with its own, nor after '...'."""
    return text if text.endswith(('."', '?"', '!"', "...")) else text + "."


def _some_of(names: list[str], total: int, limit: int, beyond: bool = False) -> str:
    """As many whole names as fit in ``limit`` characters, and how many of ``total`` are left out (as
    linkify.cut_list ends a list - which counts what it was given, and these are the day's, kept in part).
    ``beyond``: there were more than ``total``."""
    shown: list[str] = []
    for name in names:
        if shown and len(", ".join(shown + [name])) > limit:
            break
        shown.append(name)
    left = total - len(shown)
    return ", ".join(shown) + ("" if left <= 0 else f", ... (more than {left} more)" if beyond
                               else f", ... (+{left} more)")


def role_settings_finding(who: str, day: str, items: list[tuple[dict, int, list]], earlier: dict) -> Finding:
    """One finding per actor and day that changed roles' settings in PIM: for how many roles which kind of change
    (pim_setting), rated by the worst of them.

    ``earlier`` ({"actor|day": what the scans before saw}) is kept across scans and updated in place: a script that
    runs through a thousand roles is read by several scans, and the alert counts the day - a role once, however
    often it was logged or read. A further change of the rules is a decision of its own (it brings a dismissed
    alert back); more first set-ups and notifications are not. Of more than SETTING_ROLES_KEPT roles the mildest
    changes are let go - and the count says "more than". The changes of the rules quoted are those that matter most,
    each kept with its rating: an alert brought back by a change of a top role's rules says so in its summary - and in
    its title, when that change made it High. Rated by the worst change of the day, kept with its reasons ("worst":
    worst_rating) - without the points for a known attacker address, which the day is given once (rate_the_day).

    A further change of the rules is among the evidence rows whatever its time - one read late, behind fifty newer
    ones, too: the alert store sees from them what it did not hold."""
    entries = sorted((a for a, _, _ in items), key=lambda a: a["activityDateTime"])
    rated = {id(a): (score, factors) for a, score, factors in items}
    seen = earlier.get(f"{who}|{day}") or {}
    kept_worst, attacker = _day_rating(seen)
    kinds: dict[str, str] = dict(seen.get("roles") or {})
    worse = [SETTING_NEW, SETTING_NOTICES, SETTING_RULES]
    # the roles named: of each its worst kind of change, then its latest - kept for those named (a day kept without
    # them: by the kind of change kept for the role). A change of the rules first, the latest first, then by name: the
    # same whichever scan read which change
    ranks: dict[str, list] = {name: list((seen.get("ranks") or {}).get(name)
                                         or [worse.index(kinds.get(_short(name.lower()), SETTING_NEW)), ""])
                              for name in seen.get("names") or []}
    # the changes of the rules quoted, each with its rating and time: those that matter most are kept (_quote_rank)
    quotes: dict[str, dict] = {q["quote"]: q for q in seen.get("quotes") or []}
    # the changes of the rules the alert already holds ({entry: its time}): the latest SETTINGS_JUDGED by their time,
    # and where they begin ("judged_cut": [time, entry]) - one before it is counted already, read again or not
    judged: dict[str, str] = dict(seen.get("judged") or {})
    cut = tuple(seen["judged_cut"]) if seen.get("judged_cut") else None
    beyond = set(seen.get("beyond") or [])  # the kinds of the roles let go (SETTING_ROLES_KEPT)
    kind_of = {id(a): pim_setting(a) or SETTING_RULES for a in entries}  # (read once: a text can be long)
    further: set[int] = set()  # the changes of the rules the alert does not hold yet
    for a in entries:
        kind, text = kind_of[id(a)], _role_text(a) or "a role"
        rank = [worse.index(kind), parse_time(a["activityDateTime"]).isoformat()]
        ranks[text] = max(ranks.get(text, rank), rank)
        mark = _short(text.lower())
        if mark not in kinds or worse.index(kind) > worse.index(kinds[mark]):
            kinds[mark] = kind
        if kind == SETTING_RULES:
            entry_id, at = _entry_id(a), parse_time(a["activityDateTime"]).isoformat()
            if entry_id not in judged and (cut is None or (_sortable_time(at), entry_id) >= (_sortable_time(cut[0]), cut[1])):
                further.add(id(a))
                judged[entry_id] = at
            said = _quoted(a.get("resultReason"))
            quote = text + (f': "{said}"' if said else " (the log does not say what)")
            points, why = rated[id(a)]
            if quote not in quotes or (points, at) > _quote_rank(quotes[quote])[:2]:
                quotes[quote] = {"role": text, "quote": quote, "factors": [list(x) for x in why], "at": at}
    names = sorted(sorted(ranks, key=lambda n: (n.lower(), n)), key=lambda n: ranks[n], reverse=True)
    names = names[:SETTING_ROLES_SHOWN]
    if len(kinds) > SETTING_ROLES_KEPT:
        # the mildest let go first, of each kind the earliest: a change of the rules is what the alert is about
        for mark in sorted(kinds, key=lambda m: worse.index(kinds[m]))[:len(kinds) - SETTING_ROLES_KEPT]:
            beyond.add(kinds.pop(mark))
    # quoted: the changes of the rules that matter most - the highest rated, of those the latest; one more is kept, for
    # the " ..." that says there are more
    quoted = sorted(quotes.values(), key=_quote_rank, reverse=True)[:SETTING_QUOTES + 1]
    # rated by the worst of the day: of this scan's entries, the day's kept, and the changes kept with their reasons
    worst = worst_rating([f for _, _, f in items] + [q["factors"] for q in quoted] + [kept_worst])
    score, factors = _rated(worst), [tuple(x) for x in worst]
    first = min([parse_time(a["activityDateTime"]) for a in entries]
                + ([parse_time(seen["first"])] if seen.get("first") else []), default=None)
    if first is None:  # (a day kept without its first time, rebuilt from memory: its beginning)
        first = datetime.combine(date.fromisoformat(day), datetime.min.time()).astimezone()
    if len(judged) > SETTINGS_JUDGED:
        order = sorted(judged, key=lambda e: (_sortable_time(judged[e]), e))
        cut = (judged[order[-SETTINGS_JUDGED]], order[-SETTINGS_JUDGED])
        judged = {e: judged[e] for e in order[-SETTINGS_JUDGED:]}
    earlier[f"{who}|{day}"] = {**seen, "roles": kinds, "names": names,
                               "ranks": {name: ranks[name] for name in names},
                               "quotes": quoted, "judged": judged, **({"judged_cut": list(cut)} if cut else {}),
                               "beyond": sorted(beyond, key=worse.index), "first": first.isoformat(),
                               **_day_rated(worst, attacker)}
    total, count = len(kinds), Counter(kinds.values())
    roles = ("more than " if beyond else "") + _counted(total, "role")
    # the title names one role: the only one, or the one whose change of the rules made the alert High
    top = quoted[0] if quoted and severity_for(_rated(quoted[0]["factors"])) >= Severity.HIGH else None
    named = (names[0] if total == 1 and not beyond
             else f"{top['role']} and more than {_counted(total - 1, 'other role')}" if top and beyond
             else f"{top['role']} and {_counted(total - 1, 'more role')}" if top
             else roles)
    # what happened is told here - how many roles of each kind and what else was changed, in Microsoft's words; the
    # roles are listed in their field, why it is rated so is the risk assessment's: each said once
    done = [f"{'at least ' if kind in beyond else ''}{count[kind]} {text}" for kind, text in (
        (SETTING_NEW, "set up for the first time"), (SETTING_NOTICES, "with changes to notifications only"),
        (SETTING_RULES, "with changes to other settings")) if count[kind]]
    said = _sentence(f"{who} changed the PIM settings of {roles} on {day}: {', '.join(done)}"
                     + (f" - {'; '.join(q['quote'] for q in quoted[:SETTING_QUOTES])}"
                        f"{' ...' if len(quoted) > SETTING_QUOTES else ''}" if quoted else ""))
    rank = {id(a): worse.index(kind_of[id(a)]) for a in entries}
    return Finding(
        key=f"diraudit|role_settings|{who}|{day}", rule_id="role_settings", severity=severity_for(score), score=score,
        factors=factors,
        title=f"PIM role settings changed: {who} ({named})",
        summary=said, occurred_at=first,
        fields={"Initiated by": who, "Activities": "Update role setting in PIM",
                "Roles": _some_of(names, total, 500, bool(beyond))},
        subjects=_subject(who),
        evidence=[{
            "Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
            "Activity": a.get("activityDisplayName", ""),
            "What changed": _quoted(a.get("resultReason")) or "-",  # (as quoted: cut at a word, the rest counted)
            "Category": a.get("category", ""),
            "Initiated by": _initiator(a),
            "Targets": _targets(a),
            "Correlation ID": a.get("correlationId", ""),
            "Audit ID": a.get("id", ""),
        } for a in sorted(entries, key=lambda a: (id(a) in further, rank[id(a)], a["activityDateTime"]),
                          reverse=True)[:EVIDENCE_ROWS]],
        recommendation="Ask the person whether the change was planned (a script that goes through every role looks "
                       "like this). Where settings other than notifications changed, open the role's settings in PIM "
                       "and check who may activate it, for how long and with whose approval.",
        links=[("Open audit logs", AUDIT_URL)],
        new_entries_reopen=bool(further),
    )


def _role_text(audit: dict) -> str:
    """'Owner on Contoso Production (Azure subscription)', 'Member of App Owners (group)' (PIM for Groups), or just
    the directory role's name."""
    role, scope, group = _role(audit), _scope(audit), _pim_group(audit)
    if role and scope:
        return f"{role} on {scope[1]} ({scope[0]})"
    return f"{role} of {group} (group)" if role and group else role


def _received(audit: dict) -> dict[str, str]:
    """Who the role was given to: each receiver's id (the name where the entry has no id) -> as the alert names it:
    an account by its name, an application or a group by its display name and what it is. (In a PIM for Groups
    entry the group is what the role is on, not who got it.)"""
    got: dict[str, str] = {}
    in_group = str(audit.get("category") or "").lower() == "groupmanagement"
    for t in audit.get("targetResources") or []:
        kind, name = str(t.get("type", "")).replace(" ", "").lower(), str(t.get("displayName") or "").strip()
        shown = (str(t["userPrincipalName"]).lower() if kind == "user" and "@" in str(t.get("userPrincipalName") or "")
                 else f"{name} (application)" if kind == "serviceprincipal" and name
                 else f"{name} (group)" if kind == "group" and name and not in_group else "")
        if shown:
            got[str(t.get("id") or shown).lower()] = shown
    return got


def _said(audit: dict) -> str:
    """The entry's name, in lower case and single spaces."""
    return " ".join(str(audit.get("activityDisplayName") or "").lower().split())


def _eligible(audit: dict) -> bool:
    """The entry makes someone eligible for a role (every entry of that kind says so in its name)."""
    return "eligible" in _said(audit)


def _decision(audit: dict) -> str:
    """What a role entry decided - which role (on what), given how, to whom - or '' when it does not name both the
    role and who got it. The directory's "Add member to role" and PIM's "Add member to role outside of PIM" are two
    entries about one assignment, with nothing in common but this. (The directory names an assignment within an
    administrative unit "Add scoped member to role": not the same as one for the whole tenant.) Written as a JSON
    list: no name can make two decisions one (a role called "Scoped|Global Administrator")."""
    role = _role_text(audit).lower()
    in_group = str(audit.get("category") or "").lower() == "groupmanagement"
    kinds = ("user", "serviceprincipal") if in_group else ("user", "serviceprincipal", "group")
    got = sorted({str(t.get("id")).lower() for t in audit.get("targetResources") or []
                  if str(t.get("type", "")).replace(" ", "").lower() in kinds and t.get("id")})
    if not role or not got:
        return ""
    return json.dumps(["eligible" if _eligible(audit) else "member", "scoped" in _said(audit), role, got])


#: the names of the two entries the directory and PIM log for a role given directly (the second: PIM's note "Add
#: member to role outside of PIM (permanent)")
DIRECTORY_ROLE_ENTRIES = {"add member to role", "add eligible member to role", "add scoped member to role"}


def _family(audit: dict) -> str:
    """Which pair of entries Microsoft logs one decision with the entry is one of: 'directory' (the directory's own
    entry and PIM's note "... outside of PIM"), 'pim' (PIM's "... in PIM requested" and "... in PIM completed") - or,
    for a name of neither, the name itself: such an entry is no line of another one's decision. (The directory's
    entry for an assignment made in PIM is PIM's own and does not come this far: _system_actor.)"""
    said = _said(audit)
    if " in pim requested" in said or " in pim completed" in said:
        return "pim"
    return "directory" if "outside of pim" in said or said in DIRECTORY_ROLE_ENTRIES else said


def _lasts(audit: dict) -> str:
    """For how long the entry says the role was given: 'permanent', 'timebound' - or '' (the directory's own entries
    do not say)."""
    return _lasts_of(_said(audit))


def _lasts_of(said: str) -> str:
    """_lasts of an entry's name as _said writes it."""
    name = said.replace("-", "").replace(" ", "")
    return "permanent" if "(permanent)" in name else "timebound" if "(timebound)" in name else ""


def _given_how(audit: dict) -> str:
    """How a role entry says the role was given, as its risk line goes on: ' directly' (the directory's own entry, or
    PIM's note "outside of PIM") or ' through PIM', then ' (permanent)' or ' (time-bound)' - each only where the entry
    says it, as the alert's summary does. An eligibility is never given directly: there is none outside PIM - the
    directory's own entry of one ("Add eligible member to role") is through PIM."""
    how = {"directory": " directly", "pim": " through PIM"}.get(_family(audit), "")
    if how == " directly" and _eligible(audit):
        how = "" if "outside of pim" in _said(audit) else " through PIM"  # (an entry that says otherwise: neither)
    lasts = {"permanent": " (permanent)", "timebound": " (time-bound)"}.get(_lasts(audit), "")
    return how + lasts


#: Entries that decide the same (_decision) this close together are lines of one decision - if they are of one pair
#: (_family) and each has a name of its own: Microsoft logs one assignment by two entries (the directory's and PIM's
#: note, or PIM's "requested" and "completed"; they lie a few minutes apart - Microsoft
#: documents none of it). Two entries of the SAME name are two decisions: the role was given twice.
DECISION_WINDOW = timedelta(minutes=15)
DECISIONS_KEPT = 300  # per actor and day: the latest by their first entry (beyond: "more than", and see decide)


def _entry_id(audit: dict) -> str:
    """The mark of a log entry in what the scans keep: its id, hashed."""
    return _short(str(audit.get("id") or json.dumps(audit, sort_keys=True, default=str)))


def _given_facts(audit: dict, factors) -> dict:
    """What a role entry says was given, as role_day tells it: the role (UNNAMED_ROLE: one it does not name), whether
    as an eligibility, scoped, to whom (RECEIVERS_KEPT of them, by their id) - and its rating."""
    address = str(((audit.get("initiatedBy") or {}).get("user") or {}).get("ipAddress") or "").strip()
    return {"role": _role_text(audit) or UNNAMED_ROLE, "eligible": _eligible(audit), "scoped": "scoped" in _said(audit),
            "to": dict(sorted(_received(audit).items())[:RECEIVERS_KEPT]),
            "factors": [[int(p), str(t)] for p, t in factors or []],
            "own": _self_assigned(audit), "from": [address] if address else [],
            "activities": [str(audit.get("activityDisplayName") or "")] if audit.get("activityDisplayName") else [],
            "apps": [n.lower() for n in _app_names([audit])]}


@dataclass
class Decided:
    """What decide made of a scan's role entries, each by id(entry): ``marks`` - its decision's mark (an entry that
    names no role and receiver has none); ``days`` - the day of its decision (whose alert it is); ``new`` - of a
    decision of which no entry was known before; ``beyond`` - before where what is kept of its day begins, not known:
    counted already (see decide)."""
    marks: dict[int, str] = field(default_factory=dict)
    days: dict[int, str] = field(default_factory=dict)
    new: set[int] = field(default_factory=set)
    beyond: set[int] = field(default_factory=set)
    cut_worst: dict[str, list] = field(default_factory=dict)  # day -> the worst rating of the decisions let go


def _paired(members: list[str], facts: dict[str, dict]) -> list[list[str]]:
    """The decisions of entries that decided the same (one ``what``), as a function of them alone - not of the order
    they were read in, nor of how they fell across scans: two entries are lines of one decision when their names
    differ, they say no other duration (permanent, time-bound) and lie within DECISION_WINDOW of each other - the
    nearest first (then the earliest, then by their marks); a decision holds no two entries of one name, and no entry
    more than DECISION_WINDOW after its first. (Only entries that close are compared: as quick for a thousand as for
    ten.)"""
    order = sorted(members, key=lambda e: (facts[e]["at"], e))
    edges = []
    for n, e in enumerate(order):
        for f in order[n + 1:]:
            gap = facts[f]["at"] - facts[e]["at"]
            if gap > DECISION_WINDOW:
                break
            lasts = {facts[e]["lasts"], facts[f]["lasts"]} - {""}
            if facts[e]["said"] != facts[f]["said"] and len(lasts) <= 1:
                edges.append((gap, facts[e]["at"], e, f))
    edges.sort()
    of = {e: [e] for e in order}
    for _gap, _at, e, f in edges:
        if of[e] is of[f]:
            continue
        joined = of[e] + of[f]
        names = [facts[x]["said"] for x in joined]
        times = [facts[x]["at"] for x in joined]
        if len(set(names)) < len(names) or len({facts[x]["lasts"] for x in joined} - {""}) > 1 \
                or max(times) - min(times) > DECISION_WINDOW:
            continue
        for x in joined:
            of[x] = joined
    out, done = [], set()
    for e in order:
        if id(of[e]) not in done:
            done.add(id(of[e]))
            out.append(sorted(of[e], key=lambda x: (facts[x]["at"], x)))
    return out


def _decision_record(members: list[str], facts: dict[str, dict], known: set[str]) -> dict:
    """A decision as role_decisions keeps it: its mark - that of its earliest entry known before (what the alert
    holds), else a new one -, its entries with their names and times, the day of its first entry, and what it gave to
    whom (each part the same whichever entry told it first)."""
    first = facts[members[0]]
    was = [e for e in members if e in known]
    mark = facts[min(was, key=lambda e: (facts[e]["at"], e))]["mark"] if was else \
        _short(("bare|" if first["bare"] else "") + "|".join(members))
    given = [facts[e]["given"] for e in members]
    roles = sorted({g.get("role") or UNNAMED_ROLE for g in given})
    lasts = sorted({facts[e]["lasts"] for e in members} - {""})
    to = {k: v for g in given for k, v in (g.get("to") or {}).items()}
    return {"id": mark, "what": first["what"], "at": first["at"].isoformat(), "day": f"{first['at'].astimezone():%Y-%m-%d}",
            "said": [facts[e]["said"] for e in members], "lasts": lasts[0] if lasts else "", "entries": list(members),
            "times": [facts[e]["at"].isoformat() for e in members], "role": roles[0],
            "eligible": any(g.get("eligible") for g in given), "scoped": any(g.get("scoped") for g in given),
            "to": dict(sorted(to.items())[:RECEIVERS_KEPT]), "factors": worst_rating(g.get("factors") for g in given),
            # (what the day's alert says of it: whose account, from where, by which activities, to which application)
            "own": any(g.get("own") for g in given),
            **{part: sorted({x for g in given for x in g.get(part) or []})[:limit]
               for part, limit in (("from", ATTACKER_KEPT * 2), ("activities", 20), ("apps", 20))},
            **({"bare": True} if first["bare"] else {})}


def _line_of_let_go(at: datetime, what: str, said: str, lasts: str, near: dict) -> bool:
    """Is an entry (its time, what it decided, its name, its duration) a further line of a decision let go (``near``:
    {day: [[what, its first entry's time, its entries' names, its duration], ...]} - decide): one it would have been
    paired with (_paired: another name, no other duration, within DECISION_WINDOW of its first entry)? Of its day or
    the day before (a decision is of the day of its first entry)."""
    if not what:
        return False
    days = (f"{at.astimezone():%Y-%m-%d}", f"{(at - timedelta(days=1)).astimezone():%Y-%m-%d}")
    return any(w == what and said not in names and len({lasts, was} - {""}) <= 1
               and timedelta(0) <= at - first <= DECISION_WINDOW
               for day in days for w, first, names, was in near.get(day) or [])


def decide(entries: list[dict], seen: list[dict], cuts: dict | None = None, rated: dict | None = None,
           near: dict | None = None) -> Decided:
    """Which decision each of an actor's role entries belongs to (Decided) - made from every entry of the actor known,
    those of the scans before (``seen``: the decisions kept, rebuilt in place) and the scan's: the same however the
    entries fell across scans and whichever was read first (_paired). An entry that does not name the role and who
    got it (_decision) is one of its own, with no mark; a change of PIM settings is none. A decision is of the day of
    its first entry - an assignment logged a few seconds either side of midnight is one alert, that of its first
    entry, whichever was read first.

    Its mark is that of its earliest entry the scans before knew (what the alert holds) - one of entries none of whom
    was known is a new one (``new``): the next assignment brings a dismissed alert back, the late second entry of one
    the alert holds does not, nor a new pairing of entries it holds.

    Of each day the latest DECISIONS_KEPT decisions are kept, by their first entry; the entries before the first of
    them are let go, and where that is is kept (``cuts``: {day: (time, entry mark)}, updated in place): one of them
    read again - or one before it that was never read - is counted already ("more than"), never new (``beyond``). So is
    the later line of a decision let go, read after it was let go - PIM's note delivered late, after where what is kept
    begins: of the decisions let go, those whose first entry lies within DECISION_WINDOW before that are kept for it
    (``near``: see _line_of_let_go, updated in place). ``rated``: id(entry) -> its rating."""
    cuts = {} if cuts is None else cuts
    near = {} if near is None else near
    rated = rated or {}
    facts: dict[str, dict] = {}  # entry mark -> its time, name, duration, what it decided, its decision's mark ...
    for d in seen:
        given = {k: d[k] for k in ("role", "eligible", "scoped", "to", "factors", "own", "from", "activities", "apps")
                 if k in d}
        # (entries, names and times: one each - _decision_kept - and so as decide made them)
        for e, said, at in zip(d["entries"], d["said"], d["times"]):
            if e not in facts:
                facts[e] = {"at": parse_time(at), "said": said, "lasts": _lasts_of(said),
                            "what": "" if d.get("bare") else d["what"], "mark": d["id"], "given": given,
                            "bare": bool(d.get("bare"))}
    known = set(facts)
    out = Decided()
    read: dict[int, str] = {}  # id(entry) -> its mark
    for a in sorted(entries, key=lambda a: (a["activityDateTime"], str(a.get("id")))):
        if pim_setting(a) is not None:
            continue
        e = _entry_id(a)
        if e not in facts:
            at = parse_time(a["activityDateTime"])
            cut = cuts.get(f"{at.astimezone():%Y-%m-%d}")
            decided = _decision(a)
            what = _short(json.dumps([_family(a), decided])) if decided else ""
            if cut is not None and (at, e) < cut or _line_of_let_go(at, what, _said(a), _lasts(a), near):
                out.beyond.add(id(a))
                continue
            facts[e] = {"at": at, "said": _said(a), "lasts": _lasts(a), "mark": None, "bare": not decided,
                        "what": what, "given": _given_facts(a, rated.get(id(a)))}
        read[id(a)] = e
    first_made: dict[str, dict] = {}  # (an entry of the scan let go below: its decision as first made)
    while True:
        by_what: dict[str, list[str]] = defaultdict(list)
        for e, f in facts.items():
            by_what[f["what"]].append(e)
        records = [_decision_record(members, facts, known) for what, group in sorted(by_what.items())
                   for members in ([[e] for e in sorted(group)] if not what else _paired(group, facts))]
        if not first_made:
            first_made = {e: r for r in records for e in r["entries"]}
        by_day: dict[str, list[dict]] = defaultdict(list)
        for r in records:
            by_day[r["day"]].append(r)
        over = {day: rs for day, rs in by_day.items() if len(rs) > DECISIONS_KEPT}
        if not over:
            break
        for day, rs in over.items():
            ordered = sorted(rs, key=lambda r: (facts[r["entries"][0]]["at"], r["entries"][0]))
            first = ordered[len(ordered) - DECISIONS_KEPT]["entries"][0]
            boundary = (facts[first]["at"], first)
            cuts[day] = max(cuts.get(day, boundary), boundary)
            for r in ordered[:len(ordered) - DECISIONS_KEPT]:
                out.cut_worst[day] = worst_rating([out.cut_worst.get(day), r.get("factors")])
                began = facts[r["entries"][0]]["at"]
                if r["what"] and not r.get("bare") and began >= cuts[day][0] - DECISION_WINDOW:
                    near.setdefault(day, []).append([r["what"], began, list(r["said"]), r["lasts"]])
                for e in r["entries"]:
                    if (facts[e]["at"], e) < boundary:
                        del facts[e]
            # (of those let go, what a line read later can still be of: DECISION_WINDOW before where the kept begin)
            near[day] = sorted({(n[1], n[0]): n for n in near.get(day, [])
                                if n[1] >= cuts[day][0] - DECISION_WINDOW}.values(),
                               key=lambda n: (n[1], n[0]))[-DECISIONS_KEPT:]
    final = {e: r for r in records for e in r["entries"]}
    for a_id, e in read.items():
        r = final.get(e) or first_made[e]
        if not r.get("bare"):
            out.marks[a_id] = r["id"]
        out.days[a_id] = r["day"]
        if not known & set(r["entries"]):
            out.new.add(a_id)
    seen[:] = records
    return out


def decision_days(groups: dict, kept: dict[str, list[dict]], role_days: dict, failed=None) -> Decided:
    """The decision of each role entry of a scan (decide) - and each entry moved to the alert of its decision, the day
    of the decision's first entry: an assignment logged a few seconds either side of midnight is one alert. One before
    where what is kept of its day begins, and not known, is counted already: it is no row of an alert. ``groups``
    ((rule, actor, day) -> its entries, scored), ``kept`` ({"actor|day": the decisions the scans before saw}) and
    ``role_days`` (where what is kept of a day begins: "cut") are updated in place. What was kept of an actor that
    cannot be used is let go (``failed``: told the actor) - the entries are decided as if nothing was kept: it never
    ends the scan."""
    out = Decided()
    for who in sorted({who for rid, who, _day in groups if rid == "role_assignment"}):
        items = [(key[2], item) for key in [k for k in groups if k[0] == "role_assignment" and k[1] == who]
                 for item in groups.pop(key)]
        rated = {id(item[0]): item[2] for _day, item in items}
        try:
            seen = [dict(d) for key in [k for k in kept if k.rsplit("|", 1)[0] == who] for d in kept[key]]
            cuts, near = {}, {}
            for key, day_kept in role_days.items():
                if key.rsplit("|", 1)[0] == who and day_kept.get("cut"):
                    cuts[key.rsplit("|", 1)[1]] = (parse_time(day_kept["cut"][0]), day_kept["cut"][1])
                    near[key.rsplit("|", 1)[1]] = [[w, parse_time(t), list(s), l]
                                                   for w, t, s, l in day_kept.get("cut_near") or []]
            before = dict(cuts)
            got = decide([item[0] for _day, item in items], seen, cuts, rated, near)
        except Exception:  # noqa: BLE001
            if failed is None:
                raise
            failed(who)
            for memory in (kept, role_days):
                for key in [k for k in memory if k.rsplit("|", 1)[0] == who]:
                    del memory[key]
            seen, cuts, near, before = [], {}, {}, {}
            got = decide([item[0] for _day, item in items], seen, cuts, rated, near)
        for key in [k for k in kept if k.rsplit("|", 1)[0] == who]:
            del kept[key]
        for part in ("marks", "days"):
            getattr(out, part).update(getattr(got, part))
        out.new |= got.new
        out.beyond |= got.beyond
        for day, item in items:
            if id(item[0]) not in got.beyond:
                groups.setdefault(("role_assignment", who, got.days.get(id(item[0]), day)), []).append(item)
        for d in seen:
            kept.setdefault(f"{who}|{d['day']}", []).append(d)
        for day, (at, e) in cuts.items():
            if before.get(day) != (at, e):
                day_kept = role_days.setdefault(f"{who}|{day}", {})
                day_kept.update({"cut": [at.isoformat(), e], "beyond": True,
                                 "cut_worst": worst_rating([day_kept.get("cut_worst"), got.cut_worst.get(day)]),
                                 "cut_near": [[w, t.isoformat(), s, l] for w, t, s, l in near.get(day) or []]})
    return out


RECEIVERS_KEPT = 20  # who got a role, named per decision in what the scans before saw
CHANGE_ADVICE = ("Verify the change was planned and made by the right person. Revert it and investigate the "
                 "initiating account if not.")
UNNAMED_ROLE = "a role the log does not name"  # (role_day: an entry that names none rates the day, and is told)


def _role_weight(text: str) -> tuple[int, str]:
    """Roles that matter most first: a top directory role, a role that hands out access to an Azure resource."""
    name = text.split(" on ")[0].lower()
    return (0 if name in TOP_ROLES or name in GRANTING_ROLES else 1, text.lower())


def role_day(who: str, day: str, items: list[tuple[dict, int, list]], records: list[dict],
             earlier: dict) -> dict | None:
    """What the role alert of an actor and day tells - of every decision it holds, not only of those this scan read:
    the alert store keeps the rows of the scans before, and the title, summary and fields of the latest finding as
    high as the one before. None for no entry (an entry that names no role is told as UNNAMED_ROLE: it rates the day).

    The decisions of the day (``records``: what decide kept of them, this scan's entries among them) are what is
    counted and named; an entry that names nobody who got it ("bare") is one of its own - those of one role, given the
    same way, are one -, unless a decision of the same role, given the same way, names who got it. ``earlier``
    ({"actor|day": what the scans before saw}) is kept across scans and updated in place: whether the actor gave a
    role to themselves, the entries' names, the applications they were done to, the roles whose PIM settings were
    changed (a day the version before filed under the role assignments: _scan) - and whether there were more decisions
    than DECISIONS_KEPT ("beyond", decision_days): the count then says "more than". ``factors``: the worst rating of the
    day's entries, with its reasons, kept as the day's ("worst": worst_rating) - without the points for a known
    attacker address, which the day is given once (rate_the_day). Each part is the same however the day's entries fell
    across scans."""
    seen = earlier.get(f"{who}|{day}") or {}
    attacker = _day_rating(seen)[1]
    # the roles whose PIM settings were changed: by name, of more than SETTING_ROLES_KEPT the first by name
    settings = set(seen.get("settings") or []) | {_role_text(a) or "a role" for a, _, _ in items
                                                  if pim_setting(a) is not None}
    settings_beyond = bool(seen.get("settings_beyond")) or len(settings) > SETTING_ROLES_KEPT
    settings = sorted(settings)[:SETTING_ROLES_KEPT]
    records = [r for r in records if r.get("day", day) == day]
    # the day's worst: of its decisions as they are now (one moved to the day before - its first entry read late -
    # rates that day), of those let go (decide: "cut_worst") and of its changes of PIM settings
    settings_worst = worst_rating([f for a, _, f in items if pim_setting(a) is not None]
                                  + [seen.get("settings_worst")])
    worst = worst_rating([r.get("factors") for r in records] + [seen.get("cut_worst"), settings_worst])
    beyond = bool(seen.get("beyond"))
    # whose account, by which activities, to which applications, from when: of its decisions as they are now, and of
    # its changes of PIM settings (kept apart: "settings_...")
    own = any(r.get("own") for r in records)
    settings_activities = sorted(set(seen.get("settings_activities") or []) | {
        str(a.get("activityDisplayName") or "") for a, _, _ in items if pim_setting(a) is not None} - {""})[:20]
    activities = sorted({x for r in records for x in r.get("activities") or []} | set(settings_activities))[:20]
    apps = sorted({x for r in records for x in r.get("apps") or []})[:50]
    settings_first = min([parse_time(a["activityDateTime"]) for a, _, _ in items if pim_setting(a) is not None]
                         + ([parse_time(seen["settings_first"])] if seen.get("settings_first") else []), default=None)
    first = min([parse_time(r["at"]) for r in records] + ([settings_first] if settings_first else []), default=None)
    earlier[f"{who}|{day}"] = {**{k: v for k, v in seen.items() if k not in ("given", "first", "own")},
                               "own": own, "activities": activities, "beyond": beyond, **({"apps": apps} if apps else {}),
                               **({"first": first.isoformat()} if first else {}),
                               **({"settings": settings} if settings else {}),
                               **({"settings_beyond": True} if settings_beyond else {}),
                               **({"settings_worst": settings_worst} if settings_worst else {}),
                               **({"settings_activities": settings_activities} if settings_activities else {}),
                               **({"settings_first": settings_first.isoformat()} if settings_first else {}),
                               **_day_rated(worst, attacker)}
    decided = [r for r in records if not r.get("bare")]
    bare: dict[tuple, dict] = {}  # (entries naming nobody: one per role, given the same way)
    for r in sorted((r for r in records if r.get("bare")), key=lambda r: (r["at"], r["id"])):
        item = bare.setdefault((r.get("role") or UNNAMED_ROLE, bool(r.get("eligible"))),
                               {"role": r.get("role") or UNNAMED_ROLE, "eligible": bool(r.get("eligible")),
                                "scoped": False, "lasts": "", "to": {}, "factors": []})
        item["scoped"] = item["scoped"] or bool(r.get("scoped"))
        item["lasts"] = item["lasts"] or r.get("lasts") or ""
        item["to"] = dict(sorted({**item["to"], **(r.get("to") or {})}.items())[:RECEIVERS_KEPT])
        item["factors"] = worst_rating([item["factors"], r.get("factors")])
    if not records:
        return None  # (only changes of PIM settings: told as the version before told them)

    def covered(v: dict) -> bool:  # (an entry naming nobody, of a decision that names who got it)
        same = [d for d in decided
                if (d.get("role"), bool(d.get("eligible"))) == (v.get("role"), bool(v.get("eligible")))]
        named = {to for d in same for to in (d.get("to") or {}).values()}
        return bool(same) and set((v.get("to") or {}).values()) <= named
    shown = decided + [v for v in bare.values() if not covered(v)]
    eligible_only = all(v.get("eligible") for v in shown)

    def told(v: dict) -> str:
        how = [word for word, on in (("eligible", v.get("eligible") and not eligible_only), ("scoped", v.get("scoped")),
                                     ("time-bound", v.get("lasts") == "timebound")) if on]
        to = linkify.cut_list(sorted(set((v.get("to") or {}).values())), 300) or "an account"
        return f"{v.get('role')}" + (f" ({', '.join(how)})" if how else "") + f" for {to}"
    times = Counter(told(v) for v in shown)
    listed = [text + ("" if n == 1 else ", twice" if n == 2 else f", {n} times") for text, n in sorted(times.items())]
    count = len(shown)
    roles = sorted({str(v.get("role")) for v in shown}, key=lambda r: (r == UNNAMED_ROLE, *_role_weight(r)))
    if count == 1 and not beyond:
        # the title names who gave which role to whom; the summary tells the rest (said once - the fields Roles and
        # Done to name them again: the details card makes its links from them)
        v = shown[0]
        title = (f"Admin role {'eligibility given' if v.get('eligible') else 'assigned'} by {who}: {v.get('role')} for "
                 f"{linkify.cut_list(sorted(set((v.get('to') or {}).values())), 160) or 'an account'}")
        how = [word for word, on in (("permanent", v.get("lasts") == "permanent"),
                                     ("time-bound", v.get("lasts") == "timebound"), ("scoped", v.get("scoped"))) if on]
        said = ("Given" + (" to their own account" if own else "") + f" on {day}"
                + (f" ({', '.join(how)})" if how else "") + ".")
    else:
        more = "more than " if beyond else ""
        title = (f"{more.capitalize()}{count} admin role {'eligibilities given' if eligible_only else 'assignments'} "
                 f"by {who}: {linkify.cut_list(roles, 160)}")
        head = (f"{who} gave {more}{_counted(count, 'admin role eligibility', 'admin role eligibilities')}"
                if eligible_only else f"{who} made {more}{_counted(count, 'role assignment')}")
        said = (f"{head} on {day}: " + linkify.cut_list(listed, 500, "; ")
                + (" - among them their own account" if own else "") + ".")
    if settings:
        said += (f" Also changed the PIM settings of {'more than ' if settings_beyond else ''}"
                 f"{_counted(len(settings), 'role')}: {linkify.cut_list(settings, 200)}.")
    accounts = {to for v in shown for to in (v.get("to") or {}).values() if "@" in to and not to.endswith(")")}
    return {"title": title, "summary": said, "roles": sorted(set(roles) - {UNNAMED_ROLE}),
            "accounts": sorted(accounts - {who.lower()}), "apps": apps,
            "activities": activities, "factors": [tuple(x) for x in worst]}


# ---- the rating of a role or settings alert: that of its day, however the day's entries fall across scans ----
# The alert store keeps the title and summary of the finding rated highest, and only the latest tell of the whole day:
# each finding of the day is rated as the day so far - the worst of its changes, then once the points for a known
# attacker address. Both are kept apart (a rating kept with the points inside would count them twice, or compare a day
# with them to a scan without them), and each is the same whatever order the entries were read in.
ATTACKER_KEPT = 4  # known attacker addresses kept per day: as many as the alert names


def worst_rating(ratings) -> list[list]:
    """The worst of ``ratings`` (each a rating's reasons, [points, text] each; none: left out): the highest score - of
    equal scores the one whose reasons come last as text, the same whatever order they were read in. [] for none."""
    worst = None
    for reasons in ratings:
        if not reasons:
            continue
        reasons = [[int(points), str(text)] for points, text in reasons]
        if worst is None or (_rated(reasons), json.dumps(reasons)) > (_rated(worst), json.dumps(worst)):
            worst = reasons
    return worst or []


def _attacker_reason(addresses: dict[str, str]) -> tuple[int, str]:
    """The points for a known attacker address ({address: what it was used in}), and why: the first address named."""
    first = min(addresses)
    return ATTACKER_ADDRESS_POINTS, f"Made from a known attacker address: {first} - {addresses[first]}"


def _day_rating(day: dict) -> tuple[list[list], dict[str, str]]:
    """What a role or settings day kept says of its rating: the worst rating of its changes ("worst"), and the known
    attacker addresses they were made from ("attacker")."""
    return [list(x) for x in day.get("worst") or []], dict(day.get("attacker") or {})


def _day_rated(worst: list[list], attacker: dict[str, str]) -> dict:
    """The rating a role or settings day keeps: the worst of its changes, the attacker addresses (when any)."""
    return {"worst": [list(x) for x in worst], **({"attacker": dict(attacker)} if attacker else {})}


def remembered_role_finding(who: str, day: str, told: dict, kept: dict, name: str) -> Finding:
    """The role alert of an actor and day as role_day tells it from what the scans before kept (``told``, ``kept``) - a
    scan that read none of its entries (DirectoryAuditPlugin._remembered_days): no evidence row, nothing new."""
    score = _rated(told["factors"])
    done_to = list(told["accounts"])
    try:
        first = parse_time(kept["first"])
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        first = datetime.combine(date.fromisoformat(day), datetime.min.time()).astimezone()
    return Finding(
        key=f"diraudit|role_assignment|{who}|{day}", rule_id="role_assignment", severity=severity_for(score),
        score=score, factors=list(told["factors"]), title=told["title"] or f"{name}: {who}", summary=told["summary"],
        occurred_at=first,
        fields={"Initiated by": who, "Activities": ", ".join(told["activities"]), "Roles": ", ".join(told["roles"]) or "-",
                **({"Done to": ", ".join(done_to[:10]) + (" ..." if len(done_to) > 10 else "")} if done_to else {})},
        subjects=_subject(who) + done_to + [f"app:{n}" for n in told.get("apps") or []], evidence=[],
        recommendation=CHANGE_ADVICE, links=[("Open audit logs", AUDIT_URL)], new_entries_reopen=False)


# ---- the alert of an actor's changes of a day (a week) under the other WATCHLIST rules: of the whole day ----
WATCH_COUNTED = 200     # changes of an actor's day (week) counted one by one; beyond that the alert says "more than"
WATCH_NAMES_KEPT = 50   # activities and roles of a day remembered by name
WATCH_DONE_TO_KEPT = 11  # accounts the day's changes were done to, the first by name (the alert names 10, "..." more)
WATCH_DAYS_KEPT = 2000  # actors' days remembered: of more, the oldest days are let go first


def _utc_text(value: str) -> str:
    """An entry's time as the scans keep it: in UTC, as such times sort as text."""
    return parse_time(value).astimezone(timezone.utc).isoformat()


def watch_day(kept: dict | None, who: str, items: list[tuple[dict, int, list]]) -> dict:
    """What the alert of an actor's day (week) under one of the WATCHLIST rules says - of every change of it, not only
    of those this scan read (watch_days, by "rule|actor|day"): ``kept`` - what the scans before remembered of it (None:
    nothing) - with this scan's ``items`` ((entry, score, reasons)) added. The changes counted, each once ("ids": those a
    later scan may read again - watch_days_kept lets the others go; up to WATCH_COUNTED, beyond that the count says
    "more than" and no id is held), the worst rating of them ("worst": worst_rating - without the points for a known
    attacker address, which rate_the_day gives the day once: "attacker"), their activities and roles, the first
    accounts they were done to, the newest change (whose targets the summary names), the earliest change and the local
    days they were made on. Each part is the same however the day's entries fell across scans."""
    day = {"count": 0, "beyond": False, "ids": {}, "first": None, "worst": [], "activities": [], "roles": [],
           "done_to": [], "newest": None, "days": [], **json.loads(json.dumps(kept or {}))}
    entries = [a for a, _, _ in items]
    for a in entries:
        mark, at = _entry_id(a), _utc_text(a["activityDateTime"])
        if not day["beyond"] and mark not in day["ids"]:
            day["count"] += 1
            day["ids"][mark] = at
        day["first"] = min(day["first"] or at, at)
        newest = [at, str(a.get("id") or ""), _targets(a)]
        if day["newest"] is None or newest[:2] > day["newest"][:2]:
            day["newest"] = newest
    if day["count"] > WATCH_COUNTED:
        day["beyond"], day["ids"] = True, {}
    day["worst"] = worst_rating([day["worst"], *(f for _, _, f in items)])
    day["activities"] = sorted(set(day["activities"]) | {a.get("activityDisplayName", "") for a in entries})[
        :WATCH_NAMES_KEPT]
    day["roles"] = sorted(set(day["roles"]) | ({_role_text(a) for a in entries} - {""}))[:WATCH_NAMES_KEPT]
    day["done_to"] = sorted(set(day["done_to"]) | set(_done_to(entries, who)))[:WATCH_DONE_TO_KEPT]
    day["days"] = sorted(set(day["days"]) | {f"{parse_time(a['activityDateTime']).astimezone():%Y-%m-%d}"
                                             for a in entries})[-7:]
    return day


def _period_end(period: str) -> str:
    """The last local day of a day ('2026-11-03') or a week ('2026-W45') the scans keep something of."""
    if "-W" in period:
        year, _, week = period.partition("-W")
        return date.fromisocalendar(int(year), int(week), 7).isoformat()
    return date.fromisoformat(period).isoformat()


def watch_days_kept(days: dict, keep_from: str, owed: list, now: datetime) -> dict:
    """The actors' days (watch_days) of which an entry can still be read, or a known attacker address can still rate
    the alert (as long as the role days are kept: KEPT_DAYS after the day or week ended) - of more than
    WATCH_DAYS_KEPT, the oldest first. Of each, the marks of the changes counted only of those a later scan may
    read again: from ``keep_from`` on (the overlap before the bookmark) or within what earlier scans owe (``owed``,
    audit_backlog) - an entry before that is never read again."""
    since = (now.astimezone().date() - timedelta(days=KEPT_DAYS)).isoformat()
    spans = [(_utc_text(a), _utc_text(b)) for a, b in owed]
    kept = sorted((end, k) for k in days if (end := _period_end(k.rpartition("|")[2])) >= since)
    out = {}
    for _end, k in kept[-WATCH_DAYS_KEPT:]:
        day = dict(days[k])
        day["ids"] = {m: at for m, at in (day.get("ids") or {}).items()
                      if at >= keep_from or any(a <= at <= b for a, b in spans)}
        out[k] = day
    return out


def watch_finding(rid: str, who: str, period: str, day: dict, name: str, entries: list[dict],
                  count: int | None = None) -> Finding:
    """The alert of an actor's day (week) under a WATCHLIST rule, told by what the day as kept says (watch_day):
    ``entries`` - the day's entries this scan read - are its evidence (none: a scan that read none of them, made again
    from what was kept for a known attacker address - it brings back nothing the alert holds). ``count``: the changes
    counted otherwise (the secrets read in a week: _week_reads)."""
    if count is None and day["beyond"]:
        count, changes = WATCH_COUNTED + 1, f"more than {WATCH_COUNTED} changes"
    else:
        count = day["count"] if count is None else count
        changes = _counted(count, "change")
    roles, done_to = day["roles"], day["done_to"]
    factors = [tuple(x) for x in day["worst"]]
    score = _rated(factors)
    targets = (day["newest"] or ["", "", "-"])[2]
    said = (f"{who} made {changes} {'in week' if '-W' in period else 'on'} {period}: "
            f"{', '.join(day['activities'])}. Targets: {targets}" + (" ..." if count > 1 else ""))
    apps = [n.lower() for n in _app_names(entries)] if rid in APP_TARGET_RULES else []
    rows = sorted(entries, key=lambda a: (a["activityDateTime"], str(a.get("id"))), reverse=True)[:EVIDENCE_ROWS]
    return Finding(
        key=f"diraudit|{rid}|{who}|{period}", rule_id=rid, severity=severity_for(score), score=score, factors=factors,
        title=f"{name}: {who}" + (f" ({', '.join(roles[:3])})" if roles else ""),
        summary=said,
        occurred_at=parse_time(day["first"]),
        fields={"Initiated by": who, "Activities": ", ".join(day["activities"]), "Roles": ", ".join(roles) or "-",
                **({"Done to": ", ".join(done_to[:10]) + (" ..." if len(done_to) > 10 else "")} if done_to else {})},
        # everybody it is about: who did it, the accounts it was done to, the application it was done to (the store
        # keeps those of every finding of it)
        subjects=_subject(who) + sorted(set(done_to) | set(_done_to(entries, who))) + [f"app:{n}" for n in apps],
        evidence=[{
            "Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
            "Activity": a.get("activityDisplayName", ""),
            "Category": a.get("category", ""),
            "Initiated by": _initiator(a),
            "Targets": _targets(a),
            "Correlation ID": a.get("correlationId", ""),
            "Audit ID": a.get("id", ""),
        } for a in rows],
        recommendation=CHANGE_ADVICE,
        links=[("Open audit logs", AUDIT_URL)],
        # the next secret added, policy changed by the same actor that day is a decision of its own; help-desk
        # routine (keys read, passwords reset) stays one reminder per person and week; nothing comes back for a day
        # made again from what was kept
        new_entries_reopen=rid not in ROUTINE_RULES and bool(entries),
    )


def _made_from(records: list[dict] | None) -> list[dict]:
    """Where the decisions of a role day were made from (decide keeps each entry's address), as entries rate_the_day
    reads: a decision whose entry from a known attacker address was read by a scan before - on the day after, too,
    when the decision's first entry was read late - rates the day as one scan of it does."""
    return [{"initiatedBy": {"user": {"ipAddress": address}}} for r in records or [] for address in r.get("from") or []]


def rate_the_day(f: Finding, day: dict, entries: list[dict], hostile: dict[str, str],
                 acted: dict[str, str] | None = None) -> None:
    """Rate a role or settings finding as its day: the worst rating of the day's changes (as role_day or
    role_settings_finding rated it) and - once - the points for a known attacker address, when any change of the day
    was made from one, or its actor acted from one that day - in whatever entry, one no check watches too: the entries
    of PIM often name no address themselves (``hostile``: {address: what it was used in}, as known now; ``entries``:
    the day's entries this scan read; ``acted``: the known attacker addresses the actor acted from that day, as the
    scans kept them - see acted_hostile). The addresses are kept in ``day`` (what the scans before kept of it, updated in place): a later scan
    that reads none of those changes rates the day so too. However the day's entries fall across scans - and a scan
    reads the overlap before its bookmark again -, the finding is rated as one scan of the whole day rates it: score,
    level, reasons, title and summary agree."""
    attacker = _day_rating(day)[1]
    for a in entries:
        address = str(((a.get("initiatedBy") or {}).get("user") or {}).get("ipAddress") or "").strip()
        if address in hostile:
            attacker[address] = hostile[address]
    attacker.update(acted or {})
    if not attacker:
        return
    attacker = {address: attacker[address] for address in sorted(attacker)[:ATTACKER_KEPT]}
    day["attacker"] = attacker
    f.fields["Known attacker address"] = "; ".join(f"{address} - {said}" for address, said in attacker.items())
    f.factors = list(f.factors) + [_attacker_reason(attacker)]
    f.score = _rated(f.factors)
    f.severity = severity_for(f.score)


#: the addresses an account acted from on a day kept (acted_addresses): those it acted from last, as many as a day of an
#: attacker's many addresses needs to name ATTACKER_KEPT of them, whichever scan read them
ADDRESSES_KEPT = 10
#: the accounts' days kept so: of more, the oldest days are let go first - of a day, the accounts that acted earliest
ACTED_DAYS_KEPT = 2000
_ACTED_CUT_SAID: set[str] = set()  # (the folders of the watch whose acted_addresses were cut: said in the log already)


def acted_hostile(ctx, audits: list[dict], hostile: dict[str, str],
                  addresses: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    """{"actor|day": {address: what it was used in}} - the known attacker addresses an account acted from on a day, in
    whatever entry: those of this scan added to what the scans before kept (as long as the role days are kept). A role
    day is rated by it, so that it does not matter which scan read the entry that names the address, nor whether the
    address was known to be an attacker's when it was read: the addresses each account acted from on a day are kept
    and each is taken once it is known - ``addresses`` ({"actor|day": {address: the time of the latest entry from
    it}}: acted_addresses as _kept read it, updated in place and kept): of each account's day the ADDRESSES_KEPT it
    acted from last, by the times of the entries, whichever scan read them; of more than ACTED_DAYS_KEPT accounts'
    days, the oldest days are let go first - of a day, the accounts whose latest entry is the earliest (said in the
    log once). Of more than ATTACKER_KEPT known ones, those first in order are kept (as rate_the_day names them),
    whichever were read first. What the scans before kept in a shape that cannot be read is let go, said once
    (_kept)."""
    kept = _kept(ctx, "acted_hostile")
    changed = moved = False
    for audit in audits:
        user = (audit.get("initiatedBy") or {}).get("user") or {}
        address = str(user.get("ipAddress") or "").strip()
        if not address:
            continue
        try:
            at = parse_time(audit["activityDateTime"])
            key = f"{_initiator(audit)}|{at.astimezone():%Y-%m-%d}"
        except (KeyError, TypeError, ValueError):
            continue
        of_day, when = addresses.get(key, {}), at.isoformat()   # (in UTC, as kept: such times sort as text)
        if when > of_day.get(address, ""):
            last = dict(sorted({**of_day, address: when}.items(), key=lambda kv: (kv[1], kv[0]))[-ADDRESSES_KEPT:])
            moved = moved or last != of_day
            addresses[key] = last
        if address in hostile:   # (known now: kept whatever its place among the addresses)
            changed = _take_hostile(kept, key, address, hostile[address]) or changed
    for key, of_day in addresses.items() if hostile else ():
        for address in of_day:
            if address in hostile:
                changed = _take_hostile(kept, key, address, hostile[address]) or changed
    recent, acted_from = _recent(kept), _recent(addresses)
    if len(acted_from) > ACTED_DAYS_KEPT:
        latest = sorted(acted_from, key=lambda k: (k.rpartition("|")[2], max(acted_from[k].values(), default=""), k))
        acted_from = {k: acted_from[k] for k in latest[-ACTED_DAYS_KEPT:]}
        if str(ctx.data_dir) not in _ACTED_CUT_SAID:
            _ACTED_CUT_SAID.add(str(ctx.data_dir))
            ctx.log.info("Of the addresses accounts acted from, the audit watch keeps those of %s accounts' days - of "
                         "more, the oldest days are let go: an address of theirs proven an attacker's later no longer "
                         "counts for their role alerts", f"{ACTED_DAYS_KEPT:,}")
    if changed or len(recent) != len(kept):
        ctx.state.set("acted_hostile", recent)
    if moved or len(acted_from) != len(addresses):
        ctx.state.set("acted_addresses", acted_from)
    return recent


def _take_hostile(kept: dict[str, dict[str, str]], key: str, address: str, said: str) -> bool:
    """Keep in ``kept`` (acted_hostile) that the account and day ``key`` acted from the known attacker ``address``: of
    more than ATTACKER_KEPT, the first in order. Whether that changed what is kept."""
    of_day = kept.get(key, {})
    if of_day.get(address) == said:
        return False
    first = sorted({*of_day, address})[:ATTACKER_KEPT]
    kept[key] = {a: said if a == address else of_day[a] for a in first}
    return address in first


# ---- what the role checks keep from one scan to the next: {"actor|day": ...} under each key of ROLE_MEMORY ----
#: kept as long as an entry of its day can still be read: the backlog reaches BACKLOG_DAYS back, and a decision's
#: first entry may lie on the day before
KEPT_DAYS = BACKLOG_DAYS + 1
_NEEDED, _OPTIONAL = object(), object()  # (a part of a record: without it the record says nothing / it may be missing)


class _Unreadable(ValueError):
    """A value kept by an earlier build, or damaged: not in the shape this build reads."""


def _day_text(value: str) -> str:
    """A day as the keys name it: '2026-11-03'."""
    if date.fromisoformat(value).isoformat() != value:
        raise ValueError(value)
    return value


def _day_key(value: str) -> str:
    """'actor|day'."""
    _day_text(value.rpartition("|")[2])
    return value


def _time_text(value: str) -> str:
    """A time the scans kept, in UTC: that of an entry they read - within 50 years of now (LONGEST). One further
    off is none of them, and to take it on (a decision's day, an alert's beginning) would be an error at the edge of the
    calendar later."""
    at = parse_time(value)
    if abs(at - datetime.now(timezone.utc)) > LONGEST:
        raise ValueError(value)
    return at.isoformat()


def _setting_kind(value: str) -> str:
    if value not in SETTING_SCORES:
        raise ValueError(value)
    return value


def _name_rank(value: list) -> list:
    """How a role named by a settings day ranks (role_settings_finding): [kind of change, its latest time]."""
    kind, at = value
    if not isinstance(kind, int) or isinstance(kind, bool) or not 0 <= kind <= 2:
        raise ValueError(value)
    return [kind, _time_text(at) if at else ""]


def _factors(value: list) -> list[list]:
    """A score's reasons, [points, text] each - all of them or none: a score with part of its reasons disagrees."""
    out = []
    for points, text in value:
        if not isinstance(points, int) or isinstance(points, bool) or not isinstance(text, str):
            raise ValueError(points)
        out.append([points, text])
    return out


def _attacker(value: dict) -> dict[str, str]:
    """A day's known attacker addresses: {address: what it was used in} - all of them or none."""
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise ValueError(value)
    return dict(value)


def _cut(value: list) -> list:
    """Where what is kept of a day begins: [time, entry mark] (decide, role_settings_finding)."""
    at, entry = value
    if not isinstance(entry, str):
        raise ValueError(value)
    return [_time_text(at), entry]


def _near_kept(value: list) -> list:
    """A decision let go close before where what is kept of its day begins: [what, the time of its first entry,
    [the names of its entries], its duration] (decide)."""
    what, at, said, lasts = value
    if not isinstance(what, str) or not isinstance(lasts, str) or not isinstance(said, list) \
            or not all(isinstance(s, str) for s in said):
        raise ValueError(value)
    return [what, _time_text(at), list(said), lasts]


_DECISION = {"id": (str, _NEEDED), "what": (str, _NEEDED), "at": (_time_text, _NEEDED), "day": (_day_text, _NEEDED),
             "said": ([str], []), "lasts": (str, ""), "entries": ([str], []), "times": ([_time_text], []),
             "role": (str, _OPTIONAL), "eligible": (bool, False), "scoped": (bool, False), "to": ({str: str}, {}),
             "factors": (_factors, []), "own": (bool, False), "from": ([str], []), "activities": ([str], []),
             "apps": ([str], []), "bare": (bool, False)}


def _decision_kept(value: dict) -> dict:
    """A decision as decide keeps it: its entries with their names and times - one each, or the decision cannot be
    read (its entries would be paired with the wrong names)."""
    lost: list[str] = []
    record = _readable(value, _DECISION, lost, "decision")
    if lost or not record["entries"] or len(record["said"]) != len(record["entries"]) \
            or len(record["times"]) != len(record["entries"]):
        raise ValueError(value)
    if not record["bare"]:
        record.pop("bare")
    return record


# the day's rating (rate_the_day): the worst of its changes and the attacker addresses
_WORST ={"worst": (_factors, _OPTIONAL), "attacker": (_attacker, _OPTIONAL)}
ROLE_MEMORY = {
    # (decide: a decision of an actor's role entries - its entries, each with its name and time, all three or none)
    "role_decisions": [_decision_kept],
    "role_given": {"own": (bool, False), "activities": ([str], []), "beyond": (bool, False),
                   "cut": (_cut, _OPTIONAL), "cut_near": ([_near_kept], []), "apps": ([str], []),
                   "first": (_time_text, _OPTIONAL),
                   "settings": ([str], []), "settings_beyond": (bool, False), "settings_worst": (_factors, []),
                   "settings_activities": ([str], []), "settings_first": (_time_text, _OPTIONAL),
                   "cut_worst": (_factors, []), **_WORST},
    "role_settings": {"roles": ({str: _setting_kind}, {}), "names": ([str], []), "ranks": ({str: _name_rank}, {}),
                      "quotes": ([{"role": (str, _NEEDED), "quote": (str, _NEEDED), "factors": (_factors, _NEEDED),
                                   "at": (_time_text, _NEEDED)}], []),
                      "judged": ({str: _time_text}, {}), "judged_cut": (_cut, _OPTIONAL),
                      "beyond": ([_setting_kind], []), "first": (_time_text, _OPTIONAL), **_WORST},
    "acted_hostile": {str: str},  # (acted_hostile: {address: what it was used in})
    # (acted_hostile: the addresses an account acted from that day, each with the time of its latest entry)
    "acted_addresses": {str: _time_text},
}


def _readable(value, shape, lost: list[str], where: str):
    """``value`` in ``shape``: a type; a function that returns the value or raises; [shape] (a list); {key shape:
    shape} (a mapping: one entry, its key a type or function); or a record {name: (shape, default)}. What cannot be
    read in a list or a mapping is left out; a part of a record is its default instead - or the record cannot be read
    (_NEEDED), or it is left out (_OPTIONAL). Each is named in ``lost``; _Unreadable when ``value`` itself is not."""
    if isinstance(shape, type):
        if not isinstance(value, shape) or (shape is int and isinstance(value, bool)):
            raise _Unreadable(where)
        return value
    if isinstance(shape, (list, dict)) and not isinstance(value, type(shape)):
        raise _Unreadable(where)
    if isinstance(shape, list):
        out = []
        for n, item in enumerate(value):
            try:
                out.append(_readable(item, shape[0], lost, f"{where}[{n}]"))
            except _Unreadable:
                lost.append(f"{where}[{n}]")
        return out
    if isinstance(shape, dict) and len(shape) == 1 and callable(next(iter(shape))):
        (key_shape, item_shape), = shape.items()
        found = {}
        for key, item in value.items():
            try:
                name = _readable(key, key_shape, lost, where)
                found[name] = _readable(item, item_shape, lost, f"{where}/{key}")
            except _Unreadable:
                lost.append(f"{where}/{key}")
        return found
    if isinstance(shape, dict):
        record = {}
        for name, (part, default) in shape.items():
            if name in value:
                try:
                    record[name] = _readable(value[name], part, lost, f"{where}.{name}")
                    continue
                except _Unreadable:
                    if default is not _NEEDED:
                        lost.append(f"{where}.{name}")
            if default is _NEEDED:
                raise _Unreadable(where)
            if default is not _OPTIONAL:
                record[name] = default.copy() if isinstance(default, (list, dict)) else default
        return record
    try:
        return shape(value)
    # (a time beyond the calendar: Overflow; a record without a part a function reads: Lookup)
    except (TypeError, ValueError, LookupError, AttributeError, OverflowError) as exc:
        raise _Unreadable(where) from exc


def _kept(ctx: PluginContext, key: str) -> dict:
    """What the scans before kept under ``key`` (ROLE_MEMORY), in the shape this build writes. What cannot be read -
    kept by an earlier build, or damaged - counts as not kept, and only that part of it: the scan never fails on its
    own memory. It is said once, and let go."""
    raw, lost = ctx.state.get(key), []
    if raw is None:
        return {}
    try:
        kept = _readable(raw, {_day_key: ROLE_MEMORY[key]}, lost, key)
    except _Unreadable:
        kept, lost = {}, [key]
    if lost:
        ctx.log.warning("Not all of what the scans before kept as %s can be read; let go of %s", key,
                        ", ".join(lost[:5]) + (" ..." if len(lost) > 5 else ""))
        ctx.state.set(key, kept)
    return kept


def _a_time(value: str) -> str:
    """A time as kept, its text as it is - one parse_time reads, within 50 years of now (_time_text): what is
    reckoned from it (a scan's beginning, how long ago) is a date."""
    if not isinstance(value, str):
        raise ValueError(value)
    _time_text(value)
    return value


def _a_time_or_none(value):
    """A time as kept (_a_time), or None: not known."""
    return None if value is None else _a_time(value)


def _text_or_none(value):
    if value is not None and not isinstance(value, str):
        raise ValueError(value)
    return value


def _exclusion_groups(value: dict) -> dict:
    """The groups excluded from Conditional Access as kept (ca_exclusion_groups): {group id: {"name", "policies",
    "mfa"[, "via"]}} - or {group id: name}, as an earlier version kept them. All of them or none, each with all its
    parts (every version has written them; without "mfa" an add would be rated as one to a group that MFA still
    covers): a list that cannot be read is read again."""
    for gid, info in value.items():
        if not isinstance(gid, str) or not isinstance(info, (str, dict)) or isinstance(info, dict) and (
                not isinstance(info.get("name"), str) or not isinstance(info.get("via", ""), str)
                or not isinstance(info.get("mfa"), bool) or not isinstance(info.get("policies"), list)
                or not all(isinstance(p, str) for p in info["policies"])):
            raise ValueError(gid)
    return value


def _pipe_key(value: str) -> str:
    """'who|when' (a key the scans keep by person and week)."""
    if not isinstance(value, str) or "|" not in value:
        raise ValueError(value)
    return value


def _span(value: list) -> list:
    """[from, to]: a stretch of time (audit_backlog)."""
    start, end = value
    return [_a_time(start), _a_time(end)]


def _role_named(value: list) -> list:
    """The role an entry gave a group or took from it: [its name, its template id ('' not named)] (role_group_news)."""
    name, template = value
    if not isinstance(name, str) or not isinstance(template, str):
        raise ValueError(value)
    return [name, template]


def _held_kept(value) -> list | None:
    """The roles a gone group held, as the copy that listed it had them (role_groups_seen) - None: not read."""
    return None if value is None else _held_rows({"g": value})["g"]


def _rating_kept(value: dict) -> dict:
    """How a change told of was rated by what the group held (group_told: group_roles_rating), and the roles it was
    rated by ("held": what the alert told is said of them) - all of it or none."""
    points, text = value["factor"]
    if not isinstance(points, int) or isinstance(points, bool) or not all(
            isinstance(value[k], str) for k in ("field", "said")) or value["holds"] not in (True, False, None):
        raise ValueError(value)
    held = value["held"]
    return {"factor": [points, str(text)], "field": value["field"], "said": value["said"], "holds": value["holds"],
            "held": {"active": _held_kept(held["active"]), "eligible": _held_kept(held["eligible"]),
                     "at": _a_time_or_none(held["at"])}}


def _week_key(value: str) -> str:
    """'application|2026-W45' (consent_weeks): a week of the calendar after the last '|'."""
    year, sep, week = value.rpartition("|")[2].partition("-W")
    if not sep or len(year) != 4 or len(week) != 2:
        raise ValueError(value)
    date.fromisocalendar(int(year), int(week), 1)
    return value


def _grant_kind(value: str) -> str:
    if value not in ("application", "delegated"):
        raise ValueError(value)
    return value


def _seconds_or_none(value):
    """A number of seconds (or None: not known)."""
    if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool)):
        raise ValueError(value)
    return value


#: what the consent rule remembers of an application's week (consent_week)
_CONSENT_WEEK = {"first": (_a_time, _NEEDED), "actors": ([str], []), "more_actors": (bool, False),
                 "grants": ({_grant_kind: {_pipe_key: _a_time}}, {}), "ids": ([str], []),
                 "all_principals": (bool, False), "delegated": (bool, False), "application": (bool, False),
                 "user_consent": (bool, False), "alert": (bool, False),
                 "usage": ({str: {"at": (_a_time, _NEEDED), "perm": (str, ""), "used": ([str], []),
                                  "removed": (_seconds_or_none, None)}}, {})}


def _watch_key(value: str) -> str:
    """'rule|actor|2026-11-03' or 'rule|actor|2026-W45' (watch_days)."""
    rid, _, rest = value.partition("|")
    if rid not in WATCHLIST and rid not in ("partner_access", "tenant_changes") or "|" not in rest:
        raise ValueError(value)
    _period_end(rest.rpartition("|")[2])
    return value


def _newest(value: list) -> list:
    """The newest change of a watched day: [its time, its audit id, its targets as the summary names them]."""
    at, entry, targets = value
    if not all(isinstance(x, str) for x in (entry, targets)):
        raise ValueError(value)
    return [_a_time(at), entry, targets]


#: how an entry counted towards a mass deletion was made (_made_by: its alert's keys)
_MADE = {"at": (_a_time, _NEEDED), "by": (str, ""), "uid": (str, ""), "ip": (str, ""), "others": (bool, False)}
#: what the other rules remember of an actor's day (week): watch_day
_WATCH_DAY = {"count": (int, 0), "beyond": (bool, False), "ids": ({str: _a_time}, {}), "first": (_a_time, _NEEDED),
              "worst": (_factors, []), "activities": ([str], []), "roles": ([str], []), "done_to": ([str], []),
              "newest": (_newest, _OPTIONAL), "days": ([_day_text], []), "attacker": (_attacker, _OPTIONAL)}


#: a row of an alert's evidence as the scans keep it (deletions): what is sorted and listed is text
_ROW = {"Time": (str, _NEEDED), "Activity": (str, _NEEDED),
        **{name: (_text_or_none, _OPTIONAL) for name in ("Category", "Initiated by", "Targets", "Correlation ID",
                                                         "Audit ID")}}
#: what the scans keep (besides ROLE_MEMORY: _kept, and the copy of the role groups: role_copy), in the shape this build
#: reads (_readable) - each part as what reads it uses it: a time as a time, a count as a count. The version before
#: this one wrote the first ones; a part that cannot be used so - damaged, or written by another build - counts as not
#: kept (_clean_state). A part's default is what its reader takes for "not known" - read again (a count of failures,
#: "nested"), not rated by it (roles not read), not told again (a change told: its rating kept); a part whose default
#: would rate an alert otherwise has none - the record is let go, and what it held read again (assist_sp: without its
#: id, the support engineer's assignment would be rated as one by an application that is not Microsoft's)
STATE_SHAPES = {
    "checkpoint": _a_time,
    "app_owners": {str: _text_or_none},
    "support_cases": [{"id": (_text_or_none, None), "by": (str, _NEEDED), "at": (_a_time, _NEEDED)}],
    # (attacker: the known attacker addresses the day's alert was rated with - DirectoryAuditPlugin._remembered_deletions)
    "deletions": {_day_key: {"things": ({str: [str]}, {}), "hard": ([str], []), "rows": ([_ROW], []),
                             "first": (_a_time, _OPTIONAL), "made": ({str: _MADE}, _OPTIONAL),
                             "attacker": (_attacker, _OPTIONAL)}},
    "sensitive_reads": {_pipe_key: [str]},
    "tenant_names": {str: str},
    "sp_names": {str: str},
    "consent_granted": {str: str},  # (when each was first granted: compared with times as text)
    "consent_weeks": {_week_key: _CONSENT_WEEK},
    "watch_days": {_watch_key: _WATCH_DAY},
    "assist_sp": {"at": (_a_time, _NEEDED), "id": (_text_or_none, _NEEDED)},  # (id None: looked up, none found)
    "user_consent": {"at": (_a_time, _NEEDED), "allowed": (bool, _NEEDED)},
    "ca_exclusion_groups": {"at": (_a_time, _NEEDED), "groups": (_exclusion_groups, _NEEDED), "nested": (bool, False)},
    "audit_backlog": [_span],
    "told_line": {"line": (_a_time_or_none, None), "gaps": ([_span], [])},
    "group_told": {str: {"at": (_a_time, _NEEDED), "entries": ([str], []), "rating": (_rating_kept, _OPTIONAL)}},
    "role_group_news": {"roles": ({str: {"read": (_a_time, _NEEDED), "at": (_a_time_or_none, None),
                                         "groups": ([str], []), "give": (bool, True),
                                         "role": (_role_named, _OPTIONAL), "eligible": (bool, _OPTIONAL)}}, {}),
                        "created": ({str: _a_time}, {})},
    "role_groups_failed": {"at": (_a_time, _NEEDED), "streak": (int, 1), "refused": (bool, False)},
    "role_groups_seen": {"held": ({str: _a_time}, {}), "none": ({str: _a_time}, {}), "later": ({str: [_a_time]}, {}),
                         "gone": ({str: {"name": (str, _NEEDED), "at": (_a_time_or_none, None),
                                         "since": (_a_time, _NEEDED), "active": (_held_kept, None),
                                         "eligible": (_held_kept, None)}}, {})},
}
#: what a part that cannot be read counts as, where that is not "not kept": the line of what the version before read
#: is taken once - from a bookmark this version has moved since, it would be wrong (DirectoryAuditPlugin._told_before)
STATE_UNREADABLE = {"told_line": {"line": None, "gaps": []}}


def _clean_state(ctx: PluginContext) -> None:
    """What the scans before kept (STATE_SHAPES), in the shape this build reads - written back so, for the readers
    take it as it is kept: a part in another shape counts as not kept - said once, and written back without it; a part
    that is missing is its default, written back with it (one that may be missing stays so; a record without a part
    that has no default is let go, said once). The scan never fails on what was kept."""
    for key, shape in STATE_SHAPES.items():
        raw, lost = ctx.state.get(key), []
        if raw is None:
            continue
        try:
            clean = _readable(raw, shape, lost, key)
        except _Unreadable:
            ctx.log.warning("What the scans before kept as %s cannot be read; it is let go", key)
            if key in STATE_UNREADABLE:
                ctx.state.set(key, STATE_UNREADABLE[key])
            else:
                ctx.state.delete(key)
            continue
        if lost:
            ctx.log.warning("Not all of what the scans before kept as %s can be read; let go of %s", key,
                            ", ".join(lost[:5]) + (" ..." if len(lost) > 5 else ""))
        if lost or clean != raw:
            ctx.state.set(key, clean)


def _recent(kept: dict) -> dict:
    """``kept`` ({"actor|day": ...}) without the days of which no entry can be read any more: those more than
    KEPT_DAYS before the newest day it holds - and those after tomorrow, of which no entry is (a day kept far ahead
    would be the newest for good, and every other day would be let go at every scan)."""
    latest = (date.today() + timedelta(days=1)).isoformat()
    days = {k: day for k in kept if (day := k.rpartition("|")[2]) <= latest}
    if not days:
        return {}
    since = (date.fromisoformat(max(days.values())) - timedelta(days=KEPT_DAYS)).isoformat()
    return {k: kept[k] for k, day in days.items() if day >= since}


def _self_assigned(audit: dict) -> bool:
    """The one who made the change is among those it was made for."""
    user = (audit.get("initiatedBy") or {}).get("user") or {}
    upn, uid = str(user.get("userPrincipalName") or "").lower(), user.get("id")
    return any(str(t.get("type", "")).lower() == "user"
               and ((uid and t.get("id") == uid) or (upn and str(t.get("userPrincipalName") or "").lower() == upn))
               for t in audit.get("targetResources") or [])


def _targets(audit: dict) -> str:
    names = []
    for t in audit.get("targetResources") or []:
        name = t.get("userPrincipalName") or t.get("displayName") or t.get("id") or ""
        props = [p for p in (t.get("modifiedProperties") or []) if p.get("displayName") in
                 ("Role.DisplayName", "Role.TemplateId", "KeyDescription", "ConsentAction.Permissions")]
        extra = "; ".join(f"{p['displayName']}={str(p.get('newValue') or '').strip(chr(34))[:80]}" for p in props)
        names.append(f"{name} ({extra})" if extra else name)
    return ", ".join(n for n in names if n) or "-"


def _app_names(audits: list[dict]) -> list[str]:
    """Display names of the applications / service principals the audit events changed."""
    return sorted({t["displayName"] for a in audits for t in a.get("targetResources") or []
                   if str(t.get("type", "")).lower() in ("application", "serviceprincipal") and t.get("displayName")})


def _subject(who: str) -> list[str]:
    """The one who did it, as an alert's subject: an account by its name, anything else as an application."""
    who = (who or "").strip()
    if not who or who == "unknown":
        return []
    return [who.lower() if "@" in who else f"app:{who.lower()}"]


def _done_to(audits: list[dict], who: str = "") -> list[str]:
    """The accounts the audit events were done to (given a role, made an owner, their MFA reset ...)."""
    return sorted({str(t["userPrincipalName"]).lower() for a in audits for t in a.get("targetResources") or []
                   if str(t.get("type", "")).lower() == "user" and "@" in str(t.get("userPrincipalName") or "")}
                  - {(who or "").lower()})


# rules whose finding is also about the application it was done to
APP_TARGET_RULES = {"app_credentials", "app_owner_change", "role_assignment"}
ATTACKER_ADDRESS_POINTS = 30


DEVICE_REMOVALS = ("delete device", "unregister device")


def _acted_on(acted: dict[str, dict[str, str]], key: str, day: dict) -> dict[str, str]:
    """The known attacker addresses the actor of a day's (week's) alert ``key`` acted from on its days (acted_hostile):
    a role or settings day is its own day; a week of another rule the days of its changes (watch_day: "days")."""
    who, _, period = key.split("|", 2)[2].rpartition("|")
    out: dict[str, str] = {}
    for d in day.get("days") or [period]:
        out.update(acted.get(f"{who}|{d}") or {})
    return out


def _actors(fields: dict) -> set[str]:
    """The accounts a finding names as the one who did it ("Initiated by", "Invited by"), in lower case."""
    return {m.lower() for field in ("Initiated by", "Invited by")
            for m in re.findall(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", str(fields.get(field) or ""))}


def mark_attacker_addresses(findings: list[Finding], acted: dict[str, dict[str, str]], hostile: dict[str, str],
                            day_of: dict[str, str] | None = None) -> dict[int, dict[str, str]]:
    """A change whose actor acted from a known attacker address on the day of the change says so: the address is named
    (which ties the alert to everything else about that address) and the finding weighs more. ``acted`` (acted_hostile:
    {"actor|day": {address: what it was used in}}) holds the addresses of each account's day in any entry, whichever
    scan read it - this scan's among them; the days of a finding are those of its entries (``day_of``: {audit id: local
    day} of this scan's entries) and of its beginning. Returns what each finding it marked was marked with
    ({id(finding): {address: what it was used in}}): a mass deletion's day keeps it (deletions: "attacker")."""
    by_day: dict[str, dict[str, str]] = defaultdict(dict)
    for key, found in acted.items():
        by_day[key.lower()].update(found)
    marked: dict[int, dict[str, str]] = {}
    for f in findings:
        actors = _actors(f.fields)
        days = {day_of[row["Audit ID"]] for row in f.evidence or [] if row.get("Audit ID") in (day_of or {})} | (
            {f"{f.occurred_at.astimezone():%Y-%m-%d}"} if f.occurred_at is not None else set())
        found = {ip: said for actor in actors for d in days for ip, said in by_day.get(f"{actor}|{d}", {}).items()}
        made_from = str(f.fields.get("Registered from") or "").strip()  # (a device registration names its address)
        if made_from in hostile:
            found[made_from] = hostile[made_from]
        hits = sorted(found)
        if not hits:
            continue
        marked[id(f)] = {ip: found[ip] for ip in hits}
        f.fields["Known attacker address"] = "; ".join(f"{ip} - {found[ip]}" for ip in hits[:4])
        if f.signal:
            continue  # a context signal stays one; the address is what connects it
        f.factors = list(f.factors) + [_attacker_reason({hits[0]: found[hits[0]]})]
        f.score = max(0, min(100, int(f.score or 0) + ATTACKER_ADDRESS_POINTS))
        f.severity = severity_for(f.score)
    return marked


# ---- what a finding saw (proof keys, see radar.plugins.signin_threats.proofkeys) ----
# reactions and records, no step of anything (chains.NOT_LINKS): they carry no keys
RESPONSE_SIGNALS = {"account_disabled", "account_enabled", "support_case", "sessions_revoked", "password_reset",
                    "device_removed"}
CREDENTIAL_ACTIVITIES = ("add service principal credentials", "certificates and secrets management")
_KEY_ID = re.compile(r"KeyIdentifier=([0-9a-fA-F-]{36})")


def _acts_on_others(audit: dict) -> bool:
    """Was the entry done to something other than the account that made it - another account, an application, a
    group, a policy ...? (Its own account, its own device and the role it took are its own business.)"""
    user = (audit.get("initiatedBy") or {}).get("user") or {}
    upn, uid = str(user.get("userPrincipalName") or "").lower(), user.get("id")
    for t in audit.get("targetResources") or []:
        kind = str(t.get("type") or ("user" if t.get("userPrincipalName") else "")).replace(" ", "").lower()
        if kind == "user":
            if (uid and t.get("id") == uid) or (upn and str(t.get("userPrincipalName") or "").lower() == upn):
                continue
            return True
        if kind not in ("device", "role", ""):
            return True
    return False


def registered_device(audit: dict) -> str:
    """The device id a 'Register device' entry names ('' for anything else, or without a reliable id)."""
    if (audit.get("activityDisplayName") or "").strip().lower() != "register device":
        return ""
    details = {str(d.get("key")).replace(" ", "").lower(): str(d.get("value") or "").strip()
               for d in audit.get("additionalDetails") or [] if isinstance(d, dict)}
    device_id = details.get("deviceid", "")
    return device_id.lower() if _GUID.fullmatch(device_id) else ""


def added_credentials(audit: dict) -> list[str]:
    """The key ids of the credentials (secrets, certificates) an entry added to an application or service principal:
    what its KeyDescription lists afterwards and did not list before. Only ids the entry gives in full (a GUID): no key
    is made up. 'Certificates and secrets management' lists all of an application's keys - without the list from
    before, which one was added is not known."""
    activity = (audit.get("activityDisplayName") or "").strip().lower()
    if not any(a in activity for a in CREDENTIAL_ACTIVITIES):
        return []
    added: list[str] = []
    for t in audit.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            if p.get("displayName") != "KeyDescription":
                continue
            if p.get("oldValue") is None and "add service principal credentials" not in activity:
                continue
            new = {k.lower() for k in _KEY_ID.findall(str(p.get("newValue") or "")) if _GUID.fullmatch(k)}
            old = {k.lower() for k in _KEY_ID.findall(str(p.get("oldValue") or ""))}
            added += sorted(new - old)
    return list(dict.fromkeys(added))


def _made_by(audit: dict) -> dict:
    """What an entry says of how it was made, as the keys of a finding need it (_proof_keys) and the scans keep it for
    an entry counted towards an alert that is raised only later (mass deletion): when, by whom (name and id), from
    which address, and whether it was done to something other than its maker's own account (_acts_on_others)."""
    user = (audit.get("initiatedBy") or {}).get("user") or {}
    return {"at": _utc_text(audit["activityDateTime"]), "by": str(user.get("userPrincipalName") or "").strip().lower(),
            "uid": str(user.get("id") or ""), "ip": str(user.get("ipAddress") or "").strip(),
            "others": _acts_on_others(audit)}


def _proof_keys(ctx: PluginContext, f: Finding, by_id: dict[str, dict], by_row: dict[tuple, list[dict]],
                addresses: dict[str, dict[str, str]], judge, made: dict[str, dict] | None = None) -> list:
    """The keys of one finding, from the audit entries behind its evidence rows (by their audit id, else by
    correlation id, time and activity) - an earlier scan's entry by what that scan kept of it (``made``: {audit id:
    _made_by}, the deletions counted before a mass deletion was raised; others recorded their keys with the findings
    of that scan). ``addresses``: acted_addresses ({"actor|day": {address: its latest use}}, this scan's entries among
    them). ``judge``: proofkeys.Judge over the sign-in checks' history (None: none)."""
    from ..plugin_api import ProofKey

    entries: dict[str, dict] = {}
    facts: dict[str, dict] = {}
    for row in f.evidence or []:
        if row.get("Audit ID"):
            found = [by_id[row["Audit ID"]]] if row["Audit ID"] in by_id else []  # (an earlier scan's: recorded then)
            if not found and row["Audit ID"] in (made or {}):
                facts[row["Audit ID"]] = made[row["Audit ID"]]
        else:
            found = by_row.get((row.get("Correlation ID") or "", row.get("Time") or "", row.get("Activity") or ""), [])
        for a in found:
            entries[a.get("id") or str(id(a))] = a
    for key, a in entries.items():
        facts[key] = {**_made_by(a), "entry": a}
    times = [parse_time(x["at"]) for x in facts.values()] + ([f.occurred_at] if f.occurred_at else [])
    first = min(times) if times else None
    out = []
    for x in facts.values():
        when, upn, uid, ip, a = parse_time(x["at"]), x["by"], x["uid"], x["ip"], x.get("entry")
        if "@" in upn and x["others"]:
            out.append(ProofKey("actor", upn, when, False, "audit"))
        if ip:
            own = False
            if judge is not None:
                try:
                    own = judge.gateway(ip, uid, when) or judge.address(ip, uid, when, first or when)
                except Exception as exc:  # noqa: BLE001 - not known to be the actor's own
                    ctx.log.info("Whether %s was the actor's own address is not known: %s", ip, exc)
            out.append(ProofKey("address", ip, when, own, "audit"))
        if a is None:
            continue  # (an entry an earlier scan read and kept: it registered nothing, added no credential)
        device = registered_device(a)
        if device:
            # (whether the organisation enrolled it is not in the audit log: the enrolment's own record says - alerts.py)
            out.append(ProofKey("device", device, when, False, "registered"))
        out += [ProofKey("credential", k, when, False, "registered") for k in added_credentials(a)]
    # a known attacker address the finding names (mark_attacker_addresses, rate_the_day): at its latest use - in the
    # finding's own entries, or (one an other entry of its maker's day shows) as the scans kept it then - never own
    actors = {m.lower() for field in ("Initiated by", "Invited by")
              for m in re.findall(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", str(f.fields.get(field) or ""))}
    named = [ip for part in str(f.fields.get("Known attacker address") or "").split(";")
             if (ip := part.split(" - ")[0].strip())]
    if not named:
        return out
    days = {parse_time(x["at"]).astimezone().strftime("%Y-%m-%d") for x in facts.values()}
    if f.occurred_at is not None:
        days.add(f"{f.occurred_at.astimezone():%Y-%m-%d}")
    period = f.key.rpartition("|")[2]
    try:
        if "-W" in period:
            year, _, week = period.partition("-W")
            days |= {date.fromisocalendar(int(year), int(week), d).isoformat() for d in range(1, 8)}
        elif date.fromisoformat(period).isoformat() == period:
            days.add(period)
    except ValueError:
        pass  # (a key that names no day: a single entry's)
    used = defaultdict(list)  # address -> when the finding's actors used it on its days
    for key, of_day in addresses.items():
        actor, _, day = key.lower().rpartition("|")
        if actor in actors and day in days:
            for ip, at in of_day.items():
                used[ip].append(parse_time(at))
    for ip in named:
        seen = [parse_time(x["at"]) for x in facts.values() if x["ip"] == ip] or used.get(ip)
        out.append(ProofKey("attacker", ip, max(seen) if seen else f.occurred_at, False, "audit"))
    return out


def _group_id(audit: dict) -> str:
    """Group of an 'Add/Remove member to/from group' audit event."""
    for t in audit.get("targetResources") or []:
        if str(t.get("type", "")).lower() == "group" and t.get("id"):
            return t["id"]
        for p in t.get("modifiedProperties") or []:
            if p.get("displayName") == "Group.ObjectID":
                return str(p.get("newValue") or p.get("oldValue") or "").strip().strip('"')
    return ""


def _matches(name: str, patterns: list[str]) -> bool:
    name = (name or "").lower()
    return any(fnmatch.fnmatchcase(name, p.lower()) for p in patterns)


# ---- a Conditional Access policy edited: most edits are upkeep; these switch protection off
CA_EXCLUSIONS = {("users", "excludeusers"): "excludeUsers", ("users", "excludegroups"): "excludeGroups",
                 ("users", "excluderoles"): "excludeRoles", ("applications", "excludeapplications"): "excludeApplications",
                 ("locations", "excludelocations"): "excludeLocations"}
CA_STRONG_CONTROLS = {"mfa": "MFA", "block": "the block", "compliantdevice": "a compliant device",
                      "domainjoineddevice": "a hybrid-joined device"}


def _policy_list(policy: dict, *path: str) -> set[str]:
    node = policy
    for step in path:
        node = node.get(step) if isinstance(node, dict) else None
    return {str(x).lower() for x in node} if isinstance(node, list) else set()


def ca_weakening_factors(audit: dict) -> list[tuple[int, str]]:
    """What an update of a Conditional Access policy switched off, from the policy before and after it (the entry
    carries both as JSON). Missing or cut short - Entra shortens long values -: nothing is said, and the edit counts
    as any other."""
    old = new = None
    for t in audit.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            if str(p.get("displayName") or "").replace(" ", "").lower() == "conditionalaccesspolicy":
                old, new = _json_value(p.get("oldValue")), _json_value(p.get("newValue"))
    if not isinstance(old, dict) or not isinstance(new, dict):
        return []
    factors: list[tuple[int, str]] = []
    was, now = str(old.get("state") or "").lower(), str(new.get("state") or "").lower()
    if was == "enabled" and now and now != "enabled":
        factors.append((25, "Policy switched off: " + ("report-only now - it logs what it would do and enforces "
                                                      "nothing" if "report" in now else "disabled")))
    if "enabled" not in (was, now) and (was or now):
        return factors  # a policy that enforced nothing before or after: weakening it changes no protection
    grown = [f"{label} +{len(added)}" for (part, key), label in CA_EXCLUSIONS.items()
             for added in [_policy_list(new, "conditions", part, key) - _policy_list(old, "conditions", part, key)]
             if added]
    if grown:
        factors.append((10, "New exclusion from the policy (what it no longer applies to): " + ", ".join(grown)))
    before, after = (_policy_list(old, "grantcontrols", "builtincontrols"),
                     _policy_list(new, "grantcontrols", "builtincontrols"))
    lost = [label for control, label in CA_STRONG_CONTROLS.items() if control in before and control not in after]
    grant_old, grant_new = (p.get("grantcontrols") if isinstance(p.get("grantcontrols"), dict) else {} for p in (old, new))
    if grant_old.get("authenticationstrength") and not grant_new.get("authenticationstrength"):
        lost.append("an authentication strength")
    if len(after) > 1 and str(grant_old.get("operator") or "").lower() == "and" \
            and str(grant_new.get("operator") or "").lower() == "or":
        lost.append("all of its controls (one of them is enough now)")
    if lost:
        factors.append((20, "Grant controls weakened: the policy no longer requires " + ", ".join(lost)))
    return factors


def score_audit(rid: str, audit: dict, automation: list[str]) -> tuple[int, list[tuple[int, str]]] | None:
    """(score, factors) for one audit event of a rule, or None if it does not match."""
    activity = (audit.get("activityDisplayName") or "").lower()
    for pattern, base, reason in WATCHLIST[rid]:
        if pattern in activity:
            break
    else:
        return None
    factors = [(base, reason)]
    if rid == "role_settings":
        factors = _setting_factors(audit)
    if rid == "role_assignment":
        factors = [(base, reason + _given_how(audit))]
    if rid == "named_locations" and any('"istrusted":true' in str(v).lower().replace(" ", "")
                                        for v in _props(audit).values()):
        factors.append((20, TRUSTED_LOCATION_REASON))
    if rid == "conditional_access" and activity.startswith("update"):
        factors += ca_weakening_factors(audit)
    if rid == "role_assignment":
        factors += _role_factors(audit)
    who = _initiator(audit)
    if _matches(who, automation):
        factors.append((-30, f"Known automation of the tenant ({who})"))
    return max(0, min(100, sum(p for p, _ in factors))), factors


def _role_factors(audit: dict) -> list[tuple[int, str]]:
    """The points of a role entry for the role it names (and whether it was given to the actor's own account)."""
    factors, role = [], _role(audit)
    if role:
        scope = _scope(audit)
        if scope and role.lower() in GRANTING_ROLES:
            factors.append((15, f"{role} on {scope[1]} ({scope[0]}): can give itself and others access to "
                                f"everything in it"))
        elif scope:
            factors.append((0, f"Role: {_role_text(audit)}"))
        elif role.lower() in TOP_ROLES:
            factors.append((25, f"Highly privileged role: {role}"))
        else:
            factors.append((0, f"Role: {_role_text(audit)}"))
    if _self_assigned(audit):
        factors.append((5, "Given to their own account"))
    return factors


#: how the version before this one rated a change of a role's PIM settings - as a role assignment (continued_settings)
SETTING_BEFORE = (55, "Changed PIM role settings (activation rules / approval / MFA)")


def setting_as_before(audit: dict, automation: list[str]) -> tuple[int, list[tuple[int, str]]]:
    """A change of a role's PIM settings rated as the version before this one rated it: as a role assignment."""
    factors = [SETTING_BEFORE, *_role_factors(audit)]
    if _matches(_initiator(audit), automation):
        factors.append((-30, f"Known automation of the tenant ({_initiator(audit)})"))
    return max(0, min(100, sum(p for p, _ in factors))), factors


@dataclass
class ConsentEvent:
    """One permission grant to an app, from any of the three audit events a consent produces."""
    when: datetime
    actor: str
    client: str               # app receiving the permissions ('' if the event does not name it)
    client_id: str            # its service principal object id
    kind: str                 # "delegated" (acts as the signed-in user) | "application" (app-only, no user)
    scopes: set[str] = field(default_factory=set)
    all_principals: bool = True
    admin_consent: bool | None = None  # None = event does not say
    audit: dict = field(default_factory=dict)


def _props(audit: dict) -> dict[str, str]:
    return {p.get("displayName"): str(p.get("newValue") or "").strip().strip('"')
            for t in audit.get("targetResources") or [] for p in t.get("modifiedProperties") or []}


def _old_props(audit: dict) -> dict[str, str]:
    return {p.get("displayName"): str(p.get("oldValue") or "").strip().strip('"')
            for t in audit.get("targetResources") or [] for p in t.get("modifiedProperties") or []}


def _sp_id(audit: dict) -> str:
    """Service principal object id of an app-only actor ('' when a user made the change)."""
    by = audit.get("initiatedBy") or {}
    return "" if (by.get("user") or {}).get("userPrincipalName") else ((by.get("app") or {}).get("servicePrincipalId") or "")


def _user_agent(audit: dict) -> str:
    return next((str(d.get("value") or "") for d in audit.get("additionalDetails") or []
                 if isinstance(d, dict) and d.get("key") == "User-Agent"), "")


_NOISE_PROPS = ("Included Updated Properties", "TargetId.", "ServicePrincipal.", "AppRoleAssignment.", "Application.")


def _compact(value) -> str:
    """Readable audit value: JSON objects as their set entries ('IsMfaAccepted=true'), other values trimmed."""
    raw = str(value if value is not None else "").strip()
    try:
        parsed = json.loads(raw) if raw[:1] in "{[\"" else None
        if isinstance(parsed, str):
            parsed = json.loads(parsed) if parsed[:1] in "{[" else parsed
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        set_entries = [f"{k}={json.dumps(v) if not isinstance(v, str) else v}" for k, v in parsed.items()
                       if v not in (False, None, "", [], {})]
        return ", ".join(set_entries) or "all off"
    return (parsed if isinstance(parsed, str) else raw.strip('"'))[:110]


def _change_text(audit: dict, limit: int = 2) -> str:
    """'property: new value' of the first meaningful modified properties of an audit event."""
    bits = []
    for t in audit.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            name, new = p.get("displayName") or "", str(p.get("newValue") or "").strip().strip('"')
            if name and new and new not in ("None", "[]") and not name.startswith(_NOISE_PROPS):
                bits.append(f"{name}: {_compact(p.get('newValue'))}")
    return "; ".join(bits[:limit])


def self_grant_usage(grant_audit: dict, batch: list[dict]) -> tuple[list[str], float | None]:
    """What an app did with a permission it gave itself: (actions until it removed it again, seconds until removal).

    Only actions of the same app *and the same client program* (User-Agent) count: an automation account usually
    has scheduled jobs running at the same time that have nothing to do with the grant.
    """
    sp, agent = _sp_id(grant_audit), _user_agent(grant_audit)
    role_id = _props(grant_audit).get("AppRole.Id", "")
    if not sp:
        return [], None
    t0 = parse_time(grant_audit["activityDateTime"])
    removed = min((parse_time(a["activityDateTime"]) for a in batch
                   if _sp_id(a) == sp and role_id and _old_props(a).get("AppRole.Id") == role_id
                   and (a.get("activityDisplayName") or "").lower() == "remove app role assignment from service principal"
                   and parse_time(a["activityDateTime"]) >= t0), default=None)
    end = removed or t0 + SELF_GRANT_USE_WINDOW
    used = []
    for a in sorted(batch, key=lambda a: a["activityDateTime"]):
        when, activity = parse_time(a["activityDateTime"]), (a.get("activityDisplayName") or "").lower()
        if _sp_id(a) != sp or not t0 < when <= end or activity in CONSENT_ACTIVITIES \
                or activity.startswith("remove app role assignment") or (agent and _user_agent(a) and _user_agent(a) != agent):
            continue
        target = next((t.get("displayName") for t in a.get("targetResources") or [] if t.get("displayName")
                       and not str(t.get("displayName")).startswith("CrossTenantAccessPolicy for")), "")
        detail = "; ".join(x for x in (target, _change_text(a)) if x)
        used.append(f"{a.get('activityDisplayName', '').strip()} after {int((when - t0).total_seconds())} s"
                    + (f" ({detail})" if detail else ""))
    return used[:5] + ([f"... and {len(used) - 5} more"] if len(used) > 5 else []), \
        ((removed - t0).total_seconds() if removed else None)


def _app_where(row: dict) -> str:
    """'203.0.113.166 (Toronto, CA; named location 'HQ' trusted)' from a service principal sign-in."""
    loc = row.get("location") or {}
    named = ", ".join(f"'{n}'" + (" trusted" if "trusted" in str(d.get("networkType") or "").lower() else "")
                      for d in row.get("networkLocationDetails") or [] for n in d.get("networkNames") or [])
    place = ", ".join(x for x in (loc.get("city"), loc.get("countryOrRegion")) if x)
    inner = "; ".join(x for x in (place, f"named location {named}" if named else "") if x)
    return f"{row.get('ipAddress') or '?'}" + (f" ({inner})" if inner else "")


def _json_value(value):
    """Audit property values are JSON strings (sometimes double-encoded); dict keys lower-cased."""
    v = value
    for _ in range(2):
        if not isinstance(v, str) or not v.strip():
            break
        try:
            v = json.loads(v)
        except ValueError:
            break
    return _lower_keys(v) if v not in ("", "null") else None


def _lower_keys(v):
    if isinstance(v, dict):
        return {str(k).lower(): _lower_keys(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_lower_keys(x) for x in v]
    return v


def cross_tenant_changes(audit: dict) -> dict[str, tuple]:
    """{property: (old, new)} of a cross-tenant access settings event (values parsed)."""
    return {p.get("displayName"): (_json_value(p.get("oldValue")), _json_value(p.get("newValue")))
            for t in audit.get("targetResources") or [] for p in t.get("modifiedProperties") or [] if p.get("displayName")}


def cross_tenant_factors(audit: dict) -> list[tuple[int, str]] | None:
    """Scored reasons for a cross-tenant access settings change (None: nothing visible changed).

    Trusting another tenant's MFA / device claims lets its users pass this tenant's Conditional Access with a sign-in
    at their home tenant - legitimate for close partners, but it hands part of the protection to their policies.
    """
    activity = (audit.get("activityDisplayName") or "").lower()
    default = "default" in activity
    scope = "ALL external organisations (default setting)" if default else "the partner organisation"
    changes = cross_tenant_changes(audit)
    factors: list[tuple[int, str]] = []
    if activity.startswith("delete"):
        factors.append((10, "Partner-specific settings removed: the default settings apply to it again"))
    elif activity.startswith("add a partner"):
        factors.append((20, "New partner organisation added to the cross-tenant access settings"))
    for name, (old, new) in changes.items():
        key = name.lower()
        if key == "inboundtrust":
            on = [label for flag, label in TRUST_FLAGS.items() if isinstance(new, dict) and new.get(flag) is True]
            was = [label for flag, label in TRUST_FLAGS.items() if isinstance(old, dict) and old.get(flag) is True]
            added = [x for x in on if x not in was]
            if added:
                factors.append((75 if default else 40 + 10 * (len(added) - 1),
                                f"Now trusts {' and '.join(added)} claims from {scope}: its users pass this tenant's "
                                f"Conditional Access with a sign-in at their home tenant - protection for them now "
                                f"depends on that tenant's policies"))
            elif was and not on:
                factors.append((10, f"Stopped trusting {', '.join(was)} claims from {scope}"))
        elif key.startswith("b2b"):
            factors.append((45 if default else 25, f"Changed who may collaborate ({name}) for {scope}"))
        elif key == "automaticuserconsentsettings":
            if isinstance(new, dict) and any(v is True for v in new.values()):
                factors.append((40, f"Consent prompt suppressed for users of {scope} (automatic redemption, used by "
                                    f"cross-tenant sync)"))
        elif "sync" in key or "identity sync" in activity:
            if json.dumps(new).lower().count("true"):
                factors.append((60, f"{scope[0].upper() + scope[1:]} may now create and update user accounts in this "
                                    f"tenant (cross-tenant synchronisation)"))
        elif key not in ("tenantid", "isserviceprovider", "serviceprovidertype"):
            factors.append((20, f"Changed cross-tenant setting '{name}'"))
    if not factors:
        return None
    best = max(range(len(factors)), key=lambda i: factors[i][0])  # the most significant change scores
    return [(p if i == best else 0, r) for i, (p, r) in enumerate(factors)]


def partner_matches(partner: dict, changes: dict[str, tuple]) -> bool:
    """Do a partner's CURRENT settings carry the new values of an update event? (update events name no tenant)"""
    current = _lower_keys(partner)
    compared = False
    for name, (_, new) in changes.items():
        if new is None:
            continue
        have = current.get(name.lower())
        if isinstance(new, dict):
            pairs = [(k, v) for k, v in new.items() if v is not None]
            if not isinstance(have, dict) or any(have.get(k) != v for k, v in pairs):
                return False
            compared = compared or bool(pairs)
        elif have != new:
            return False
        else:
            compared = True
    return compared


def parse_consent(audit: dict) -> ConsentEvent | None:
    activity = (audit.get("activityDisplayName") or "").lower()
    targets = audit.get("targetResources") or []
    p = _props(audit)
    base = dict(when=parse_time(audit["activityDateTime"]), actor=_initiator(audit), audit=audit)
    if activity == "consent to application":
        t = targets[0] if targets else {}
        granted = p.get("ConsentAction.Permissions", "").split("=>")[-1]  # "[before] => [after]"
        scopes = {s for m in re.findall(r"Scope:\s*([^,\]]*)", granted) for s in m.split()}
        if not scopes:
            return None  # consent revoked / nothing granted
        return ConsentEvent(**base, client=t.get("displayName") or "", client_id=t.get("id") or "",
                            kind="application" if p.get("ConsentContext.IsAppOnly", "").lower() == "true" else "delegated",
                            scopes=scopes, all_principals=p.get("ConsentContext.OnBehalfOfAll", "").lower() == "true",
                            admin_consent=p.get("ConsentContext.IsAdminConsent", "").lower() == "true")
    if activity == "add delegated permission grant":
        client_id = p.get("ServicePrincipal.ObjectID", "")
        name = p.get("ServicePrincipal.DisplayName") or next(
            (t.get("displayName") for t in targets if t.get("id") == client_id and t.get("displayName")), "")
        scopes = set(p.get("DelegatedPermissionGrant.Scope", "").split())
        return ConsentEvent(**base, client=name if name != "None" else "", client_id=client_id, kind="delegated",
                            scopes=scopes, all_principals=p.get("DelegatedPermissionGrant.ConsentType") == "AllPrincipals") \
            if scopes else None
    if activity == "add app role assignment to service principal":
        role = p.get("AppRole.Value", "")
        return ConsentEvent(**base, client=p.get("ServicePrincipal.DisplayName", ""),
                            client_id=p.get("ServicePrincipal.ObjectID", ""), kind="application",
                            scopes={role} if role else set())
    return None


def classify_permissions(kind: str, scopes: set[str]) -> tuple[int, str, bool]:
    """(points, reason, alert on its own) for permissions granted to an app."""
    tier0 = sorted(s for s in scopes if s.lower() in TIER0_PERMISSIONS)
    content = sorted(s for s in scopes if CONTENT_PERMISSION.match(s) and s not in tier0)
    write = sorted(s for s in scopes if (".readwrite" in s.lower() or s.lower().endswith(".send"))
                   and s not in tier0 and s not in content)
    if kind == "application":  # tenant-wide, no user involved
        if tier0:
            return 75, f"App-only permission that controls the tenant: {', '.join(tier0)}", True
        if content or write:
            what = ("App-only access to all users' data" if content else
                    "App-only write permission for the whole tenant")
            return 55, f"{what}, no user involved: {', '.join(content + write)}", True
        return 25, f"App-only read permission: {', '.join(sorted(scopes))}", False
    # delegated: the app acts with the signed-in user's own rights
    if tier0:
        return 35, f"Delegated permissions with directory control (within each user's own rights): {', '.join(tier0)}", False
    if content or write:
        return 25, f"Delegated access to user data: {', '.join(content + write)}", False
    rest = sorted(s for s in scopes if s.lower() not in BASIC_SCOPES)
    return (15, f"Delegated permissions: {', '.join(rest)}", False) if rest else \
        (5, f"Basic sign-in permissions only ({', '.join(sorted(scopes))})", False)


def _grant_holder(e: ConsentEvent, app: str) -> str:
    """Who a grant is remembered for: the application's service principal ('id:<object id>'), its name only when
    the entry names no id."""
    return f"id:{e.client_id.lower()}" if e.client_id else f"name:{app.lower()}"


CONSENT_ACTORS_KEPT = 20    # who granted an application permissions in a week, named (beyond: "...")
CONSENT_GRANTS_KEPT = 300   # permissions of an application's week remembered with when each was first granted
CONSENT_USAGE_KEPT = 10     # grants an application gave itself in a week, with what it did with them
CONSENT_WEEKS_KEPT = 2000   # applications' weeks remembered (beyond: the oldest weeks are let go first)


def _week_of(when: datetime) -> str:
    year, week, _ = when.astimezone().isocalendar()
    return f"{year}-W{week:02d}"


def consent_week(kept: dict | None, evs: list[ConsentEvent], app: str, batch: list[dict]) -> dict:
    """What an application's week of grants says (consent_weeks, by "application|week"): ``kept`` - what the scans
    before remembered of it (None: nothing) - with the grants ``evs`` of this scan added. Each permission with its kind
    and when it was first granted that week, the week's first grant, who granted, for whom, whether a user consented,
    the application's ids, what it did with a permission it gave itself (``batch``: this scan's entries), and whether
    the week was told as an alert. Bounded: CONSENT_ACTORS_KEPT names (beyond: "more_actors"), CONSENT_GRANTS_KEPT
    permissions, CONSENT_USAGE_KEPT self-grants."""
    week = {"first": None, "actors": [], "more_actors": False, "grants": {}, "ids": [], "all_principals": False,
            "delegated": False, "application": False, "user_consent": False, "alert": False, "usage": {},
            **json.loads(json.dumps(kept or {}))}
    times = [week["first"]] if week["first"] else []
    actors = set(week["actors"])
    for e in evs:
        when = e.when.isoformat()
        times.append(when)
        actors.add(e.actor)
        grants = week["grants"].setdefault(e.kind, {})
        for s in sorted(e.scopes):
            pair = f"{_grant_holder(e, app)}|{s}"
            # (one remembered in lower case - from what the version before kept: _week_before_update - is this one)
            for other in [p for p in grants if p != pair and p.lower() == pair.lower()]:
                was = grants.pop(other)
                grants[pair] = min(grants.get(pair, was), was)
            grants[pair] = min(grants.get(pair, when), when)
        if e.client_id:
            week["ids"] = sorted({*week["ids"], e.client_id.lower()})
        week["all_principals"] |= e.kind == "delegated" and e.all_principals
        week["delegated"] |= e.kind == "delegated"
        week["application"] |= e.kind == "application"
        week["user_consent"] |= e.admin_consent is False
        if e.kind == "application" and e.actor.lower() == app.lower():
            used, removed = self_grant_usage(e.audit, batch)
            perm = ", ".join(sorted(e.scopes))
            grant = str(e.audit.get("id") or f"{when}|{perm}")
            was = week["usage"].get(grant)
            # (read again with more of what it did, or with its removal: that is kept - never less)
            if was is None or (removed is not None, len(used)) >= (was["removed"] is not None, len(was["used"])):
                week["usage"][grant] = {"at": when, "perm": perm, "used": used, "removed": removed}
    week["first"] = min(times) if times else None
    ordered = sorted(actors, key=str.lower)
    week["actors"] = ordered[:CONSENT_ACTORS_KEPT]
    week["more_actors"] = week["more_actors"] or len(ordered) > CONSENT_ACTORS_KEPT
    for kind, grants in week["grants"].items():
        week["grants"][kind] = dict(sorted(grants.items(), key=lambda kv: (kv[1], kv[0]))[:CONSENT_GRANTS_KEPT])
    week["usage"] = dict(sorted(week["usage"].items(), key=lambda kv: (kv[1]["at"], kv[0]))[:CONSENT_USAGE_KEPT])
    return week


def _week_before_update(granted: dict[str, str], evs: list[ConsentEvent], app: str, week: str) -> dict | None:
    """What the version before kept of an application's week it may have told (it kept no week - consent_weeks -, only
    when each permission was first granted - consent_granted, "id:<service principal>|kind|permission"): the
    permissions of the grants' application(s) first granted in ``week``, as a week remembered (consent_week) - with
    their names in lower case, as kept. For whom they were granted was not kept: no "single user" is taken off for
    them. None when it kept none of that week."""
    holders = {_grant_holder(e, app) for e in evs if e.client_id}
    grants: dict[str, dict[str, str]] = {}
    for key, at in granted.items():
        holder, _, rest = key.partition("|")
        kind, _, perm = rest.partition("|")
        if holder not in holders or kind not in ("application", "delegated") or not perm:
            continue
        try:
            if _week_of(parse_time(at)) == week:
                grants.setdefault(kind, {})[f"{holder}|{perm}"] = at
        except (TypeError, ValueError, AttributeError, OverflowError):
            continue  # (a time that is none: not of this week)
    if not grants:
        return None
    return {"first": min(at for kind in grants.values() for at in kind.values()), "grants": grants,
            "application": "application" in grants, "delegated": "delegated" in grants,
            "all_principals": "delegated" in grants}


def consent_weeks_kept(weeks: dict, now: datetime) -> dict:
    """The applications' weeks (consent_weeks) of which an entry can still be read: a week that ended more than
    KEPT_DAYS before ``now`` is let go - and of more than CONSENT_WEEKS_KEPT, the oldest weeks first."""
    since = (now.astimezone().date() - timedelta(days=KEPT_DAYS)).isoformat()

    def ends(key: str) -> str:
        year, _, week = key.rpartition("|")[2].partition("-W")
        return date.fromisocalendar(int(year), int(week), 7).isoformat()
    kept = sorted(((ends(k), k) for k in weeks if ends(k) >= since))
    return {k: weeks[k] for _end, k in kept[-CONSENT_WEEKS_KEPT:]}


def consent_findings(events: list[ConsentEvent], automation: list[str], user_consent_allowed: bool | None,
                     granted: dict[str, str] | None = None, names: dict[str, str] | None = None,
                     batch: list[dict] | None = None, weeks: dict | None = None) -> list[Finding]:
    """One finding per app and week. The FIRST grant of a dangerous permission alerts; everything else (admin
    consents, read-only app permissions, re-grants) is a signal (see correlation.py).

    ``granted`` ({"id:<service principal>|kind|permission": first seen}) remembers grants across runs and is updated
    in place (entries an earlier version kept by the app's name still count until they are moved: _consent_memory);
    ``names`` maps service principal ids to names for events that do not carry one; ``batch`` (all audit events of
    the run) shows what an app did with a permission it gave itself and whether it removed it again. ``weeks``
    ({"application|week": consent_week}, updated in place): what the scans before read of each application's week -
    a finding says what the whole week says, whichever scan read which grant (the scans read the overlap before their
    bookmark again, and a later grant read alone is not the week): its permissions, who granted them, and once the
    week was an alert it stays one. A week of which nothing is remembered - one that began before the update to
    1.0.16 - is told with the permissions ``granted`` holds as first granted that week (_week_before_update), and by
    what the scan reads.
    """
    granted = granted if granted is not None else {}
    names = dict(names or {})
    names.update({e.client_id: e.client for e in events if e.client and e.client_id})
    groups: dict[tuple, list[ConsentEvent]] = defaultdict(list)
    for e in events:
        app = e.client or names.get(e.client_id) or e.client_id or "unknown app"
        groups[(app, _week_of(e.when))].append(e)
    out = []
    for (app, week), evs in sorted(groups.items(), key=lambda kv: min(e.when for e in kv[1])):
        kept = (weeks or {}).get(f"{app}|{week}")
        if kept is None and weeks is not None:
            kept = _week_before_update(granted, evs, app, week)
        told = consent_week(kept, evs, app, batch or [])
        start = told["first"]
        actors = told["actors"]
        actor = ", ".join(actors) + (", ..." if told["more_actors"] else "")
        factors: list[tuple[int, str]] = []
        alert = False
        for kind in ("application", "delegated"):
            # remembered per application (its service principal), not per name: a new app named like one that
            # holds a permission is a new app. Each permission is kept as first granted when its own grant was made:
            # kept at the batch's first grant, one granted later and read with an earlier one was taken for a
            # re-grant by a scan that read it alone (the scans read the overlap before their bookmark again). It is
            # compared with the week's first grant (the batch's, when nothing is remembered of the week): what
            # 1.0.15 kept is judged as 1.0.15 judged it
            first: dict[tuple[str, str], str] = {}
            for pair, at in told["grants"].get(kind, {}).items():
                holder, _, s = pair.rpartition("|")
                first[(holder, s)] = at
            pairs = set(first)
            scopes = {s for _, s in pairs}
            keys = {(h, s): f"{h}|{kind}|{s.lower()}" for h, s in pairs}
            legacy = {s: f"{app.lower()}|{kind}|{s.lower()}" for s in scopes}  # (kept by name, not moved yet)
            known = {s for s in scopes if all(granted.get(keys[(h, x)], start) < start
                                              or granted.get(legacy[x], start) < start for h, x in pairs if x == s)}
            if scopes - known:
                pts, reason, own = classify_permissions(kind, scopes - known)
                factors.append((pts, reason))
                alert |= own
            if known:
                factors.append((0, f"Granted to this app before as well (re-grant): {', '.join(sorted(known))}"))
            for p, key in keys.items():
                granted[key] = min(granted.get(key, first[p]), first[p])
        if not factors:
            continue
        # only the most dangerous grant counts; the others are listed for information
        best = max(range(len(factors)), key=lambda i: factors[i][0])
        factors = [(p if i == best else 0, r) for i, (p, r) in enumerate(factors)]
        perms = {k: sorted({pair.rpartition("|")[2] for pair in told["grants"].get(k, {})})
                 for k in ("application", "delegated")}
        if told["delegated"] and not told["all_principals"] and not told["application"]:
            factors.append((-5, "Granted for a single user only"))
        if told["user_consent"]:
            if user_consent_allowed is False:
                factors.append((70, "A NON-ADMIN consented although user consent is disabled in this tenant"))
                alert = True
            else:
                if user_consent_allowed is None:  # (the setting could not be read: no guess is stated as a fact)
                    factors.append((0, "Whether users may consent to apps in this tenant could not be read - judged "
                                       "by what was granted"))
                if any(CONTENT_PERMISSION.match(s) for s in perms["delegated"]):
                    factors.append((20, "User consent to mail/file access (illicit consent grant pattern)"))
                    alert = True
        usage: list[str] = []
        if app.lower() in {a.lower() for a in actors}:
            factors.append((0, "The app granted these permissions to itself (it can extend its own rights)"))
            for grant in told["usage"].values():
                used, removed, perm = grant["used"], grant["removed"], grant["perm"]
                usage.append(f"{perm}: " + ("; ".join(used) if used else "no change by the same program within "
                                                                         f"{int(SELF_GRANT_USE_WINDOW.total_seconds() // 60)} min")
                             + (f"; removed again after {int(removed)} s" if removed is not None else "; still assigned"))
                if removed is not None:
                    factors.append((0, f"Just-in-time use of {perm}: granted, used and removed within {int(removed)} s - "
                                       f"tidy, but an app that can grant itself permissions can do so at any time"))
        if not told["more_actors"] and all(_matches(a, automation) for a in actors):
            factors.append((-30, f"Known automation of the tenant ({actor})"))
        score = max(0, min(100, sum(p for p, _ in factors)))
        # once the week was told as an alert it stays one: a later grant that is only context on its own (or the
        # same permission granted again) is part of the week, not a signal that would take the alert off the screen
        alert = alert or told["alert"]
        told["alert"] = alert
        if weeks is not None:
            weeks[f"{app}|{week}"] = told
        audits = [e.audit for e in evs]
        # the application by its id(s): another one may carry its name (linkify.APP_ID_FIELD)
        sp_ids = ", ".join(told["ids"])
        out.append(Finding(
            key=f"consent|{app}|{week}", rule_id="consent_grant", severity=severity_for(score), score=score,
            factors=factors, signal="" if alert else "app_consent",
            subjects=sorted({a.lower() if "@" in a else f"app:{a.lower()}" for a in actors} | {f"app:{app.lower()}"}),
            title=f"{'Permissions granted' if alert else 'Consent'} to {app} by {actor}",
            summary=(f"{actor} granted {app} " + " and ".join(
                f"{k} permissions ({', '.join(v[:8])}{' ...' if len(v) > 8 else ''})" for k, v in perms.items() if v)
                + ("." if alert else ". Context signal: alerts only together with other suspicious activity of the "
                                     "admin or the app.")
                + (f" What it did with it: {' | '.join(usage)}." if usage else "")),
            occurred_at=parse_time(start),
            fields={"Initiated by": actor, "App": app, **({linkify.APP_ID_FIELD: sp_ids} if sp_ids else {}),
                    "Application permissions": ", ".join(perms["application"]) or "-",
                    "Delegated permissions": ", ".join(perms["delegated"]) or "-",
                    "For": "all users" if told["all_principals"] or perms["application"] else "one user",
                    **({"Used for": " | ".join(usage)} if usage else {})},
            evidence=[{
                "Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
                "Activity": a.get("activityDisplayName", ""), "Initiated by": _initiator(a), "Targets": _targets(a),
                "Correlation ID": a.get("correlationId", ""), "Audit ID": a.get("id", ""),
            } for a in sorted(audits, key=lambda a: a["activityDateTime"], reverse=True)[:50]],
            recommendation=("Confirm the app and its permissions were requested and approved. App-only permissions "
                            "give the app's owner (and anyone holding its secret) this access to the whole tenant: "
                            "prefer narrower permissions (e.g. Sites.Selected, RBAC for Applications in Exchange) and "
                            "review the app's credentials and owners." if alert else
                            "No action needed on its own. If it became an alert: the admin who consented, or the app, "
                            "shows other suspicious activity - check the consent was really intended."),
            links=[("Open audit logs", AUDIT_URL),
                   ("Enterprise applications", "https://portal.azure.com/#view/Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview")],
            new_entries_reopen=True,  # a further grant to the app that week is a decision of its own
        ))
    return out


def support_case_opened(audit: dict) -> str | None:
    """UPN of the admin who opened a Microsoft 365 support case (= added the Microsoft Support tenant as partner)."""
    if (audit.get("activityDisplayName") or "").lower() != "add a partner to cross-tenant access setting" \
            or (audit.get("result") or "").lower() != "success":
        return None
    user = ((audit.get("initiatedBy") or {}).get("user") or {}).get("userPrincipalName")
    return user if user and _props(audit).get("tenantId") == MS_SUPPORT_TENANT else None


def support_access_factors(audit: dict, assist_sp_id: str | None, cases: list[dict]) -> list[tuple[int, str]] | None:
    """Score adjustment for 'Add member to role' events made by Microsoft's support flow, else None."""
    p = _props(audit)
    details = {d.get("key"): d.get("value") for d in audit.get("additionalDetails") or [] if isinstance(d, dict)}
    app = (audit.get("initiatedBy") or {}).get("app") or {}
    if p.get("Role.TemplateId") != SUPPORT_ENGINEER_ROLE or details.get("Principal Tenant ID") != MS_SUPPORT_TENANT:
        return None
    if not assist_sp_id or app.get("servicePrincipalId") != assist_sp_id:
        return [(20, f"Assigned by '{app.get('displayName') or _initiator(audit)}', which is NOT Microsoft's Assist API "
                     f"service principal")]
    when = parse_time(audit["activityDateTime"])
    opened = [c for c in cases if timedelta(0) <= when - parse_time(c["at"]) <= timedelta(days=SUPPORT_CASE_DAYS)]
    if opened:
        case = max(opened, key=lambda c: c["at"])
        return [(-55, f"Microsoft Support access for the support case {case['by']} opened on "
                      f"{timefmt.stamp_year(parse_time(case['at']))} (documented flow: read-only role, ends when "
                      f"the case closes, at the latest {SUPPORT_CASE_DAYS} days later)")]
    return [(-25, "Genuine Microsoft Support assignment (Assist API, Microsoft Support tenant) but no support case was "
                  f"opened by your admins in the {SUPPORT_CASE_DAYS} days before - check who requested support")]


def user_consent_enabled(audit: dict) -> str | None:
    """Reason text if an authorization-policy update switched on user consent to apps."""
    if "authorization policy" not in (audit.get("activityDisplayName") or "").lower():
        return None
    for t in audit.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            old, new = str(p.get("oldValue") or "").lower(), str(p.get("newValue") or "").lower()
            if USER_CONSENT_POLICY_PREFIX in new and USER_CONSENT_POLICY_PREFIX not in old:
                return "User consent to applications was enabled: users can now grant apps access to their data"
    return None


class DirectoryAuditPlugin(Plugin):
    id = "directory_audit"
    name = "Directory audit watch"
    description = "Watches the Entra ID audit log for admin role, app credential, consent, CA, federation and guest changes."
    default_enabled = False
    default_interval_minutes = 15
    permissions = ["AuditLog.Read.All"]
    rules = [
        Rule("role_assignment", "Admin role assignments",
             "A role given, or someone made eligible for one. Activating a role one is eligible for is not counted "
             "here: it is judged with the sign-ins, under Admin role activations (PIM)"),
        Rule("role_settings", "PIM role settings changed",
             "Who may activate a role, for how long and with whose approval - and who is told by e-mail. Rated by "
             "what the log says was changed"),
        Rule("app_credentials", "App / service principal credentials added"),
        Rule("consent_grant", "App consent",
             "Judged by what is granted and by whom: an alert for the first grant of a dangerous permission, for a "
             "user's consent to mail or files, for a non-admin's consent while user consent is off, and for user "
             "consent switched on; otherwise context for other alerts"),
        Rule("conditional_access", "Conditional Access policy changes"),
        Rule("domain_federation", "Domain federation changes"),
        Rule("admin_credential_reset", "Admin password / MFA resets", default_enabled=False),
        Rule("guest_invites", "Guest invitations",
             "Shown only together with other suspicious activity. Switching it off also stops recording accounts "
             "disabled or enabled again"),
        Rule("mfa_exclusion_change", "Members added to groups excluded from Conditional Access"),
        Rule("sensitive_reads", "BitLocker keys / local admin passwords read"),
        Rule("app_owner_change", "Owners added to apps"),
        Rule("elevate_access", "Azure root access elevation by a Global Administrator"),
        Rule("device_registration", "Device registrations",
             "Shown when one follows on from a suspicion. Switching it off also stops recording devices removed"),
        Rule("session_revocations", "Session revocations",
             "Kept as context for other alerts: it shows that an attack was handled. Switching it off also stops "
             "recording passwords reset by someone else"),
        Rule("cross_tenant_access", "Cross-tenant trust / B2B access settings changed"),
        Rule("named_locations", "Named locations (trusted networks) changed"),
        Rule("auth_methods_policy", "Sign-in methods policy, authentication strengths, security defaults changed"),
        Rule("privileged_group", "Members / owners added to groups that can hold admin roles"),
        Rule("tenant_changes", "Rare tenant changes: domains, network connectors, app reply addresses, what users may do"),
        Rule("partner_access", "Outside organisations given admin access (partners, service providers)"),
        Rule("mass_deletion", "Many accounts, groups or applications deleted at once"),
    ]
    default_settings = {
        "initial_lookback_hours": 24,
        "overlap_minutes": OVERLAP_MINUTES,
        "ignore_initiators": [],
        # your own automation accounts/apps: their routine changes are logged without pop-up (-30 points)
        "automation_initiators": [],
        "system_initiators": SYSTEM_INITIATORS,
        "max_pages": 200,
        # entries more than max_pages held: read by the scans after it, this many pages per scan
        "backlog_pages_per_run": 50,
        # alerts about app-only changes: look up where the app signed in, with which credential, who uses it
        "app_origin_lookup": True,
        # accounts / groups / applications deleted by one actor in a day, from this count on (0 = not watched)
        "mass_deletion": dict(MASS_DELETION),
    }

    def run(self, ctx: PluginContext) -> list[Finding]:
        """One scan. Its bookmark moves only when its findings are in the alert store: a scan that is stopped or
        fails after reading reads the same entries again (its findings have fixed keys: nothing is doubled)."""
        staged = StagedState(ctx.state)
        findings = self._scan(dataclasses.replace(ctx, state=staged))
        ctx.when_delivered(staged.commit)
        return findings

    def _scan(self, ctx: PluginContext) -> list[Finding]:
        s = ctx.settings
        now = ctx.now()
        _clean_state(ctx)  # (what the scans before kept, in a shape this build reads - or let go: never an error)
        checkpoint = ctx.state.get("checkpoint")
        told_before, told_day = self._told_before(ctx, checkpoint)
        since = (parse_time(checkpoint) - setting_minutes(ctx, "overlap_minutes", OVERLAP_MINUTES) if checkpoint
                 else now - setting_minutes(ctx, "initial_lookback_hours", 24, per=60))
        ignore = setting_names(ctx, "ignore_initiators", [])
        system = setting_names(ctx, "system_initiators", SYSTEM_INITIATORS)  # (only Microsoft's own: _system_actor)
        owners = dict(ctx.state.get("app_owners") or {})  # service principal -> the tenant that owns its application
        known_owners = len(owners)
        automation = setting_names(ctx, "automation_initiators", [])
        active = [rid for rid in WATCHLIST if ctx.rule_enabled(rid)]

        exclusion_groups = self._exclusion_groups(ctx, now) if ctx.rule_enabled("mfa_exclusion_change") else {}
        groups: dict[tuple, list[tuple[dict, int, list]]] = defaultdict(list)
        invites: list[dict] = []
        exclusion_changes: list[tuple[dict, str, str]] = []
        privileged: list[tuple[dict, str]] = []  # (entry, group id)
        pim_groups: dict[tuple, list[dict]] = defaultdict(list)  # (group, member, (eligible, owner), day) -> entries
        role_groups: dict | None = None  # (_role_groups) asked for when the scan reads a group change (see below)
        disabled: list[dict] = []
        deleted: dict[tuple[str, str], list[dict]] = defaultdict(list)
        consents: list[dict] = []
        consent_policy: list[tuple[dict, str]] = []
        support_cases_opened: list[tuple[dict, str]] = []
        cross_tenant: list[tuple[dict, list]] = []
        context_signals: list[Finding] = []
        read: dict = {}
        # (0: no page limit - Graph reads on to the end; below 0: one page, as Graph has always taken it)
        audits = list(self._fetch(ctx, since, setting_number(ctx, s, "max_pages", 200, int), read=read))
        have = {a.get("id") for a in audits}
        audits += [a for a in self._read_backlog(ctx, now) if a.get("id") not in have]  # what earlier scans owe
        if read.get("cut") and read.get("first") and read.get("last"):
            first, last = parse_time(read["first"]), parse_time(read["last"])
            # Graph lists the newest first: what the page limit left unread lies between ``since`` and the last entry
            # read. (Listed oldest first, the bookmark - the newest entry read - is where the next scan goes on.)
            if last <= first:
                self._note_backlog(ctx, since, last + timedelta(seconds=1), now)
        self._keep_account_events(ctx, audits, now)
        audits += self._enables_from_before(ctx, audits, now)
        # support cases first: the engineer's role assignment follows seconds later, often in the same batch
        cases = [c for c in ctx.state.get("support_cases") or []
                 if now - parse_time(c["at"]) < timedelta(days=3 * SUPPORT_CASE_DAYS)]
        for audit in audits:
            by = support_case_opened(audit)
            if by:
                support_cases_opened.append((audit, by))
                if audit.get("id") not in {c.get("id") for c in cases}:
                    cases.append({"id": audit.get("id"), "by": by,
                                  "at": parse_time(audit["activityDateTime"]).isoformat()})
        ctx.state.set("support_cases", cases)
        # Groups that can hold admin roles: a member or owner added - also checked before the system-actor filter (an
        # approval adds the member as a Microsoft service). PIM's own "Add member to group" is left out: it carries out
        # an assignment that PIM logs with the admin who made it - or an activation, which is routine. (A change of an
        # exclusion group is that check's.) The copy of those groups is read once, when the first comes along - again
        # when it may not hold what the scans read: a role given to a group or taken from it, a new group, a change
        # after the copy was read (see stale).
        candidates: dict[int, tuple[str, tuple | None]] = {}  # id(entry) -> (group id, PIM for Groups' grant)
        if ctx.rule_enabled("privileged_group"):
            for audit in audits:
                activity = (audit.get("activityDisplayName") or "").lower()
                if (audit.get("result") or "").lower() != "success" or (
                        exclusion_groups and activity in ("add member to group", "remove member from group")
                        and _group_id(audit) in exclusion_groups):
                    continue
                pim_grant = group_pim_grant(audit)
                if pim_grant or (activity in ("add member to group", "add owner to group")
                                 and not self._system_actor(ctx, audit, PIM_ACTORS, owners)):
                    candidates[id(audit)] = (_group_id(audit), pim_grant)
            news = self._group_news(ctx, audits, now)
            if candidates:
                changed_at: dict[str, datetime] = {}
                for audit in audits:
                    if id(audit) in candidates:
                        gid, when = candidates[id(audit)][0], parse_time(audit["activityDateTime"])
                        changed_at[gid] = max(changed_at.get(gid, when), when)

                def stale(copy: dict) -> bool:
                    """May the copy - a whole one, read at a known time (_role_groups asks only of such) - not hold
                    what the scans read? A role given to a group, taken from it or made eligible for it, read after the
                    copy was; a group it does not name whose creation was so read; a change of a group it names made
                    after it was read (an alert is not rated by roles older than the change)."""
                    read = copy["at"]
                    return any(at > read for at, _logged, _groups, _give in news["roles"].values()) or any(
                        when > read if gid in copy["groups"] else news["created"].get(gid, read) > read
                        for gid, when in changed_at.items())
                role_groups = self._role_groups(ctx, now, stale)
        newest, count = None, 0
        acted_from: dict[str, dict[str, datetime]] = defaultdict(dict)  # account -> {address it acted from: when}
        for audit in audits:
            count += 1
            when = parse_time(audit["activityDateTime"])
            by_user = (audit.get("initiatedBy") or {}).get("user") or {}
            if by_user.get("ipAddress") and by_user.get("userPrincipalName"):
                acted_from[str(by_user["userPrincipalName"]).lower()][str(by_user["ipAddress"])] = when
            newest = when if newest is None or when > newest else newest
            activity = (audit.get("activityDisplayName") or "").lower()
            who = _initiator(audit)
            if activity == "disable account" and ctx.rule_enabled("guest_invites") \
                    and (audit.get("result") or "").lower() == "success":
                disabled.append(audit)  # context signal only (offboarding is routine); see radar.correlation
                continue
            if activity in PASSWORD_RESET_ACTIVITIES and ctx.rule_enabled("session_revocations") \
                    and (audit.get("result") or "").lower() == "success" and not _own_change(audit):
                context_signals.append(self._password_signal(audit))  # (no "continue": resets by admins are also watched)
            if activity == "enable account" and ctx.rule_enabled("guest_invites") \
                    and (audit.get("result") or "").lower() == "success":
                context_signals.append(self._enabled_signal(audit))  # takes back "account disabled" as a response
                continue
            if activity == "update stsrefreshtokenvalidfrom timestamp" and ctx.rule_enabled("session_revocations") \
                    and (audit.get("result") or "").lower() == "success":
                context_signals.append(self._revocation_signal(audit))  # also automatic ones (password change)
                continue
            if exclusion_groups and activity in ("add member to group", "remove member from group") \
                    and (audit.get("result") or "").lower() == "success":
                gid = _group_id(audit)
                if gid in exclusion_groups:  # checked before the system-actor filter: approvals count too
                    exclusion_changes.append((audit, gid, exclusion_groups[gid]))
                    continue
            # Groups that can hold admin roles (candidates: see above)
            if id(audit) in candidates and role_groups is not None:
                gid, pim_grant = candidates[id(audit)]
                if gid in role_groups["groups"] or gid in role_groups["gone"]:  # (gone: deleted before it was read)
                    if pim_grant:  # logged as requested and completed: one alert per assignment and day
                        pim_groups[(gid, _member(audit).lower(), pim_grant,
                                    when.astimezone().strftime("%Y-%m-%d"))].append(audit)
                    else:
                        privileged.append((audit, gid))
                    continue
            if (audit.get("result") or "").lower() != "success" or _matches(who, ignore) \
                    or self._system_actor(ctx, audit, system, owners):
                continue
            if any(p in activity for p in PIM_LIFECYCLE):
                continue  # just-in-time activations: routine admin work, the eligibility assignment is what matters
            if activity == "invite external user" and ctx.rule_enabled("guest_invites"):
                invites.append(audit)
                continue
            if activity in DELETIONS and ctx.rule_enabled("mass_deletion"):
                deleted[(who, when.astimezone().strftime("%Y-%m-%d"))].append(audit)
            if ctx.rule_enabled("partner_access"):
                factors = partner_access_factors(audit)
                if factors:
                    if _matches(who, automation):
                        factors = factors + [(-30, f"Known automation of the tenant ({who})")]
                    groups[("partner_access", who, when.astimezone().strftime("%Y-%m-%d"))].append(
                        (audit, max(0, min(100, sum(p for p, _ in factors))), factors))
                    continue
            if ctx.rule_enabled("tenant_changes"):
                factors = tenant_change_factors(audit)
                if factors:
                    if _matches(who, automation):
                        factors = factors + [(-30, f"Known automation of the tenant ({who})")]
                    year, week, _ = when.astimezone().isocalendar()
                    groups[("tenant_changes", who, f"{year}-W{week:02d}")].append(
                        (audit, max(0, min(100, sum(p for p, _ in factors))), factors))
                    continue
            if audit.get("category") == "CrossTenantAccessSettings" and ctx.rule_enabled("cross_tenant_access"):
                if not support_case_opened(audit):  # opening a support case is recorded separately
                    factors = cross_tenant_factors(audit)
                    if factors:
                        cross_tenant.append((audit, factors))
                continue
            if activity == "register device" and ctx.rule_enabled("device_registration") \
                    and (audit.get("initiatedBy") or {}).get("user"):
                context_signals.append(self._device_signal(audit))
                continue
            if activity in DEVICE_REMOVALS and ctx.rule_enabled("device_registration"):
                removed = self._device_removed_signal(audit)
                if removed is not None:
                    context_signals.append(removed)
            if ctx.rule_enabled("consent_grant"):
                if activity in CONSENT_ACTIVITIES:
                    consents.append(audit)
                    continue
                reason = user_consent_enabled(audit)
                if reason:
                    consent_policy.append((audit, reason))
                    continue
            if told_day and pim_setting(audit) is not None and ctx.rule_enabled("role_assignment") \
                    and f"{when.astimezone():%Y-%m-%d}" <= told_day:
                # a change of a role's PIM settings of the day of the update, or a day before: filed as the version
                # before this one filed it - under the actor's role assignments of the day (the user decided about that
                # alert) -, and one logged before the update rated as it rated it; by its day alone, whatever entry is
                # read first or again
                scored = setting_as_before(audit, automation) if told_before(audit) else \
                    score_audit("role_settings", audit, automation)
                groups[("role_assignment", who, f"{when.astimezone():%Y-%m-%d}")].append((audit, *scored))
                continue
            for rid in active:
                scored = score_audit(rid, audit, automation)
                if scored and rid == "role_assignment" and _props(audit).get("Role.TemplateId") == SUPPORT_ENGINEER_ROLE:
                    extra = support_access_factors(audit, self._assist_sp_id(ctx, now), cases)
                    if extra:
                        factors = scored[1] + extra
                        scored = (max(0, min(100, sum(p for p, _ in factors))), factors)
                if scored:
                    local = when.astimezone()
                    if rid in WEEKLY_RULES:  # routine admin work: one reminder per person and week
                        year, week, _ = local.isocalendar()
                        period = f"{year}-W{week:02d}"
                    else:
                        period = local.strftime("%Y-%m-%d")
                    groups[(rid, who, period)].append((audit, *scored))
                    break
        ctx.state.set("checkpoint", (newest or now).isoformat())

        findings = [self._invite_finding(a) for a in invites]
        findings += [self._exclusion_finding(a, gid, name) for a, gid, name in exclusion_changes]
        if role_groups:
            findings += self._group_findings(ctx, role_groups, [([a], gid) for a, gid in privileged]
                                             + [(entries, gid) for (gid, *_rest), entries in pim_groups.items()],
                                             automation, told_before, told_day, news)
        findings += [self._disabled_signal(a) for a in disabled]
        counted: dict[str, dict] = {}  # (the deletions counted by the scans before: what the alert's keys need of them)
        # what the scans before saw, per actor and day (with this scan's deletions: as kept from now on) - a day of
        # which this scan read no deletion is made again from it for a known attacker address (_remembered_deletions)
        deletion_days: dict[str, dict] = {}
        if deleted:
            gone = dict(ctx.state.get("deletions") or {})
            findings += mass_deletion_findings(deleted, deletion_limits(ctx), automation, gone)
            days = sorted({k.rsplit("|", 1)[1] for k in gone})[-3:]  # the last three days are enough to add up
            deletion_days = {k: v for k, v in gone.items() if k.rsplit("|", 1)[1] in days}
            ctx.state.set("deletions", deletion_days)
            counted = {aid: x for v in gone.values() for aid, x in (v.get("made") or {}).items()}
        elif ctx.rule_enabled("mass_deletion"):
            deletion_days = dict(ctx.state.get("deletions") or {})
        findings += [self._support_case_record(a, by) for a, by in support_cases_opened]
        findings += [self._cross_tenant_finding(ctx, a, factors) for a, factors in cross_tenant]
        findings += context_signals
        owners = {k: v for k, v in owners.items() if v is not None}  # (a read that failed: asked again next scan)
        if len(owners) != known_owners:
            ctx.state.set("app_owners", owners)
        granted = self._consent_memory(ctx) if ctx.rule_enabled("consent_grant") else {}
        if consents:
            events = [e for e in (parse_consent(a) for a in consents) if e]
            weeks = dict(ctx.state.get("consent_weeks") or {})  # (its shape: _clean_state)
            findings += consent_findings(events, automation, self._user_consent_allowed(ctx, now), granted,
                                         self._app_names(ctx, events), batch=audits, weeks=weeks)
            ctx.state.set("consent_granted", granted)
            ctx.state.set("consent_weeks", consent_weeks_kept(weeks, now))
        findings += [self._consent_policy_finding(a, reason) for a, reason in consent_policy]
        rule_names = {r.id: r.name for r in self.rules}
        # (``entries``, not ``audits``: after these alerts the whole batch is still needed - _add_app_origins finds
        # the app behind an alert of any of them by its correlation id; ``count`` is what the scan checked)
        # what the scans before saw, per actor and day (ROLE_MEMORY): role_settings_finding, role_decisions, role_day
        settings_days, decisions, role_days = (_kept(ctx, k) for k in ("role_settings", "role_decisions", "role_given"))
        # the role and settings findings, each with its day as kept and the day's entries this scan read: rated as
        # their day once the rest is rated (rate_the_day)
        days: list[tuple[Finding, dict, list[dict]]] = []
        # one assignment is logged by two entries, of one decision (decide) - and of one alert, also when they lie
        # either side of midnight
        decided = decision_days(groups, decisions, role_days, lambda who: ctx.log.exception(
            "What the scans before kept of the role assignments of %s cannot be used; it is let go", who))

        def new_decision(a: dict) -> bool:
            """The entry is of a decision the scans before did not see (one the alert does not hold) - or one that names
            no role and receiver, or a change of PIM settings, the alert does not hold (the store sees by its id)."""
            return id(a) in decided.new or pim_setting(a) is not None
        # the other rules' days (weeks) of an actor, as the scans before kept them (watch_day): each finding tells the
        # whole day, whichever scan read which of its changes - rated as its day too (rate_the_day)
        watch = dict(ctx.state.get("watch_days") or {})  # (its shape: _clean_state)
        for (rid, who, day), items in groups.items():
            if rid == "role_settings":
                findings.append(role_settings_finding(who, day, items, settings_days))
                days.append((findings[-1], settings_days[f"{who}|{day}"], [a for a, _, _ in items]))
                continue
            # (newest first, as Graph lists them: the text names the same entry whatever order they were read in)
            entries = sorted((a for a, _, _ in items), key=lambda a: (a["activityDateTime"], str(a.get("id"))),
                             reverse=True)
            if rid != "role_assignment":
                mark = f"{rid}|{who}|{day}"
                watch[mark] = watch_day(watch.get(mark), who, items)
                findings.append(self._watch_finding(ctx, rid, who, day, watch[mark], rule_names[rid], entries))
                days.append((findings[-1], watch[mark], entries))
                continue
            score, factors = max(((sc, f) for _, sc, f in items), key=lambda x: x[0])
            activities = sorted({a.get("activityDisplayName", "") for a in entries})
            roles = sorted({_role_text(a) for a in entries} - {""})
            done_to = _done_to(entries, who)
            said = (f"{who} made {_counted(len(entries), 'change')} {'in week' if '-W' in day else 'on'} {day}: "
                    f"{', '.join(activities)}. Targets: {_targets(entries[0])}" + (" ..." if len(entries) > 1 else ""))
            title = f"{rule_names[rid]}: {who}" + (f" ({', '.join(roles[:3])})" if roles else "")
            told = role_day(who, day, items, decisions.get(f"{who}|{day}", []), role_days) \
                if rid == "role_assignment" else None
            apps = [n.lower() for n in _app_names(entries)] if rid in APP_TARGET_RULES else []
            if told:
                # what was given to whom - each decision once, however often it was logged - of everything the alert
                # holds that day: it keeps the rows of the scans before, and the title of the latest finding
                title, said, roles = told["title"], told["summary"], told["roles"]
                activities, done_to = told["activities"], sorted(set(done_to) | set(told["accounts"]))
                score, factors = _rated(told["factors"]), told["factors"]  # (the worst of the day)
                apps = told["apps"]  # (of the whole day)
            findings.append(Finding(
                key=f"diraudit|{rid}|{who}|{day}", rule_id=rid, severity=severity_for(score), score=score,
                factors=factors,
                title=title,
                summary=said,
                occurred_at=min(parse_time(a["activityDateTime"]) for a in entries),
                fields={"Initiated by": who, "Activities": ", ".join(activities), "Roles": ", ".join(roles) or "-",
                        **({"Done to": ", ".join(done_to[:10]) + (" ..." if len(done_to) > 10 else "")} if done_to else {})},
                # everybody it is about: who did it, the accounts it was done to, the application it was done to
                subjects=_subject(who) + done_to + [f"app:{n}" for n in apps],
                # (an entry of a new decision is among the rows whatever its time - one read late, behind fifty newer
                # ones, too: the alert store sees from them what it did not hold)
                evidence=[{
                    "Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
                    "Activity": a.get("activityDisplayName", ""),
                    "Category": a.get("category", ""),
                    "Initiated by": _initiator(a),
                    "Targets": _targets(a),
                    "Correlation ID": a.get("correlationId", ""),
                    "Audit ID": a.get("id", ""),
                    **({"_decision": decided.marks[id(a)]} if id(a) in decided.marks else {}),
                } for a in sorted(entries, key=lambda a: (new_decision(a), a["activityDateTime"]),
                                  reverse=True)[:EVIDENCE_ROWS]],
                recommendation=CHANGE_ADVICE,
                links=[("Open audit logs", AUDIT_URL)],
                # the next role given, secret added, policy changed by the same actor that day is a decision of
                # its own; help-desk routine (keys read, passwords reset) stays one reminder per person and week. A
                # further entry of a decision a scan before delivered is none: the alert may hold no row of it (one
                # of more than EVIDENCE_ROWS), it is still no decision the user has not seen.
                new_entries_reopen=rid not in ROUTINE_RULES and (
                    rid != "role_assignment" or any(new_decision(a) for a in entries)),
            ))
            if told:  # (rated by where each decision of the day was made from - an entry of it read before, too)
                days.append((findings[-1], role_days[f"{who}|{day}"], entries + _made_from(decisions.get(f"{who}|{day}"))))
        # the known attacker addresses: looked for when the scan has a finding or reads where an account acted from -
        # and when a role day (a mass deletion day) is kept of an account whose addresses of that day are kept, whatever
        # the scan reads (in a quiet tenant too, an address proven since rates the day at the next scan)
        addresses = _kept(ctx, "acted_addresses")
        watched = {f"{k.split('|', 1)[1].rpartition('|')[0]}|{d}" for k, v in watch.items() for d in v.get("days") or []}
        day_to_rate = not (role_days.keys() | settings_days.keys() | watched | deletion_days.keys()).isdisjoint(addresses)
        hostile = self._attacker_addresses(ctx, now) if findings or acted_from or day_to_rate else {}
        acted = acted_hostile(ctx, audits, hostile, addresses)
        # a known attacker address the actor acted from, read after the day's last change (a scan that reads none of
        # them): the day's alert is rated so too - made again from what the scans before kept of it
        remembered = self._remembered_days(ctx, acted, days, role_days, settings_days, decisions, rule_names, watch,
                                           self._watch_finding)
        findings += [f for f, _day, _entries in remembered]
        days += remembered
        # (a mass deletion day so too: rated by mark_attacker_addresses, as one of this scan's deletions is)
        findings += self._remembered_deletions(ctx, acted, deletion_days, set(deleted), automation)
        rated_as_days = {id(f) for f, _day, _entries in days}
        marked: dict[int, dict[str, str]] = {}
        if acted or hostile:
            # (on the days of its entries, in any entry of its maker, whichever scan read it)
            day_of = {a["id"]: f"{parse_time(a['activityDateTime']).astimezone():%Y-%m-%d}" for a in audits
                      if a.get("id")}
            marked = mark_attacker_addresses([f for f in findings if id(f) not in rated_as_days], acted, hostile,
                                             day_of)
        # the known attacker addresses each mass deletion alert was rated with, kept with its day: a later scan makes
        # the day again only for an address not among them (written only when that changed)
        noted = False
        for f in findings:
            day_kept = deletion_days.get(f.key.split("|", 2)[2]) if f.rule_id == "mass_deletion" else None
            if day_kept is None or id(f) not in marked:
                continue
            was = dict(day_kept.get("attacker") or {})
            rated = dict(sorted({**was, **marked[id(f)]}.items())[:ATTACKER_KEPT])
            if rated != was:
                day_kept["attacker"], noted = rated, True
        if noted:
            ctx.state.set("deletions", deletion_days)
        for f, day_kept, entries in days:
            rate_the_day(f, day_kept, entries, hostile, _acted_on(acted, f.key, day_kept))
        made = {f.rule_id for f, _day, _entries in remembered}
        if any(rid == "role_assignment" for rid, _who, _day in groups) or "role_assignment" in made:
            ctx.state.set("role_decisions", _recent(decisions))
            ctx.state.set("role_given", _recent(role_days))
        if any(rid == "role_settings" for rid, _who, _day in groups) or "role_settings" in made:
            ctx.state.set("role_settings", _recent(settings_days))
        if watch:
            # (the changes counted: only those a later scan may read again are held by their marks)
            keep_from = (parse_time(ctx.state.get("checkpoint")) - setting_minutes(
                ctx, "overlap_minutes", OVERLAP_MINUTES) - timedelta(minutes=2)).astimezone(timezone.utc).isoformat()
            kept_now = watch_days_kept(watch, keep_from, ctx.state.get("audit_backlog") or [], now)
            if kept_now != ctx.state.get("watch_days"):
                ctx.state.set("watch_days", kept_now)
        if s.get("app_origin_lookup", True):
            self._add_app_origins(ctx, findings, audits)
        if findings:
            try:  # what each finding saw that can tie it to another one - never in the way of the findings
                self._add_proof_keys(ctx, findings, audits, addresses, now, counted)
            except Exception:  # noqa: BLE001
                ctx.log.exception("What the audit findings saw could not be recorded")
        ctx.set_status(f"{_counted(count, 'audit event')} checked, {_counted(len(findings), 'finding')}")
        return findings

    # ---- what a finding saw (proof keys, see radar.plugins.signin_threats.proofkeys) ----
    @staticmethod
    def _add_proof_keys(ctx: PluginContext, findings: list[Finding], audits: list[dict],
                        addresses: dict[str, dict[str, str]], now, made: dict[str, dict] | None = None) -> None:
        """Record on each finding what its audit entries saw: the account that did it to somebody else (actor), the
        address it was done from (whether that was the actor's own then: read from the sign-in checks' history, when
        it is there), the device it registered, the application credential it added - and the known attacker
        address it names (``addresses``: acted_addresses). Responses (a revocation, a reset ...) are no step of
        anything: they carry none. ``made``: what the scans before kept of entries an alert counts that raised none
        when they were read (_proof_keys)."""
        from .signin_threats import proofkeys

        by_id = {a["id"]: a for a in audits if a.get("id")}
        by_row: dict[tuple[str, str, str], list[dict]] = defaultdict(list)  # rows without an audit id
        for a in audits:
            when = timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True)
            by_row[(a.get("correlationId") or "", when, a.get("activityDisplayName") or "")].append(a)
        history, judge = None, None
        path = ctx.data_dir.parent / "signin_threats" / "signins.db"
        if path.exists():
            try:
                from .signin_threats.history import SignInHistory
                from .signin_threats.rules import RuleContext

                history = SignInHistory(path, read_only=True)
                # (the sign-in checks' offices are their settings, not this plugin's: an office address counts as its
                # people's place here by being used by many, or as the actor's own)
                judge = proofkeys.Judge(RuleContext.build([], history, {}, now))
            except Exception as exc:  # noqa: BLE001 - what the entries say is recorded all the same
                ctx.log.info("The sign-in history is not readable for the audit findings' keys: %s", exc)
        try:
            for f in findings:
                if f.signal in RESPONSE_SIGNALS:
                    continue
                try:
                    f.keys = proofkeys.collapse(list(f.keys) + _proof_keys(ctx, f, by_id, by_row, addresses, judge,
                                                                           made))
                except Exception:  # noqa: BLE001 - the alert matters more than what ties it to another one
                    ctx.log.exception("What finding %s saw could not be recorded", f.key)
        finally:
            if history is not None:
                history.close()

    @staticmethod
    def _week_reads(ctx: PluginContext, who: str, week: str, audits: list[dict]) -> int:
        """Device secrets read by one person in one week, the scans before this one included: twelve reads over
        three scans are a bulk as much as twelve in one. Each entry counts once (every scan reads the overlap before
        its bookmark again); the weeks before the last three are forgotten."""
        kept = dict(ctx.state.get("sensitive_reads") or {})
        key = f"{who.lower()}|{week}"
        ids = list(dict.fromkeys([*kept.get(key, []), *(a["id"] for a in audits if a.get("id"))]))
        kept[key] = ids[-1000:]
        weeks = sorted({k.rsplit("|", 1)[1] for k in kept})[-3:]
        ctx.state.set("sensitive_reads", {k: v for k, v in kept.items() if k.rsplit("|", 1)[1] in weeks})
        return len(ids)

    @staticmethod
    def _attacker_addresses(ctx: PluginContext, now) -> dict[str, str]:
        """{address: what it was used in} - the addresses the sign-in checks proved to be an attacker's (their
        history, read only). Nothing when the sign-in checks never ran here."""
        import sqlite3

        path = ctx.data_dir.parent / "signin_threats" / "signins.db"
        if not path.exists():
            return {}
        try:
            from .signin_threats.indicators import Indicator

            conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
            try:
                rows = conn.execute("SELECT data FROM indicators WHERE kind='ip' AND expires>? AND ts<=?",
                                    (now.timestamp(), now.timestamp())).fetchall()
            finally:
                conn.close()
            return {i.value: i.describe() for i in (Indicator.from_json(data) for (data,) in rows)}
        except Exception as exc:  # noqa: BLE001 - a missing table, a locked file: the audit watch goes on without
            ctx.log.info("Known attacker addresses not readable: %s", exc)
            return {}

    # ---- app-only actions: who / where / which credential ----
    def _add_app_origins(self, ctx: PluginContext, findings: list[Finding], audits: list[dict]) -> None:
        """Alerts about changes an app made with its own credentials: the audit log names only the app. Add where
        it signed in from, which credential it used, and who uses the app themselves (the closest to 'who did it')."""
        by_corr: dict[str, list[dict]] = defaultdict(list)
        for a in audits:
            by_corr[a.get("correlationId") or ""].append(a)
        cache: dict = {}
        done = 0
        for f in sorted(findings, key=lambda f: -(f.score or 0)):
            if f.signal or (f.score or 0) < 25 or done >= APP_ORIGIN_MAX_PER_RUN:
                continue
            src = next((a for row in f.evidence for a in by_corr.get(row.get("Correlation ID") or "", []) if _sp_id(a)),
                       None)
            if not src:
                continue
            origin = self._app_origin(ctx, src, cache)
            done += 1
            if not origin:
                continue
            f.fields.update(origin)
            app = ((src.get("initiatedBy") or {}).get("app") or {}).get("displayName") or "The app"
            where = origin.get("App signed in from", "")
            cred = origin.get("App credential", "")
            f.factors = list(f.factors) + [(0, f"App-only change: Entra logs no person for it. {app} signed in from "
                                               f"{where}" + (f" with its {cred}" if cred else "")
                                               + " - whoever holds that credential there made the change")]
            f.summary += (f" App-only change (no person in the audit log): signed in from {where}"
                          + (f", {cred}" if cred else "") + ".")

    def _app_origin(self, ctx: PluginContext, audit: dict, cache: dict) -> dict[str, str] | None:
        sp = _sp_id(audit)
        when = parse_time(audit["activityDateTime"])
        key = (sp, when.replace(second=0, microsecond=0))
        if key in cache:
            return cache[key]
        cache[key] = None
        try:
            rows = ctx.graph.get("/beta/auditLogs/signIns", {
                "$filter": (f"createdDateTime ge {graph_time(when - APP_ORIGIN_LOOKBACK)} and "
                            f"createdDateTime le {graph_time(when + timedelta(seconds=30))} and "
                            f"servicePrincipalId eq '{sp}' and signInEventTypes/any(t: t eq 'servicePrincipal')"),
                "$orderby": "createdDateTime desc", "$top": "25"}).get("value") or []
        except Exception as exc:  # no access / throttled / test double: the alert simply stays as it is
            ctx.log.info("App sign-in lookup for %s failed: %s", sp, exc)
            return None
        ok = [r for r in rows if not (r.get("status") or {}).get("errorCode")
              and parse_time(r["createdDateTime"]) <= when + timedelta(seconds=30)]
        out: dict[str, str] = {}
        if not ok:
            out["App signed in from"] = (f"no sign-in of the app in the {int(APP_ORIGIN_LOOKBACK.total_seconds() // 60)} "
                                         f"min before (managed identity, or the sign-in log is delayed)")
        else:
            first_per_ip = {}
            for r in ok:
                first_per_ip.setdefault(r.get("ipAddress") or "?", r)
            out["App signed in from"] = "; ".join(_app_where(r) for r in list(first_per_ip.values())[:3])
            out["App credential"] = self._credential(ctx, ok[0], sp, cache)
            if len(first_per_ip) == 1 and ok[0].get("ipAddress"):
                out["People on that IP then"] = self._people_on_ip(ctx, ok[0]["ipAddress"], when)
        app_id = (ok[0].get("appId") if ok else "") or ((audit.get("initiatedBy") or {}).get("app") or {}).get("appId")
        if app_id:
            out["People using the app themselves"] = self._app_users(ctx, app_id, when, cache)
        cache[key] = out
        return out

    @staticmethod
    def _credential(ctx: PluginContext, row: dict, sp: str, cache: dict) -> str:
        kind = CREDENTIAL_KINDS.get(str(row.get("clientCredentialType") or "").lower(), row.get("clientCredentialType") or "")
        key_id = row.get("servicePrincipalCredentialKeyId") or ""
        if not key_id:
            return kind or "unknown credential"
        app_id = row.get("appId") or ""
        if ("creds", app_id) not in cache:
            creds = []
            try:
                apps = ctx.graph.get("/v1.0/applications", {"$filter": f"appId eq '{app_id}'",
                                                            "$select": "passwordCredentials,keyCredentials"}).get("value") or []
                obj = apps[0] if apps else ctx.graph.get(f"/v1.0/servicePrincipals/{sp}",
                                                         {"$select": "passwordCredentials,keyCredentials"})
                creds = (obj.get("passwordCredentials") or []) + (obj.get("keyCredentials") or [])
            except Exception as exc:
                ctx.log.info("Credential lookup for %s failed: %s", app_id, exc)
            cache[("creds", app_id)] = creds
        cred = next((c for c in cache[("creds", app_id)] if c.get("keyId") == key_id), None)
        if not cred:
            return f"{kind} {key_id[:8]} (no longer on the app)"
        start, end = parse_time(cred["startDateTime"]), parse_time(cred["endDateTime"])
        long_lived = " - long-lived secret" if kind == "client secret" and end - start > timedelta(days=370) else ""
        return f"{kind} '{cred.get('displayName') or key_id[:8]}' (valid {start:%d.%m.%Y} - {end:%d.%m.%Y}{long_lived})"

    @staticmethod
    def _people_on_ip(ctx: PluginContext, ip: str, when) -> str:
        """Users signing in interactively from the app's IP around the time: an attribution only on quiet networks."""
        try:
            rows = ctx.graph.get("/beta/auditLogs/signIns", {
                "$filter": (f"createdDateTime ge {graph_time(when - timedelta(minutes=15))} and "
                            f"createdDateTime le {graph_time(when + timedelta(minutes=15))} and ipAddress eq '{ip}' "
                            f"and signInEventTypes/any(t: t eq 'interactiveUser')"),
                "$select": "userPrincipalName", "$top": "999"}).get("value") or []
        except Exception as exc:
            ctx.log.info("Same-IP lookup failed: %s", exc)
            return "-"
        users = sorted({r.get("userPrincipalName") for r in rows if r.get("userPrincipalName")})
        if not users:
            return "nobody signed in interactively from it within ±15 min (server / automation host?)"
        if len(users) > 3:
            return f"shared network: {len(users)} people signed in from it within ±15 min - no attribution by IP"
        return ", ".join(users) + " (signed in interactively from the same IP within ±15 min)"

    @staticmethod
    def _app_users(ctx: PluginContext, app_id: str, when, cache: dict) -> str:
        """Who signs in to the app interactively (delegated) - typically its builder/operator."""
        if ("users", app_id) in cache:
            return cache[("users", app_id)]
        try:
            rows = ctx.graph.get("/beta/auditLogs/signIns", {
                "$filter": (f"createdDateTime ge {graph_time(when - timedelta(days=30))} and appId eq '{app_id}' "
                            f"and signInEventTypes/any(t: t eq 'interactiveUser')"),
                "$select": "userPrincipalName,createdDateTime", "$top": "200"}).get("value") or []
        except Exception as exc:
            ctx.log.info("App user lookup failed: %s", exc)
            rows = None
        if rows is None:
            text = "-"
        elif not rows:
            text = "nobody signed in to it interactively in 30 days (used only with its own credentials)"
        else:
            count = Counter(r.get("userPrincipalName") for r in rows if r.get("userPrincipalName"))
            last = {}
            for r in rows:
                last[r.get("userPrincipalName")] = max(last.get(r.get("userPrincipalName"), ""), r["createdDateTime"])
            text = ", ".join(f"{u} ({n}x, last {parse_time(last[u]).astimezone():%d.%m.})" for u, n in count.most_common(3))
        cache[("users", app_id)] = text
        return text

    # ---- cross-tenant access ----
    def _cross_tenant_finding(self, ctx: PluginContext, audit: dict, factors: list[tuple[int, str]]) -> Finding:
        who, when = _initiator(audit), parse_time(audit["activityDateTime"])
        partner, tenant_id = self._partner(ctx, audit)
        users = self._partner_users(ctx, tenant_id, when) if tenant_id else ""
        score = max(0, min(100, sum(p for p, _ in factors)))
        main = max(factors, key=lambda f: f[0])[1]
        changed = "; ".join(f"{p.get('displayName')}: {_compact(p.get('oldValue')) or '-'} -> {_compact(p.get('newValue'))}"
                            for t in audit.get("targetResources") or [] for p in t.get("modifiedProperties") or []
                            if p.get("displayName") not in (None, "isServiceProvider", "serviceProviderType")) or "-"
        default = "default" in (audit.get("activityDisplayName") or "").lower()
        return Finding(
            key=f"xtenant|{audit.get('id')}", rule_id="cross_tenant_access", severity=severity_for(score), score=score,
            factors=factors, subjects=[who.lower() if "@" in who else f"app:{who.lower()}"],
            title=(f"Cross-tenant trust changed by {who}: " + ("ALL external organisations" if default
                                                                 else partner or "partner organisation")),
            summary=(f"{who} changed the cross-tenant access settings"
                     + (f" for {partner}" if partner and not default else " (default for all organisations)" if default else "")
                     + f". {main}." + (f" Users of that tenant seen here recently: {users}." if users else "")),
            occurred_at=when,
            fields={"Initiated by": who, "Partner": "ALL (default setting)" if default else partner or "not identifiable",
                    "Change": changed, **({"Partner users seen (14 d)": users} if users else {})},
            evidence=[{"Time": timefmt.sortable(when, seconds=True), "Activity": audit.get("activityDisplayName", ""),
                       "Initiated by": who, "Targets": _targets(audit), "Correlation ID": audit.get("correlationId", ""),
                       "Audit ID": audit.get("id", "")}],
            recommendation=("Confirm the change was requested (ticket / partner agreement) and who made it. Trusting a "
                            "partner's MFA is common for close partners and avoids double prompts, but a compromised or "
                            "weakly protected partner tenant then passes your MFA policy. Trusting their device "
                            "compliance or allowing them to sync users needs a stronger reason."),
            links=[("Open audit logs", AUDIT_URL),
                   ("Cross-tenant access settings", "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/"
                                                    "CompanyRelationshipsMenuBlade/~/CrossTenantAccessSettings")],
        )

    def _partner(self, ctx: PluginContext, audit: dict) -> tuple[str, str]:
        """(name, tenant id) of the partner a cross-tenant event is about. Add events name the tenant; update events
        only name this tenant's policy, so the partner is the one whose current settings carry the new values."""
        tenant_id = _props(audit).get("tenantId") or _old_props(audit).get("tenantId") or ""
        if not tenant_id and "default" not in (audit.get("activityDisplayName") or "").lower():
            changes = cross_tenant_changes(audit)
            try:
                partners = ctx.graph.get("/v1.0/policies/crossTenantAccessPolicy/partners").get("value") or []
            except Exception as exc:
                ctx.log.info("Cross-tenant partner lookup failed: %s", exc)
                return "", ""
            hits = [p.get("tenantId") for p in partners if partner_matches(p, changes)]
            if len(hits) != 1:
                return (f"one of {len(hits)} partners with these settings" if hits else ""), ""
            tenant_id = hits[0]
        return (self._tenant_name(ctx, tenant_id), tenant_id) if tenant_id else ("", "")

    @staticmethod
    def _tenant_name(ctx: PluginContext, tenant_id: str) -> str:
        names = dict(ctx.state.get("tenant_names") or {})
        if tenant_id not in names:
            try:
                info = ctx.graph.get(f"/v1.0/tenantRelationships/findTenantInformationByTenantId(tenantId='{tenant_id}')")
                names[tenant_id] = f"{info.get('displayName') or '?'} ({info.get('defaultDomainName') or tenant_id})"
            except Exception as exc:
                ctx.log.info("Tenant name lookup failed: %s", exc)
                return f"tenant {tenant_id}"
            ctx.state.set("tenant_names", names)
        return names[tenant_id]

    @staticmethod
    def _partner_users(ctx: PluginContext, tenant_id: str, when) -> str:
        """Users from the partner tenant who signed in here recently (the people the change affects)."""
        try:
            rows = ctx.graph.get("/beta/auditLogs/signIns", {
                "$filter": f"createdDateTime ge {graph_time(when - timedelta(days=14))} and homeTenantId eq '{tenant_id}'",
                "$select": "userPrincipalName", "$top": "500"}).get("value") or []
        except Exception as exc:
            ctx.log.info("Partner user lookup failed: %s", exc)
            return ""
        users = sorted({str(r.get("userPrincipalName") or "").lower() for r in rows} - {""})
        return ", ".join(users[:8]) + (f" (+{len(users) - 8})" if len(users) > 8 else "") if users else "none in 14 days"

    def _system_actor(self, ctx: PluginContext, audit: dict, names: list[str], owners: dict) -> bool:
        """One of Microsoft's own services at work (a consequence, not a decision): an application whose name is on
        ``names`` AND that is Microsoft's - the tenant that owns it, read from the directory. Any application of the
        tenant can be called "MS-PIM": the name alone counts only for an actor that names no application id at all (as
        Microsoft logs some of its services). An entry that names a user's sign-in name is that user's (as _initiator
        says) - never a system actor's: whoever creates an account chooses its name; a user object with only an id
        comes with Microsoft's services too (MS-PIM). Owner not known (gone, not readable now): not taken for
        Microsoft's - the entry is judged."""
        by = audit.get("initiatedBy") or {}
        user = by.get("user") or {}
        if user.get("userPrincipalName"):  # (the one who acted, as _initiator names it; an id alone comes with services too)
            return False
        app = by.get("app") or {}
        if not _matches(str(app.get("displayName") or app.get("servicePrincipalName") or ""), names):
            return False
        sp, app_id = str(app.get("servicePrincipalId") or ""), str(app.get("appId") or "")
        sp, app_id = (sp if _GUID.fullmatch(sp) else ""), (app_id if _GUID.fullmatch(app_id) else "")
        return not (sp or app_id) or self._app_owner(ctx, sp, app_id, owners) in netintel.MICROSOFT_TENANTS

    @staticmethod
    def _app_owner(ctx: PluginContext, sp: str, app_id: str, owners: dict) -> str:
        """The tenant that owns an application ('' when not known): its service principal's appOwnerOrganizationId -
        of an application, not a managed identity. Read once per service principal and kept (it does not change); a
        read that failed is remembered for this scan only (None - not kept: asked again by the next scan)."""
        key = sp or f"app:{app_id}"
        if key not in owners:
            path = f"/v1.0/servicePrincipals/{sp}" if sp else f"/v1.0/servicePrincipals(appId='{app_id}')"
            try:
                found = ctx.graph.get(path, {"$select": "appOwnerOrganizationId,servicePrincipalType"}) or {}
            except OperationCancelled:
                raise
            except Exception as exc:  # noqa: BLE001 - gone, not allowed, throttled: judged, asked again next scan
                ctx.log.info("Owner of application %s not readable: %s", sp or app_id, exc)
                owners[key] = None
                return ""
            kind = str(found.get("servicePrincipalType") or "Application").lower()
            owners[key] = str(found.get("appOwnerOrganizationId") or "").lower() if kind == "application" else ""
        return owners[key] or ""

    @staticmethod
    def _assist_sp_id(ctx: PluginContext, now) -> str | None:
        """Object id of Microsoft's Assist API service principal in this tenant (cached for a day)."""
        cached = ctx.state.get("assist_sp")
        if cached and now - parse_time(cached["at"]) < timedelta(days=1):
            return cached["id"]
        try:
            found = ctx.graph.get("/v1.0/servicePrincipals", {"$filter": f"appId eq '{ASSIST_API_APP_ID}'",
                                                              "$select": "id"}).get("value") or []
        except Exception as exc:
            ctx.log.warning("Could not look up the Assist API service principal: %s", exc)
            return cached["id"] if cached else None
        sp_id = found[0]["id"] if found else None
        ctx.state.set("assist_sp", {"at": now.isoformat(), "id": sp_id})
        return sp_id

    @staticmethod
    def _support_case_record(audit: dict, by: str) -> Finding:
        """A Microsoft 365 support case was opened: kept as a record (context for the engineer's role assignment)."""
        when = parse_time(audit["activityDateTime"])
        return Finding(
            key=f"supportcase|{audit.get('id')}", rule_id="role_assignment", severity=Severity.INFO, score=0,
            signal="support_case", subjects=[by],
            title=f"Microsoft 365 support case opened by {by}",
            summary=(f"{by} opened a support case in the Microsoft 365 admin center: the Microsoft Support tenant was "
                     f"added as cross-tenant service provider. Microsoft engineers get the read-only 'Microsoft 365 "
                     f"Support Engineer' role while they work on it (record only, no alert)."),
            occurred_at=when, fields={"Initiated by": by, "Support tenant": MS_SUPPORT_TENANT},
            evidence=[{"Time": timefmt.sortable(when, seconds=True), "Activity": audit.get("activityDisplayName", ""),
                       "Initiated by": by, "Targets": _targets(audit), "Correlation ID": audit.get("correlationId", "")}],
            links=[("Open audit logs", AUDIT_URL),
                   ("About support case access", "https://learn.microsoft.com/microsoft-365/admin/"
                                                 "support-diagnostic-information-collection")],
        )

    @staticmethod
    def _consent_memory(ctx: PluginContext) -> dict[str, str]:
        """What was granted to which application before (see consent_findings). Versions before 1.0.14 kept it by
        the application's NAME, and a new application named like one that holds a permission passed as known. Such
        entries are moved to the service principals that carry the name NOW - at the first scans after the update,
        whether or not a consent comes along: what existed then is what the name meant, a look-alike made later is
        new. A few names per scan (one request each); a name not asked for yet counts as before. A name that no
        application carries any more is forgotten."""
        granted = dict(ctx.state.get("consent_granted") or {})
        names = sorted({k.rsplit("|", 2)[0] for k in granted if not k.startswith(("id:", "name:")) and k.count("|") >= 2})
        moved = False
        for name in names[:CONSENT_NAMES_PER_SCAN]:
            if _GUID.fullmatch(name):
                ids = [name]  # (kept by its id already: the grant named no application)
            else:
                try:
                    found = list(ctx.graph.get_all("/v1.0/servicePrincipals", {
                        "$filter": "displayName eq '" + name.replace("'", "''") + "'", "$select": "id,displayName"},
                        max_pages=2))
                except Exception as exc:  # noqa: BLE001 - no access / throttled: asked again by the next scan
                    ctx.log.info("Consent memory not moved to application ids yet: %s", exc)
                    break
                ids = sorted({str(sp["id"]).lower() for sp in found
                              if sp.get("id") and str(sp.get("displayName") or "").lower() == name})
            for key in [k for k in granted if k.rsplit("|", 2)[0] == name and not k.startswith(("id:", "name:"))]:
                first = granted.pop(key)
                for sp in ids:
                    new = f"id:{sp}{key[len(name):]}"
                    granted[new] = min(granted.get(new, first), first)
            moved = True
        if moved:
            ctx.state.set("consent_granted", granted)
        return granted

    @staticmethod
    def _app_names(ctx: PluginContext, events: list[ConsentEvent]) -> dict[str, str]:
        """Names of service principals that a grant event identifies only by id (looked up once, cached)."""
        names = dict(ctx.state.get("sp_names") or {})
        named = {e.client_id for e in events if e.client}
        for sp in sorted({e.client_id for e in events if e.client_id and e.client_id not in named} - set(names))[:20]:
            try:
                names[sp] = ctx.graph.get(f"/v1.0/servicePrincipals/{sp}", {"$select": "displayName"}).get("displayName") or sp
            except Exception:  # deleted app or no access: keep the id
                names[sp] = sp
        ctx.state.set("sp_names", names)
        return names

    @staticmethod
    def _user_consent_allowed(ctx: PluginContext, now) -> bool | None:
        """Can users consent to apps themselves? (authorization policy, cached; None: not known - never read)."""
        cached = ctx.state.get("user_consent")
        if cached and now - parse_time(cached["at"]) < timedelta(hours=EXCLUSION_CACHE_HOURS):
            return bool(cached["allowed"])
        try:
            policy = ctx.graph.get("/v1.0/policies/authorizationPolicy")
            policy = (policy.get("value") or [policy])[0]
            assigned = (policy.get("defaultUserRolePermissions") or {}).get("permissionGrantPoliciesAssigned") or []
            allowed = any(str(p).lower().startswith(USER_CONSENT_POLICY_PREFIX) for p in assigned)
        except Exception as exc:
            ctx.log.warning("Could not read the user consent setting: %s", exc)
            return bool(cached["allowed"]) if cached else None
        ctx.state.set("user_consent", {"at": now.isoformat(), "allowed": allowed})
        return allowed

    @staticmethod
    def _consent_policy_finding(audit: dict, reason: str) -> Finding:
        who, when = _initiator(audit), parse_time(audit["activityDateTime"])
        return Finding(
            key=f"consentpolicy|{audit.get('id')}", rule_id="consent_grant", severity=Severity.HIGH, score=75,
            factors=[(75, reason)], title=f"User consent to apps enabled by {who}",
            summary=f"{who} changed the authorization policy. {reason}. This is how illicit consent grant phishing "
                    f"gets mailbox/file access without an admin.",
            occurred_at=when, fields={"Initiated by": who},
            evidence=[{"Time": timefmt.sortable(when, seconds=True), "Activity": audit.get("activityDisplayName", ""),
                       "Initiated by": who, "Targets": _targets(audit), "Correlation ID": audit.get("correlationId", "")}],
            recommendation="Revert unless this was a decided policy change (Entra ID > Enterprise apps > Consent and "
                           "permissions > Do not allow user consent).",
            links=[("Open audit logs", AUDIT_URL)],
        )

    @staticmethod
    def _exclusion_groups(ctx: PluginContext, now) -> dict[str, dict]:
        """{group id: {name, policies, mfa[, via]}} of groups excluded from any enforced CA policy, and the groups
        inside them (cached a few hours; a list from before nested groups were read is read again at once)."""
        cached = ctx.state.get("ca_exclusion_groups")
        if cached and cached.get("nested") and now - parse_time(cached["at"]) < timedelta(hours=EXCLUSION_CACHE_HOURS):
            return cached["groups"]
        try:
            groups = entra.ca_exclusion_groups(ctx.graph)
        except Exception as exc:
            ctx.log.warning("Could not read Conditional Access exclusions: %s", exc)
            return cached["groups"] if cached else {}
        ctx.state.set("ca_exclusion_groups", {"at": now.isoformat(), "groups": groups, "nested": True})
        return groups

    @staticmethod
    def _role_read_paused(ctx: PluginContext, now, usable: bool = True) -> bool:
        """Is RADAR waiting after a read of the role groups that failed (role_groups_failed)? A refusal (not allowed, not
        licensed) is asked again after EXCLUSION_CACHE_HOURS; a passing failure at the next scan, and when it fails
        again after ROLE_READ_RETRY, doubled each time up to EXCLUSION_CACHE_HOURS - while there is a copy of the groups
        (``usable``); without one, at the latest after half the overlap. A record that could not be read is none (it
        is let go: _clean_state)."""
        failed = ctx.state.get("role_groups_failed")
        if failed is None:
            return False
        at, streak = parse_time(failed["at"]), failed["streak"]
        if at > now:
            return False  # (written while the clock was ahead)
        longest = timedelta(hours=EXCLUSION_CACHE_HOURS)
        refused = failed["refused"]
        pause = longest if refused else \
            timedelta(0) if streak <= 1 else min(longest, ROLE_READ_RETRY * 2 ** min(streak - 2, 10))
        if not usable and not refused:
            # no copy to tell an add by: a pause longer than half the overlap lets an add pass unread for good (the
            # scans that read it again are over before RADAR asks again)
            pause = min(pause, setting_minutes(ctx, "overlap_minutes", OVERLAP_MINUTES) / 2)
        return now - at < pause

    @staticmethod
    def _role_read_failed(ctx: PluginContext, now, exc: BaseException) -> None:
        """Keep a failed read of the role groups with its time (role_groups_failed): asked again after a pause."""
        failed = ctx.state.get("role_groups_failed")
        streak = failed.get("streak") if isinstance(failed, dict) else 0
        streak = streak if isinstance(streak, int) and not isinstance(streak, bool) and 0 <= streak < 1000 else 0
        ctx.state.set("role_groups_failed", {"at": now.isoformat(), "streak": streak + 1, "refused": _refusal(exc)})

    def _role_groups(self, ctx: PluginContext, now, stale=None) -> dict:
        """The groups that can hold admin roles and the roles they hold: {"at": when read, "groups": {group id: name},
        "active": {group id: [[role, scope, template id], ...]}, "eligible": the same of PIM's eligibilities} -
        "active" or "eligible" None: not readable (entra.held_roles). Read at the first group change of a scan, kept
        EXCLUSION_CACHE_HOURS - and read again before that when ``stale`` (a function of the copy) says it may not hold
        what the scan's entries changed (see _scan).

        A copy that cannot be read (a part damaged, no time, dated ahead of the clock) or from before the roles were read
        is read again at once. A read that fails is kept with its time and asked again after a pause - a refusal after
        EXCLUSION_CACHE_HOURS, a passing failure at the next scan, then less and less often (_role_read_paused) -, said
        in the log at each try; meanwhile the copy as it is counts (roles that could not be read: the alert says so).
        Eligibilities that cannot be read - Entra ID P2 and a permission RADAR does not ask for: most installations - are
        kept as such and not asked for again until the copy is read again; said once, no warning. Eligibilities that
        failed for a passing reason are not known: asked again as above.

        Besides the copy: what the copies read so far said of each group (role_groups_seen - see observe_copy), and the
        groups a copy read again no longer lists, with what the copy before said of them ("gone"): an add to a group
        deleted before the scan read it is still told, rated from that copy."""
        seen = self._groups_seen(ctx)
        copy = role_copy(ctx.state.get("role_groups"), now)
        observe_copy(seen, copy)  # (kept with the next copy read: _keep_seen)
        copy = self._with_seen(copy, seen)
        fresh = copy["whole"] and now - copy["at"] < timedelta(hours=EXCLUSION_CACHE_HOURS)
        if (fresh and not (stale and stale(copy))) or self._role_read_paused(ctx, now, copy["at"] is not None):
            return copy
        try:
            groups = entra.role_groups(ctx.graph)
        except OperationCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - the copy as it is, even out of date (the alert says what it knows)
            ctx.log.warning("Could not read the groups that can hold admin roles: %s", exc)
            self._role_read_failed(ctx, now, exc)
            return copy
        try:
            names = entra.role_definitions(ctx.graph) if groups else {}
            active = entra.held_roles(ctx.graph, entra.ROLE_ASSIGNMENTS, groups, names, now) if groups else {}
        except OperationCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - the alert is raised all the same, and says so
            ctx.log.warning("Could not read the roles of the groups that can hold admin roles: %s", exc)
            self._role_read_failed(ctx, now, exc)
            found = {"at": now.isoformat(), "groups": groups, "active": None, "eligible": None}
            ctx.state.set("role_groups", found)  # (the groups as read: not read again while RADAR waits)
            return self._with_seen(role_copy(found, now), self._keep_seen(ctx, seen, copy, role_copy(found, now), now))
        passing = False
        try:
            eligible = entra.held_roles(ctx.graph, entra.ROLE_ELIGIBILITIES, groups, names, now) if groups else {}
        except OperationCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - optional: an alert says that it does not know them
            passing, eligible = not _refusal(exc), None
            ctx.log.info("Eligible roles of the groups that can hold admin roles not readable%s: %s",
                         " now (read again later)" if passing else
                         " (PIM: Entra ID P2 and RoleEligibilitySchedule.Read.Directory)", exc)
            if passing:
                self._role_read_failed(ctx, now, exc)
        found = {"at": now.isoformat(), "groups": groups, "active": active, "eligible": eligible,
                 **({"retry": True} if passing else {})}
        ctx.state.set("role_groups", found)
        if not passing:
            ctx.state.delete("role_groups_failed")
        return self._with_seen(role_copy(found, now), self._keep_seen(ctx, seen, copy, role_copy(found, now), now))

    @staticmethod
    def _groups_seen(ctx: PluginContext) -> dict:
        """What the copies of the role groups said of each group (role_groups_seen, see observe_copy): {"held": {group
        id: the latest time a copy listed a role of it}, "none": {group id: the first time after that a copy listed
        none}, "later": {group id: the times after that it listed none}, "gone": {group id: the group as the last copy
        that listed it had it, and when it was found gone}}."""
        kept = ctx.state.get("role_groups_seen")
        kept = kept if isinstance(kept, dict) else {}  # (its shape: _clean_state)
        return {"held": {g: parse_time(t) for g, t in (kept.get("held") or {}).items()},
                "none": {g: parse_time(t) for g, t in (kept.get("none") or {}).items()},
                "later": {g: [parse_time(t) for t in ts] for g, ts in (kept.get("later") or {}).items()},
                "gone": {g: dict(r) for g, r in (kept.get("gone") or {}).items()}}

    @staticmethod
    def _keep_seen(ctx: PluginContext, seen: dict, before: dict, after: dict, now) -> dict:
        """``seen`` with what the copy read now (``after``) says - and the one it takes the place of (``before``): a
        group the new one no longer lists is gone, kept with what ``before`` said of it (KEPT_DAYS); one listed again
        is not. Of the groups neither copy lists nor gone, nothing is kept. Kept as role_groups_seen."""
        for copy in (before, after):
            observe_copy(seen, copy)
        if before["at"] is not None:
            for gid, name in before["groups"].items():
                if gid not in after["groups"] and gid not in seen["gone"]:
                    seen["gone"][gid] = {"name": name, "at": before["at"].isoformat(), "since": now.isoformat(),
                                         **{kind: None if before[kind] is None else list(before[kind].get(gid) or [])
                                            for kind in ("active", "eligible")}}
        since = (now - timedelta(days=KEPT_DAYS)).isoformat()
        seen["gone"] = {g: r for g, r in seen["gone"].items()
                        if g not in after["groups"] and _sortable_time(r["since"]) >= since}
        known = set(after["groups"]) | set(seen["gone"])
        for kind in ("held", "none", "later"):
            seen[kind] = {g: t for g, t in seen[kind].items() if g in known}
        ctx.state.set("role_groups_seen", {"held": {g: t.isoformat() for g, t in seen["held"].items()},
                                           "none": {g: t.isoformat() for g, t in seen["none"].items()},
                                           "later": {g: [t.isoformat() for t in ts] for g, ts in seen["later"].items()},
                                           "gone": seen["gone"]})
        return seen

    @staticmethod
    def _with_seen(copy: dict, seen: dict) -> dict:
        """The copy with what the copies said (``seen``), and the groups gone that it does not list."""
        return {**copy, "seen": seen, "gone": {g: r for g, r in seen["gone"].items() if g not in copy["groups"]}}

    @staticmethod
    def _held_at(held: dict, gid: str, since: datetime, news: dict) -> tuple[dict, set[str]]:
        """The roles a group held when a member was added at ``since``, as far as the log shows: those of the copy read
        after it (``held``: _group_held), without a role the scans read given to the group after the add and before the
        copy was read, with one taken from it then (``news``: _group_news - the entries that name the role; the latest
        undone first). However the scans fell - the add told before such a change was made, or by a copy read after
        it - the add is rated so: a role given to the group later is an alert of its own. Left with none, nothing is
        taken off for it (_held_then: a change after the add was read). Also returned: the entries taken back. A copy
        read before the add, or roles not read: as they are."""
        read = held.get("at")
        if read is None or read < since or held.get("active") is None:
            return held, set()
        out = {kind: None if held.get(kind) is None else [list(r) for r in held[kind]] for kind in ("active", "eligible")}
        undone: set[str] = set()
        changes = sorted(((at, entry) for entry, (_read, at, groups, _give) in news.get("roles", {}).items()
                          if at is not None and gid in groups and since < at <= read), reverse=True)
        for _at, entry in changes:
            what = (news.get("what") or {}).get(entry)
            kind = "eligible" if what and what[2] else "active"
            if what is None or out[kind] is None:
                continue  # (a role the entry does not name, or roles not read: nothing to undo)
            name, template, _eligible_for = what
            # (the same role for the whole tenant: an entry names no scope - one given in a part of the directory, an
            # administrative unit, adds no points and is left as listed)
            same = [r for r in out[kind] if not _held_where(str(r[1])) and (
                (template and str(r[2]).lower() == template) or str(r[0]).lower() == name.lower())]
            if news["roles"][entry][3]:
                out[kind] = [r for r in out[kind] if r not in same]
            elif not same:
                out[kind].append([name, "/", template])
            undone.add(entry)
        return {**out, "at": read}, undone

    @staticmethod
    def _held_then(copy: dict, gid: str, since: datetime, news: dict, undone: bool = False) -> str:
        """Why the group may have held a role when a member was added at ``since`` - though the copy, read after that,
        lists none: a copy read before listed one and none read after it says it held none from before the add on
        (``copy["seen"]``), or the scans read a role given to the group or taken from it after the add, up to when the
        copy was read (``news``: _group_news). When _held_at took such a change back (``undone``), the change is what
        is said - not a copy read after the add that listed a role: that may be the role the change gave. '' when
        nothing says so."""
        read, seen = copy.get("at"), copy.get("seen") or {}
        if read is None or read < since:
            return ""  # (read before the add: nothing is taken off anyway)
        may = ": it may have held one when this change was made"
        held, none = (seen.get("held") or {}).get(gid), (seen.get("none") or {}).get(gid)
        if held is not None and held > since and not undone:
            return f"the group held a role when its roles were read at {timefmt.stamp_year(held)}, after this change" + may
        changes = [(at, give) for _read, at, groups, give in news.get("roles", {}).values()
                   if at is not None and gid in groups and at <= read]
        after = sorted(at for at, _give in changes if at > since)
        if after:
            return f"a role of the group was given or taken at {timefmt.stamp_year(after[0])}, after this change" + may
        # the latest of what was read of the group before the change: a role held or given - or none held, one taken
        # (and the copy read after it lists none, with no change read in between: none from then on)
        before = [(at, give, "entry") for at, give in changes] + ([(held, True, "copy")] if held is not None else []) \
            + ([(none, False, "copy")] if none is not None and none <= since else [])
        if before:
            at, gave, what = max(before, key=lambda b: (b[0], b[1]))  # (of the same time: one held)
            if gave:
                return ((f"the group held a role when its roles were read at {timefmt.stamp_year(at)}" if what == "copy"
                         else f"a role was given to the group at {timefmt.stamp_year(at)}")
                        + ", before this change, and nothing read says it held none when this change was made")
        return ""

    def _watch_finding(self, ctx: PluginContext, rid: str, who: str, period: str, day: dict, name: str,
                       entries: list[dict]) -> Finding:
        """The alert of an actor's day (week) under a WATCHLIST rule as its day says (watch_finding) - secrets read in
        bulk that week (_week_reads) weigh more: +25, below High."""
        read = self._week_reads(ctx, who, period, entries) if rid == "sensitive_reads" else None
        f = watch_finding(rid, who, period, day, name, entries, read)
        if read is not None and read >= SENSITIVE_READS_BULK:
            f.factors = list(f.factors) + [(25, f"{read} device secrets read by the same person in one week")]
            f.score = min(69, f.score + 25)
            f.severity = severity_for(f.score)
        return f

    @staticmethod
    def _remembered_days(ctx: PluginContext, acted: dict[str, dict[str, str]], days: list, role_days: dict,
                         settings_days: dict, decisions: dict, rule_names: dict, watch: dict | None = None,
                         make_watch=None) -> list[tuple[Finding, dict, list]]:
        """The role and settings days - and the other rules' days (weeks) of an actor (``watch``: watch_days; made by
        ``make_watch``: _watch_finding) - of which this scan read no change, made again from what the scans before kept
        of them (role_day, role_settings_finding, watch_day) - each whose rating a known attacker address the actor
        acted from that day changes (``acted``: acted_hostile; not yet among those the day kept). Its key is the
        alert's: the alert is rated as one scan of the whole day rates it - higher, and back if it was dismissed. No
        entry is among its evidence: it brings back nothing the alert holds. A day that cannot be made again from what
        was kept is let go, said in the log: it never ends the scan."""
        have = {f.key for f, _day, _entries in days}
        out = []
        for key in sorted(acted):
            who, _, day = key.rpartition("|")
            for rid, kept in (("role_assignment", role_days), ("role_settings", settings_days)):
                if key not in kept or f"diraudit|{rid}|{key}" in have or not ctx.rule_enabled(rid):
                    continue
                was = _day_rating(kept[key])[1]
                if sorted({**was, **acted[key]})[:ATTACKER_KEPT] == sorted(was)[:ATTACKER_KEPT]:
                    continue
                try:
                    if rid == "role_settings":
                        f = role_settings_finding(who, day, [], kept)
                    else:
                        told = role_day(who, day, [], decisions.get(key, []), kept)
                        if not told:
                            continue
                        f = remembered_role_finding(who, day, told, kept[key], rule_names.get(rid, rid))
                except Exception:  # noqa: BLE001 - what was kept of one day never ends the scan
                    ctx.log.exception("What the scans before kept of %s (%s) cannot be used; it is let go", key, rid)
                    kept.pop(key, None)
                    # (saved at once: otherwise every scan after would try the day again and log it again)
                    ctx.state.set("role_settings" if rid == "role_settings" else "role_given", _recent(kept))
                    continue
                out.append((f, kept[key], _made_from(decisions.get(key)) if rid == "role_assignment" else []))
        on_days: dict[str, list[str]] = defaultdict(list)  # "actor|day" -> the watched days (weeks) it is part of
        for mark, kept in (watch or {}).items():
            for d in kept.get("days") or []:
                on_days[f"{mark.split('|', 1)[1].rpartition('|')[0]}|{d}"].append(mark)
        for mark in sorted({m for key in acted for m in on_days.get(key, [])}):
            rid, _, rest = mark.partition("|")
            who, _, period = rest.rpartition("|")
            if f"diraudit|{mark}" in have or not ctx.rule_enabled(rid) or rid not in rule_names or make_watch is None:
                continue
            kept = watch[mark]
            was = _day_rating(kept)[1]
            if sorted({**was, **_acted_on(acted, f"diraudit|{mark}", kept)})[:ATTACKER_KEPT] == \
                    sorted(was)[:ATTACKER_KEPT]:
                continue
            try:
                f = make_watch(ctx, rid, who, period, kept, rule_names[rid], [])
            except Exception:  # noqa: BLE001 - what was kept of one day never ends the scan
                ctx.log.exception("What the scans before kept of %s cannot be used; it is let go", mark)
                watch.pop(mark, None)
                continue
            out.append((f, kept, []))
        return out

    @staticmethod
    def _remembered_deletions(ctx: PluginContext, acted: dict[str, dict[str, str]], kept: dict[str, dict],
                              read: set[tuple[str, str]], automation: list[str]) -> list[Finding]:
        """The mass deletion days of an actor of which this scan read no deletion (``read``: the (actor, day) of those
        it read), made again from what the scans before kept of them (``kept``: deletions, as this scan keeps them) -
        each whose actor acted that day from a known attacker address its alert was not rated with yet (``acted``:
        acted_hostile; the day's "attacker": those it was rated with). Its key is the alert's, and it is rated as one of
        this scan's deletions is (mark_attacker_addresses): as one scan of the whole day rates it - higher, and back
        if it was dismissed. No entry is among its evidence: it brings back nothing the alert holds. A day below the
        limit stays no alert. A day that cannot be made again from what was kept is let go, said in the log: it never
        ends the scan."""
        if not kept or not acted or not ctx.rule_enabled("mass_deletion"):
            return []
        by_day: dict[str, dict[str, str]] = defaultdict(dict)  # (as mark_attacker_addresses looks them up)
        for key, found in acted.items():
            by_day[key.lower()].update(found)
        limits, out = None, []
        for key in sorted(kept):
            who, _, day = key.rpartition("|")
            if (who, day) in read:
                continue  # (this scan's finding of the day: made of it all, and rated so)
            found = {ip for actor in _actors({"Initiated by": who}) for ip in by_day.get(f"{actor}|{day}", {})}
            was = sorted(kept[key].get("attacker") or {})[:ATTACKER_KEPT]
            if sorted(set(was) | found)[:ATTACKER_KEPT] == was:
                continue
            try:
                limits = limits if limits is not None else deletion_limits(ctx)
                made = mass_deletion_findings({(who, day): []}, limits, automation,
                                              {key: json.loads(json.dumps(kept[key]))})
            except Exception:  # noqa: BLE001 - what was kept of one day never ends the scan
                ctx.log.exception("What the scans before kept of %s (mass_deletion) cannot be used; it is let go", key)
                kept.pop(key, None)
                # (saved at once: otherwise every scan after would try the day again and log it again)
                ctx.state.set("deletions", kept)
                continue
            for f in made:
                f.evidence, f.new_entries_reopen = [], False
            out += made
        return out

    @staticmethod
    def _told_before(ctx: PluginContext, checkpoint):
        """(Was an entry logged before this version's first scan - at or before the bookmark the version before left
        (its newest entry read), outside what that version still owed (its backlog)? - a function of the entry; the
        local day of that bookmark, '' for none). Such an entry the version before told of - or, delivered late, never
        read: the two cannot be told apart; the changes of PIM settings of that day and the days before are filed as
        it filed them (_scan). Taken at the first scan of this version and kept (told_line): a new installation has no
        bookmark - nothing was logged before it. Kept in a shape that cannot be read: none (_clean_state)."""
        kept = ctx.state.get("told_line")
        if not isinstance(kept, dict):
            gaps = [list(p) for p in ctx.state.get("audit_backlog") or []
                    if isinstance(p, (list, tuple)) and len(p) == 2]
            kept = {"line": checkpoint if isinstance(checkpoint, str) else None, "gaps": gaps}
            ctx.state.set("told_line", kept)
        # (the bookmark, the backlog and told_line as _clean_state left them: times each, within 50 years)
        line = parse_time(kept["line"]) if kept["line"] else None
        gaps = [(parse_time(a), parse_time(b)) for a, b in kept["gaps"]]
        if line is None:
            return (lambda audit: False), ""

        def before(audit: dict) -> bool:
            # (an entry of this scan: its time was read already - _scan reads every entry's time first)
            at = parse_time(audit["activityDateTime"])
            return at <= line and not any(a <= at <= b for a, b in gaps)
        return before, f"{line.astimezone():%Y-%m-%d}"

    def _group_findings(self, ctx: PluginContext, role_groups: dict, changes: list[tuple[list[dict], str]],
                        automation: list[str], told_before, told_day: str, news: dict) -> list[Finding]:
        """The alerts of members and owners added to role-assignable groups (``changes``: the entries of each, the
        group), rated by the roles the group held when the change was made, as far as the log shows them (_held_at).
        Each change is told once, and as it was first told: one read again - the scans after it read the overlap
        before their bookmark again -, or its second entry (PIM for Groups logs one assignment as requested and completed), is not rated
        anew (by what the group holds now: a role given to it since is an alert of its own) - the alert stays as it was
        told (group_told: the entries told and the rating, by alert). A change of which an entry was logged before the
        update (``told_before``: DirectoryAuditPlugin._told_before) - or an assignment through PIM for Groups of the day
        of the update or before (``told_day``: its alert is the one of that day, and its first entry may have been told
        by the version before) - is rated as the version before rated such changes: the alert the user decided about is
        not brought back by this version knowing more of the same change (RATED_BEFORE). A group no longer listed when
        the copy was read again is still told, rated from the copy that listed it - and said gone
        (``role_groups["gone"]``)."""
        told = dict(ctx.state.get("group_told") or {})  # (its shape: _clean_state)
        before = dict(told)
        out = []
        for entries, gid in changes:
            key = _group_key(entries)
            ids = [_short(str(a.get("id") or json.dumps(a, sort_keys=True, default=str))) for a in entries]
            record = told.get(key) or {}
            known = list(record.get("entries") or [])
            if all(i in known for i in ids):
                continue
            gone = role_groups["gone"].get(gid) if gid not in role_groups["groups"] else None
            if gone:
                held = {kind: gone[kind] for kind in ("active", "eligible")}
                held["at"] = parse_time(gone["at"]) if gone.get("at") else None
                name, gone_at = gone["name"], timefmt.stamp_year(parse_time(gone["since"]))
            else:
                held, name, gone_at = _group_held(role_groups, gid), role_groups["groups"][gid], ""
            kept_rating = record.get("rating")
            latest = max(parse_time(a["activityDateTime"]) for a in entries)
            if kept_rating is None:
                # (the roles the group held when the change was made, as far as the log shows: a role given to it
                # after the change is an alert of its own - _held_at)
                held, undone = self._held_at(held, gid, latest, news)
                # (PIM for Groups: an assignment of a day the version before read up to may be told by it - its second
                # entry, logged after the line, too: rated as that version rated it, the alert dismissed stays so)
                rating = group_roles_rating(held, latest, counted=not any(
                    told_before(a) for a in entries) and not (key.startswith("privgroup|pim|") and told_day
                                                              and key.rsplit("|", 1)[1] <= told_day),
                                            held_then=self._held_then(role_groups, gid, latest, news, bool(undone)),
                                            gone=bool(gone), made=bool(undone))
                rated_by = {**{k: held.get(k) for k in ("active", "eligible")},
                            "at": held["at"].isoformat() if held.get("at") else None}
            else:
                # told as it was first rated (another entry of it - PIM logs one assignment twice - or the same, read
                # again): a dismissed alert does not come back for it. The roles it was rated by are said as of when
                # they were read, when a copy read since lists others - and what to do is said of them, too
                rated_by = kept_rating["held"]
                was = {**rated_by, "at": parse_time(rated_by["at"]) if rated_by.get("at") else None}
                field, said = kept_rating["field"], kept_rating["said"]
                if was["active"] is not None and any(
                        (was[k] is None, sorted(map(tuple, was[k] or []))) !=
                        (held.get(k) is None, sorted(map(tuple, held.get(k) or []))) for k in ("active", "eligible")):
                    _f, field, said, _h = group_roles_rating(was, None, dated=True, gone=bool(gone))
                rating = (tuple(kept_rating["factor"]), field, said, kept_rating["holds"])
                held = was
            out.append(self._privileged_group_finding(entries, name, automation, held, rating, gone=gone_at))
            told[key] = {"at": latest.isoformat(), "entries": list(dict.fromkeys(known + ids))[-50:],
                         "rating": {"factor": list(rating[0]), "field": kept_rating["field"] if kept_rating else rating[1],
                                    "said": kept_rating["said"] if kept_rating else rating[2], "holds": rating[3],
                                    "held": rated_by}}
        # (kept for as long as an entry can be read again: KEPT_DAYS before the newest change told - and so many)
        times = {k: _sortable_time(str(v.get("at") or "")) for k, v in told.items()}
        newest = max(times.values(), default="")
        since = (parse_time(newest) - timedelta(days=KEPT_DAYS)).isoformat() if newest else ""
        told = dict(sorted(((k, v) for k, v in told.items() if times[k] and times[k] >= since),
                           key=lambda kv: times[kv[0]])[-2000:])
        if told != before:
            ctx.state.set("group_told", told)
        return out

    @staticmethod
    def _group_news(ctx: PluginContext, audits: list[dict], now) -> dict[str, dict]:
        """What the scans read that a copy of the role groups read before it may not hold, with when RADAR first read
        it: "roles" - the entries that gave a group a role, took one from it or made it eligible for one ({entry id:
        (when read, when logged, [the groups], given or taken)}); "created" - the groups created ({group id: when read}:
        a new group can be role-assignable); "what" - the role each of those entries names ({entry id: (name, template
        id, eligible)}: _held_at). By when it was read, not when it was logged: an entry logged late - or read late,
        after days off - is as new. Kept (role_group_news) for as long as an entry can be read again: the scans between
        - those with no group change - add theirs too. (When it was logged and to which groups: _held_then.)"""
        kept = ctx.state.get("role_group_news")
        kept = kept if isinstance(kept, dict) else {}  # (its shape: _clean_state)
        found = {"roles": {k: dict(v) for k, v in (kept.get("roles") or {}).items()},
                 "created": dict(kept.get("created") or {})}
        before = json.dumps(found, sort_keys=True)
        read_now = now.astimezone(timezone.utc).isoformat()
        # oldest logged first: all of them are read now, and of what was read at one time the last taken are kept
        for audit in sorted(audits, key=lambda a: _sortable_time(str(a.get("activityDateTime") or ""))):
            if (audit.get("result") or "").lower() != "success":
                continue
            groups = _group_role_change(audit)
            if groups:
                change = found["roles"].setdefault(
                    str(audit.get("id") or _short(json.dumps(audit, sort_keys=True, default=str))),
                    {"read": read_now, "at": _sortable_time(str(audit.get("activityDateTime") or "")) or None,
                     "groups": sorted(set(groups))[:20], "give": not _said(audit).startswith("remove")})
                # (also of one kept before the role was kept with it; a role given in a part of the directory - "Add
                # scoped member to role" - is not: the entry does not say where)
                if "role" not in change and _role(audit) and "scoped" not in _said(audit):
                    change.update({"role": [_role(audit), _props(audit).get("Role.TemplateId", "").lower()],
                                   "eligible": _eligible(audit)})
            gid = _created_group(audit)
            if gid:
                found["created"].setdefault(gid, read_now)
        since = (now - timedelta(days=KEPT_DAYS)).astimezone(timezone.utc).isoformat()
        # (the newest 500 of each, by when read - what this scan read, by when logged: taken oldest first, see above)
        found["roles"] = dict(sorted(((k, v) for k, v in found["roles"].items() if _sortable_time(v["read"]) >= since),
                                     key=lambda kv: _sortable_time(kv[1]["read"]))[-500:])
        found["created"] = dict(sorted(((k, v) for k, v in found["created"].items() if _sortable_time(v) >= since),
                                       key=lambda kv: _sortable_time(kv[1]))[-500:])
        if json.dumps(found, sort_keys=True) != before:
            ctx.state.set("role_group_news", found)
        return {"roles": {k: (parse_time(v["read"]), parse_time(v["at"]) if v.get("at") else None, v["groups"],
                              v.get("give", True)) for k, v in found["roles"].items()},
                "created": {k: parse_time(v) for k, v in found["created"].items()},
                "what": {k: (v["role"][0], v["role"][1], bool(v.get("eligible"))) for k, v in found["roles"].items()
                         if v.get("role")}}

    @staticmethod
    def _privileged_group_finding(audits: list[dict], group: str, automation: list[str], held: dict | None,
                                  rating: tuple, gone: str = "") -> Finding:
        """A member or owner added to a group that can hold admin roles: directly (one entry), or through PIM for
        Groups (the entries of one assignment: requested and completed - the admin who asked for it is the actor).
        Rated by the way in, then by what the group holds (``rating``: what group_roles_rating said of it; ``held``: the
        roles it was rated by - what to do is said of them). The points add up to the score: what takes points off takes
        no more than is left. ``gone``: the group no longer exists - when RADAR found it gone (the alert says so)."""
        audit = next((a for a in audits if (a.get("initiatedBy") or {}).get("user")), audits[0])
        who, when = _initiator(audit), min(parse_time(a["activityDateTime"]) for a in audits)
        grant = group_pim_grant(audit)
        eligible, owner = grant if grant else (False, "owner" in (audit.get("activityDisplayName") or "").lower())
        member = _member(audit)
        if eligible:  # one activation (with MFA, maybe an approval) away from it: a little less than having it
            factors = [(45, f"{member} was made eligible to own {group}, a role-assignable group - one activation "
                            f"away from deciding who its members are (PIM for Groups)")] if owner else \
                [(50, f"{member} was made eligible for {group}, a role-assignable group - one activation away from "
                      f"every role the group is given, and no role assignment is logged for it (PIM for Groups)")]
        elif owner:
            factors = [(55, f"{member} was made an owner of {group}, a role-assignable group - an owner decides who "
                            f"its members are" + (" (PIM for Groups)" if grant else ""))]
        else:
            factors = [(60, f"{member} was added to {group}, a role-assignable group - a member holds every role the "
                            f"group is given, now or later, and no role assignment is logged for it"
                            + (" (PIM for Groups)" if grant else ""))]
        role_factor, roles_field, holds_said, holds = rating
        factors.append(tuple(role_factor))
        if _matches(who, automation):
            factors.append((-30, f"Known automation of the tenant ({who})"))
        factors = _floored(factors)
        score = _rated(factors)
        rows = {kind: [r for r in (held or {}).get(kind) or []] for kind in ("active", "eligible")}
        advice = "Confirm it was requested and approved. " + (
            "The group no longer exists: check who deleted it and whether it was restored (a deleted group can be "
            "restored for 30 days, with its members and roles) - and what the account did while it was a member."
            if gone else _group_advice(member, eligible, owner, holds, bool(rows["active"]), bool(rows["eligible"])))
        if gone:
            holds_said = f"{_sentence(holds_said)} The group no longer exists: it was not among the role-assignable " \
                         f"groups read at {gone}"
        subjects = _subject(who) + ([str(member).lower()] if "@" in str(member) else [])
        return Finding(
            # one assignment through PIM is logged more than once, and read again by the next scan: its key is what
            # was given to whom on which day
            key=_group_key(audits),
            rule_id="privileged_group", severity=severity_for(score), score=score, factors=factors, subjects=subjects,
            title=(f"Made eligible {'to own' if owner else 'for'} a group that can hold admin roles: {member} -> {group}"
                   if eligible else
                   f"{'Owner' if owner else 'Member'} added to a group that can hold admin roles: {member} -> {group}"),
            # (what the group holds is listed in its field; why that counts is the risk assessment's - each said once)
            summary=f"{factors[0][1]}. {_sentence(holds_said)} Initiated by {who}.",
            occurred_at=when,
            fields={"Group": group + (" (no longer exists)" if gone else ""), "Roles of the group": roles_field,
                    "Owner" if owner else "Member": member,
                    "Initiated by": who,
                    **({"Through": "PIM for Groups" + (" (eligible)" if eligible else "")} if grant else {})},
            evidence=[{"Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
                       "Activity": a.get("activityDisplayName", ""), "Initiated by": _initiator(a), "Targets": _targets(a),
                       "Correlation ID": a.get("correlationId", ""), "Audit ID": a.get("id", "")}
                      for a in sorted(audits, key=lambda a: a["activityDateTime"], reverse=True)],
            recommendation=advice,
            links=[("Open audit logs", AUDIT_URL)],
        )

    @staticmethod
    def _device_removed_signal(audit: dict) -> Finding | None:
        """A device was removed from the directory: the answer to an alert about its registration (matched by the
        device's id - without one in the entry there is nothing to tie it to)."""
        details = {str(d.get("key")).replace(" ", "").lower(): str(d.get("value") or "").strip()
                   for d in audit.get("additionalDetails") or [] if isinstance(d, dict)}
        device_id = details.get("deviceid", "")
        if not _GUID.fullmatch(device_id):
            return None
        who, when = _initiator(audit), parse_time(audit["activityDateTime"])
        device = next((clean for t in audit.get("targetResources") or []
                       if str(t.get("type", "")).lower() == "device"
                       for clean in [str(t.get("displayName") or "").replace("\x00", "").strip()] if clean), "") or "a device"
        return Finding(
            key=f"devdel|{audit.get('id')}", rule_id="device_registration", severity=Severity.INFO, score=0,
            signal="device_removed", subjects=[],
            title=f"Device removed: {device}",
            summary=f"{device} was removed from Entra ID by {who}. The sign-in tokens it held are gone with it.",
            occurred_at=when, fields={"Device": device, linkify.DEVICE_ID_FIELD: device_id, "Initiated by": who},
            evidence=[{"Time": timefmt.sortable(when, seconds=True), "Activity": audit.get("activityDisplayName", ""),
                       "Initiated by": who, "Targets": device, "Correlation ID": audit.get("correlationId", "")}],
        )

    @staticmethod
    def _device_signal(audit: dict) -> Finding:
        """A user registered a device: persistence step of device-code phishing - only a chain link on its own."""
        who, when = _initiator(audit), parse_time(audit["activityDateTime"])
        # (the log pads some device names with NUL characters)
        device = next((clean for t in audit.get("targetResources") or []
                       if str(t.get("type", "")).lower() == "device"
                       for clean in [str(t.get("displayName") or "").replace("\x00", "").strip()] if clean), "") or "a device"
        details = {str(d.get("key")): str(d.get("value") or "").strip() for d in audit.get("additionalDetails") or []
                   if isinstance(d, dict)}
        device_id = details.get("Device Id", "")
        kind = ", ".join(v for v in (details.get("Device Trust Type", ""), details.get("Device OS", ""))
                         if v and v.lower() != "unknown")
        address = str(((audit.get("initiatedBy") or {}).get("user") or {}).get("ipAddress") or "").strip()
        who = who.lower() if "@" in who else who
        return Finding(
            key=f"devreg|{audit.get('id')}", rule_id="device_registration", severity=Severity.LOW, score=30,
            signal="device_registered", subjects=[who],
            title=f"Device registered by {who}: {device}",
            summary=(f"{who} registered {device} in Entra ID" + (f" from {address}" if address else "")
                     + ". A registered device gets long-lived sign-in tokens - "
                     "after a phished session this is how attackers stay in. Recorded; it comes up when it follows on from a suspicion."),
            occurred_at=when,
            fields={"User": who, "Device": device, **({linkify.DEVICE_ID_FIELD: device_id} if device_id else {}),
                    **({"Kind": kind} if kind else {}), **({"Registered from": address} if address else {})},
            evidence=[{"Time": timefmt.sortable(when, seconds=True), "Activity": audit.get("activityDisplayName", ""),
                       "Initiated by": who, "Targets": device, "Correlation ID": audit.get("correlationId", "")}],
            recommendation=("If the user did not set up this device: remove it (Entra ID > Devices), revoke the "
                            "user's sessions and reset the password - the device keeps its tokens otherwise."),
            links=[("Open audit logs", AUDIT_URL)],
        )

    @staticmethod
    def _revocation_signal(audit: dict) -> Finding:
        """Sessions of a user were revoked (manually or by a password change): remediation context."""
        when = parse_time(audit["activityDateTime"])
        upn = next((t.get("userPrincipalName") for t in audit.get("targetResources") or [] if t.get("userPrincipalName")), "")
        return Finding(
            key=f"revoked|{audit.get('id')}", rule_id="session_revocations", severity=Severity.INFO, score=0,
            signal="sessions_revoked", subjects=[upn],
            title=f"Sessions revoked: {upn or 'unknown'}",
            summary=f"All refresh tokens / sessions of {upn} were revoked by {_initiator(audit)} (context, no alert).",
            occurred_at=when, fields={"Account": upn, "Initiated by": _initiator(audit)},
        )

    @staticmethod
    def _password_signal(audit: dict) -> Finding:
        """The password of an account was reset - by an admin, through self-service reset (which asks for the
        person's MFA methods) or on-premises: remediation context, linked to the alerts about the account
        (radar.correlation.RESPONSES). A plain self-service CHANGE is left out on purpose: it only needs the current
        password, so whoever knows the password can do it - that is no response. The same goes for "Change user
        password" made by the account itself (see _own_change)."""
        upn = next((t.get("userPrincipalName") for t in audit.get("targetResources") or [] if t.get("userPrincipalName")), "")
        when = parse_time(audit["activityDateTime"])
        how = PASSWORD_RESET_ACTIVITIES[(audit.get("activityDisplayName") or "").lower()]
        by = _initiator(audit)
        if "sync" in by.lower():
            how = "changed on-premises, synced to Entra"
        return Finding(
            key=f"pwreset|{audit.get('id')}", rule_id="session_revocations", severity=Severity.INFO, score=0,
            signal="password_reset", subjects=[upn],
            title=f"Password reset: {upn or 'unknown'}",
            summary=f"The password of {upn} was reset ({how}) by {by} (context, no alert).",
            occurred_at=when, fields={"Account": upn, "Initiated by": by, "How": how},
        )

    @staticmethod
    def _enabled_signal(audit: dict) -> Finding:
        """'Account enabled' as silent context: a disabled account that is enabled again can sign in again, so
        "the account was disabled" no longer lowers the risk of alerts about it (radar.correlation.RESPONSES)."""
        upn = next((t.get("userPrincipalName") for t in audit.get("targetResources") or [] if t.get("userPrincipalName")), "")
        when = parse_time(audit["activityDateTime"])
        return Finding(
            key=f"enabled|{audit.get('id')}", rule_id="guest_invites", severity=Severity.INFO, score=0,
            signal="account_enabled", subjects=[upn],
            title=f"Account enabled: {upn or 'unknown'}",
            summary=f"{upn} was enabled by {_initiator(audit)} (context signal, no alert on its own).",
            occurred_at=when, fields={"Account": upn, "Initiated by": _initiator(audit)},
        )

    @staticmethod
    def _disabled_signal(audit: dict) -> Finding:
        """'Account disabled' as a silent context signal (correlates with earlier private-mailbox guest invites)."""
        upn = next((t.get("userPrincipalName") for t in audit.get("targetResources") or [] if t.get("userPrincipalName")), "")
        when = parse_time(audit["activityDateTime"])
        return Finding(
            key=f"disabled|{audit.get('id')}", rule_id="guest_invites", severity=Severity.INFO, score=0,
            signal="account_disabled", subjects=[upn],
            title=f"Account disabled: {upn or 'unknown'}",
            summary=f"{upn} was disabled by {_initiator(audit)} (context signal, no alert on its own).",
            occurred_at=when, fields={"Account": upn, "Initiated by": _initiator(audit)},
        )

    @staticmethod
    def _exclusion_finding(audit: dict, group_id: str, info: dict | str) -> Finding:
        info = info if isinstance(info, dict) else {"name": info, "policies": [], "mfa": True}
        group, mfa = info.get("name", group_id), bool(info.get("mfa"))
        policies = ", ".join(info.get("policies") or []) or "Conditional Access"
        added = (audit.get("activityDisplayName") or "").lower().startswith("add")
        who = _initiator(audit)
        member = next((t.get("userPrincipalName") or t.get("displayName") for t in audit.get("targetResources") or []
                       if str(t.get("type", "")).lower() == "user"), None) or "an account"
        score = (80 if mfa else 60) if added else 15
        # a group inside an excluded group: excluded through it
        which = f"{group}, which is inside {info['via']} and so" if info.get("via") else f"{group}, which"
        if mfa:
            reason = (f"{member} was added to {which} is excluded from MFA - it can now sign in with a password only"
                      if added else f"{member} was removed from MFA exclusion group {group} (MFA applies again)")
        else:
            reason = (f"{member} was added to {which} is excluded from the Conditional Access policy/policies "
                      f"{policies} - those protections no longer apply to the account"
                      if added else f"{member} was removed from {group} ({policies} apply again)")
        kind = "MFA exclusion group" if mfa else "CA exclusion group"
        when = parse_time(audit["activityDateTime"])
        return Finding(
            key=f"mfaexcl|{audit.get('id')}", rule_id="mfa_exclusion_change", severity=severity_for(score), score=score,
            factors=[(score, reason)],
            title=(f"Added to {kind} {group}: {member}" if added else f"Removed from {kind} {group}: {member}"),
            summary=f"{reason}. Initiated by {who}.",
            occurred_at=when,
            fields={"Group": group, "Excluded from": policies, "Member": member, "Initiated by": who,
                    **({"Inside": info["via"]} if info.get("via") else {})},
            evidence=[{"Time": timefmt.sortable(when, seconds=True), "Activity": audit.get("activityDisplayName", ""),
                       "Initiated by": who, "Targets": _targets(audit), "Correlation ID": audit.get("correlationId", "")}],
            recommendation=("Confirm this exclusion was approved and is needed. Every MFA exclusion is a password-only "
                            "door into the tenant - prefer restricting the account to its networks instead."
                            if added else "No action needed."),
            links=[("Open audit logs", AUDIT_URL)],
        )

    @staticmethod
    def _enables_from_before(ctx: PluginContext, audits: list[dict], now) -> list[dict]:
        """Once each: the "Enable account" events and the password resets of the last 30 days. They are context for
        the alerts already on record: which disabled accounts were enabled again ("account disabled" is then no
        lasting response), and which accounts got a new password since."""
        wanted = {"enables_backfilled": ["Enable account"],
                  "resets_backfilled": ["Reset password (self-service)", "Reset password (by admin)", "Reset user password",
                                        "Change user password"]}
        have, out = {a.get("id") for a in audits}, []
        for flag, names in wanted.items():
            if ctx.state.get(flag):
                continue
            try:
                which = " or ".join(f"activityDisplayName eq '{n}'" for n in names)
                flt = f"activityDateTime ge {graph_time(now - timedelta(days=30))} and ({which})"
                got = list(ctx.graph.get_all("/v1.0/auditLogs/directoryAudits", {"$filter": flt, "$top": "500"}, max_pages=5))
            except Exception:  # noqa: BLE001 - tried again with the next run
                ctx.log.warning("Earlier events not readable (%s)", ", ".join(names), exc_info=True)
                continue
            ctx.state.set(flag, now.isoformat())
            out += [a for a in got if a.get("id") not in have]
            have |= {a.get("id") for a in got}
        return out

    def _keep_account_events(self, ctx: PluginContext, audits: list[dict], now) -> None:
        """Password resets, MFA methods, devices, accounts and admin roles for the live map's feed (account_events).
        Never in the way of the alerts: whatever goes wrong here is logged and left."""
        try:
            path = Path(ctx.data_dir) / account_events.FILE
            if not path.exists():  # first time: the feed starts with the last two days, not empty
                audits = list(self._fetch(ctx, now - timedelta(hours=48), 20)) + audits
            account_events.merge(path, account_events.normalise(audits), now)
        except Exception:  # noqa: BLE001 - a feed nicety must not cost an alert
            ctx.log.warning("Account events for the live map not kept", exc_info=True)

    @staticmethod
    def _fetch(ctx: PluginContext, since, max_pages: int, until=None, read: dict | None = None):
        """Only the categories the rules need (provisioning/sync is most of the volume). ``until``: no later than
        that (a gap read afterwards). ``read`` is told how the reading went: "cut" when the page limit stopped it with
        more to come, "first" / "last" the times of the first and the last entry in the order Graph listed them."""
        base = f"activityDateTime ge {graph_time(since)}" + (f" and activityDateTime le {graph_time(until)}" if until else "")
        cats = " or ".join(f"category eq '{c}'" for c in CATEGORIES)
        try:
            yield from DirectoryAuditPlugin._pages(ctx, {"$filter": f"{base} and ({cats})", "$top": "999"}, max_pages, read)
        except GraphError as exc:
            if exc.status != 400:
                raise
            ctx.log.warning("Category filter not accepted (%s); fetching all audit events", exc.message)
            yield from DirectoryAuditPlugin._pages(ctx, {"$filter": base, "$top": "999"}, max_pages, read)

    @staticmethod
    def _pages(ctx: PluginContext, params: dict, max_pages: int, read: dict | None):
        path = "/v1.0/auditLogs/directoryAudits"
        paged = getattr(ctx.graph, "get_pages", None)  # (a stand-in for Graph may only list the entries)
        for page in paged(path, params, max_pages=max_pages) if paged else [ctx.graph.get_all(path, params, max_pages=max_pages)]:
            for audit in page:
                if read is not None and audit.get("activityDateTime"):
                    read.setdefault("first", audit["activityDateTime"])
                    read["last"] = audit["activityDateTime"]
                yield audit
            if read is not None and page_cut(page):
                read["cut"] = True

    @staticmethod
    def _note_backlog(ctx: PluginContext, start, end, now) -> None:
        """Audit entries a scan did not read - more than ``max_pages`` at once: remember them as owed, the scans
        after this one read them (_read_backlog). Moving the bookmark on without that would lose them for good."""
        start = max(start, now - timedelta(days=BACKLOG_DAYS))
        if start >= end:
            return
        ctx.state.set("audit_backlog", list(ctx.state.get("audit_backlog") or []) + [[start.isoformat(), end.isoformat()]])
        ctx.log.warning("Audit entries from %s to %s were more than one scan reads: read by the scans after this one",
                        graph_time(start), graph_time(end))

    def _read_backlog(self, ctx: PluginContext, now) -> list[dict]:
        """A portion of the audit entries owed from earlier scans (see _note_backlog): the newest gap first,
        ``backlog_pages_per_run`` pages per scan; what is left of it stays owed. What is older than BACKLOG_DAYS is
        given up (the audit log keeps 7 to 30 days)."""
        owed = [list(p) for p in ctx.state.get("audit_backlog") or [] if isinstance(p, (list, tuple)) and len(p) == 2]
        if not owed:
            return []
        start, end = max(parse_time(owed[-1][0]), now - timedelta(days=BACKLOG_DAYS)), parse_time(owed[-1][1])
        out: list[dict] = []
        read: dict = {}
        if start < end:
            # (0: one page a scan - a backlog is always read on)
            pages = max(1, setting_number(ctx, ctx.settings, "backlog_pages_per_run", 50, int))
            out = list(self._fetch(ctx, start, pages, end, read))
        owed.pop()
        if read.get("cut") and read.get("first") and read.get("last"):
            first, last = parse_time(read["first"]), parse_time(read["last"])
            rest = (start, last + timedelta(seconds=1)) if last <= first else (last, end)  # (newest first, or oldest)
            if rest[0] < rest[1]:
                owed.append([rest[0].isoformat(), rest[1].isoformat()])
        ctx.state.set("audit_backlog", owed)
        ctx.log.info("%s read afterwards%s", _counted(len(out), "audit entry", "audit entries"),
                     f"; still owed: {_counted(len(owed), 'gap')}" if owed else "")
        return out

    @staticmethod
    def _invite_finding(audit: dict) -> Finding:
        who, email = _initiator(audit), guest_email(audit)
        score, reason = classify_invite(who, email)
        guest_id = next((t.get("id") for t in audit.get("targetResources") or [] if t.get("id")), audit.get("id"))
        when = parse_time(audit["activityDateTime"])
        return Finding(
            key=f"guest|{guest_id}", rule_id="guest_invites", severity=severity_for(score), score=score,
            factors=[(score, reason)], signal="guest_invite", subjects=[who, email],
            title=f"Guest invited by {who}: {email or 'external user'}",
            summary=f"{who} invited {email or 'an external user'} as a guest into the tenant. {reason}.",
            occurred_at=when,
            fields={"Invited by": who, "Guest": email or "-", "Assessment": reason},
            evidence=[{"Time": timefmt.sortable(when, seconds=True), "Activity": audit.get("activityDisplayName", ""),
                       "Initiated by": who, "Targets": _targets(audit), "Correlation ID": audit.get("correlationId", "")}],
            recommendation=("Check why a private mailbox needs guest access. Guests can receive shared files and Teams "
                            "content; remove the guest if not justified and review what was shared with it."
                            if score >= 45 else "Business guest - verify the sponsor still needs it."),
            links=[("Open audit logs", AUDIT_URL)],
        )
