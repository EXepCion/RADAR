"""Directory audit watch: alerts on sensitive tenant changes (roles, app secrets, consent, CA, federation, guests).

In a typical tenant most audit events are provisioning/sync, role events are dominated by the
PIM activation lifecycle and app events by Microsoft-internal services. Those are filtered out; what remains
is scored (0-100) and grouped per actor, rule and day.
"""
from __future__ import annotations

from .. import linkify, timefmt
from pathlib import Path
import fnmatch
import json
import re
from collections import Counter, defaultdict
import dataclasses
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .. import entra
from ..graph import GraphError, page_cut
from ..plugin_api import Finding, OperationCancelled, Plugin, PluginContext, Rule, Severity, StagedState
from .signin_threats.models import graph_time, parse_time
from .. import account_events
from .signin_threats import netintel
from .signin_threats.scoring import severity_for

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
    "role_assignment": [
        ("add eligible member to role", 45, "Made a user eligible for an admin role (PIM)"),
        ("add member to role in pim requested (timebound)", 55, "Assigned a time-bound admin role (PIM)"),
        ("add scoped member to role", 55, "Assigned a scoped admin role"),
        ("add member to role", 55, "Assigned an admin role directly (permanent)"),
        ("update role setting in pim", 55, "Changed PIM role settings (activation rules / approval / MFA)"),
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
                factors.append((20, "Added reply address(es) to an existing application - where its sign-in tokens "
                                    "are sent: " + ", ".join(added[:4]) + (" ..." if len(added) > 4 else "")))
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


def mass_deletion_findings(deleted: dict[tuple[str, str], list[dict]], limits: dict,
                           automation: list[str], earlier: dict | None = None) -> list[Finding]:
    """One finding per actor and day that deleted many accounts, groups or applications. An application and its
    enterprise application, and an object deleted and then deleted for good, are one thing.

    ``earlier`` ({"actor|day": what the scans before saw}) is kept across scans and updated in place: twelve
    accounts deleted over three scans are as many as twelve in one, and an entry read again counts once."""
    earlier = earlier if earlier is not None else {}
    out: list[Finding] = []
    for (who, day), audits in deleted.items():
        seen = earlier.get(f"{who}|{day}") or {}
        things: dict[str, set[str]] = defaultdict(set, {k: set(v) for k, v in (seen.get("things") or {}).items()})
        for_good: set[str] = set(seen.get("hard") or [])
        rows = {r.get("Audit ID") or json.dumps(r, sort_keys=True): r for r in seen.get("rows") or []}
        for a in audits:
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
        earlier[f"{who}|{day}"] = {"things": {k: sorted(v) for k, v in things.items()}, "hard": sorted(for_good),
                                   "rows": rows_now[:50], "first": first.isoformat()}
        over = {k: len(v) for k, v in things.items()
                if int(limits.get(k, MASS_DELETION.get(k, 0)) or 0) and len(v) >= int(limits.get(k, MASS_DELETION[k]))}
        if not over:
            continue
        what = ", ".join(f"{n} {k}" for k, n in sorted(over.items(), key=lambda kv: -kv[1]))
        ratio = max(n / int(limits.get(k, MASS_DELETION[k])) for k, n in over.items())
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


SENSITIVE_READS_BULK = 5  # secrets read by one person in a week from this count on: +25 (calibrated: IT reads 1-4/week)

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

FREEMAIL = ("gmail.", "googlemail.", "outlook.", "hotmail.", "live.", "msn.", "yahoo.", "ymail.", "icloud.", "me.com",
            "mac.com", "gmx.", "web.de", "proton.me", "protonmail.", "pm.me", "aol.", "yandex.", "mail.ru", "bluewin.ch",
            "hispeed.ch", "sunrise.ch", "zoho.", "tutanota.", "tuta.io", "qq.com", "163.com", "126.com", "foxmail.com",
            "fastmail.", "t-online.de", "freenet.de", "orange.fr", "free.fr", "laposte.net", "libero.it", "virgilio.it",
            "btinternet.com", "comcast.net", "verizon.net", "att.net", "shaw.ca", "rogers.com", "bigpond.com",
            "naver.com", "daum.net", "rediffmail.com", "seznam.cz", "wp.pl", "uol.com.br", "terra.com.br")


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
    if (audit.get("category") or "").lower() != "groupmanagement":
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


def _role_text(audit: dict) -> str:
    """'Owner on Contoso Production (Azure subscription)', 'Member of App Owners (group)' (PIM for Groups), or just
    the directory role's name."""
    role, scope, group = _role(audit), _scope(audit), _pim_group(audit)
    if role and scope:
        return f"{role} on {scope[1]} ({scope[0]})"
    return f"{role} of {group} (group)" if role and group else role


def _receivers(audit: dict) -> list[str]:
    return sorted({str(t.get("userPrincipalName")).lower() for t in audit.get("targetResources") or []
                   if str(t.get("type", "")).lower() == "user" and "@" in str(t.get("userPrincipalName") or "")})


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


def mark_attacker_addresses(findings: list[Finding], acted_from: dict[str, dict[str, datetime]],
                            hostile: dict[str, str]) -> None:
    """A change whose actor acted from a known attacker address around that time says so: the address is named
    (which ties the alert to everything else about that address) and the finding weighs more."""
    for f in findings:
        actors = {m.lower() for field in ("Initiated by", "Invited by")
                  for m in re.findall(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", str(f.fields.get(field) or ""))}
        hits = sorted({ip for actor in actors for ip, when in acted_from.get(actor, {}).items()
                       if ip in hostile and f.occurred_at is not None and abs(f.occurred_at - when) <= timedelta(days=1)})
        made_from = str(f.fields.get("Registered from") or "").strip()  # (a device registration names its address)
        if made_from in hostile:
            hits = sorted({*hits, made_from})
        if not hits:
            continue
        f.fields["Known attacker address"] = "; ".join(f"{ip} - {hostile[ip]}" for ip in hits[:4])
        if f.signal:
            continue  # a context signal stays one; the address is what connects it
        f.factors = list(f.factors) + [(ATTACKER_ADDRESS_POINTS, f"Made from a known attacker address: {hits[0]} - "
                                                                 f"{hostile[hits[0]]}")]
        f.score = max(0, min(100, int(f.score or 0) + ATTACKER_ADDRESS_POINTS))
        f.severity = severity_for(f.score)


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


def _proof_keys(ctx: PluginContext, f: Finding, by_id: dict[str, dict], by_row: dict[tuple, list[dict]],
                acted_from: dict[str, dict[str, datetime]], judge) -> list:
    """The keys of one finding, from the audit entries behind its evidence rows (by their audit id, else by
    correlation id, time and activity). ``judge``: proofkeys.Judge over the sign-in checks' history (None: none)."""
    from ..plugin_api import ProofKey

    entries: dict[str, dict] = {}
    for row in f.evidence or []:
        if row.get("Audit ID"):
            found = [by_id[row["Audit ID"]]] if row["Audit ID"] in by_id else []  # (an earlier scan's: recorded then)
        else:
            found = by_row.get((row.get("Correlation ID") or "", row.get("Time") or "", row.get("Activity") or ""), [])
        for a in found:
            entries[a.get("id") or str(id(a))] = a
    times = [parse_time(a["activityDateTime"]) for a in entries.values()] + ([f.occurred_at] if f.occurred_at else [])
    first = min(times) if times else None
    out = []
    for a in entries.values():
        when = parse_time(a["activityDateTime"])
        user = (a.get("initiatedBy") or {}).get("user") or {}
        upn, uid = str(user.get("userPrincipalName") or "").strip().lower(), str(user.get("id") or "")
        ip = str(user.get("ipAddress") or "").strip()
        if "@" in upn and _acts_on_others(a):
            out.append(ProofKey("actor", upn, when, False, "audit"))
        if ip:
            own = False
            if judge is not None:
                try:
                    own = judge.gateway(ip, uid, when) or judge.address(ip, uid, when, first or when)
                except Exception as exc:  # noqa: BLE001 - not known to be the actor's own
                    ctx.log.info("Whether %s was the actor's own address is not known: %s", ip, exc)
            out.append(ProofKey("address", ip, when, own, "audit"))
        device = registered_device(a)
        if device:
            # (whether the organisation enrolled it is not in the audit log: the enrolment's own record says - alerts.py)
            out.append(ProofKey("device", device, when, False, "registered"))
        out += [ProofKey("credential", k, when, False, "registered") for k in added_credentials(a)]
    # a known attacker address the finding names (mark_attacker_addresses): when the actor acted from it - never own
    actors = {m.lower() for field in ("Initiated by", "Invited by")
              for m in re.findall(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", str(f.fields.get(field) or ""))}
    for part in str(f.fields.get("Known attacker address") or "").split(";"):
        ip = part.split(" - ")[0].strip()
        if not ip:
            continue
        seen = [parse_time(a["activityDateTime"]) for a in entries.values()
                if str(((a.get("initiatedBy") or {}).get("user") or {}).get("ipAddress") or "").strip() == ip]
        seen = seen or [acted_from[m][ip] for m in actors if ip in acted_from.get(m, {})]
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
    if rid == "named_locations" and any('"istrusted":true' in str(v).lower().replace(" ", "")
                                        for v in _props(audit).values()):
        factors.append((20, TRUSTED_LOCATION_REASON))
    if rid == "conditional_access" and activity.startswith("update"):
        factors += ca_weakening_factors(audit)
    role = _role(audit)
    if rid == "role_assignment" and role:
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
    if rid == "role_assignment" and _self_assigned(audit):
        factors.append((5, "Given to their own account"))
    who = _initiator(audit)
    if _matches(who, automation):
        factors.append((-30, f"Known automation of the tenant ({who})"))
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


def consent_findings(events: list[ConsentEvent], automation: list[str], user_consent_allowed: bool | None,
                     granted: dict[str, str] | None = None, names: dict[str, str] | None = None,
                     batch: list[dict] | None = None) -> list[Finding]:
    """One finding per app and week. The FIRST grant of a dangerous permission alerts; everything else (admin
    consents, read-only app permissions, re-grants) is a signal (see correlation.py).

    ``granted`` ({"id:<service principal>|kind|permission": first seen}) remembers grants across runs and is updated
    in place (entries an earlier version kept by the app's name still count until they are moved: _consent_memory);
    ``names`` maps service principal ids to names for events that do not carry one; ``batch`` (all audit events of
    the run) shows what an app did with a permission it gave itself and whether it removed it again.
    """
    granted = granted if granted is not None else {}
    names = dict(names or {})
    names.update({e.client_id: e.client for e in events if e.client and e.client_id})
    groups: dict[tuple, list[ConsentEvent]] = defaultdict(list)
    for e in events:
        app = e.client or names.get(e.client_id) or e.client_id or "unknown app"
        year, week, _ = e.when.astimezone().isocalendar()
        groups[(app, f"{year}-W{week:02d}")].append(e)
    out = []
    for (app, week), evs in sorted(groups.items(), key=lambda kv: min(e.when for e in kv[1])):
        start = min(e.when for e in evs).isoformat()
        actors = sorted({e.actor for e in evs})
        actor = ", ".join(actors)
        factors: list[tuple[int, str]] = []
        alert = False
        for kind in ("application", "delegated"):
            # remembered per application (its service principal), not per name: a new app named like one that
            # holds a permission is a new app
            pairs = {(_grant_holder(e, app), s) for e in evs if e.kind == kind for s in e.scopes}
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
            for key in keys.values():
                granted[key] = min(granted.get(key, start), start)
        if not factors:
            continue
        # only the most dangerous grant counts; the others are listed for information
        best = max(range(len(factors)), key=lambda i: factors[i][0])
        factors = [(p if i == best else 0, r) for i, (p, r) in enumerate(factors)]
        delegated = [e for e in evs if e.kind == "delegated"]
        if delegated and not any(e.all_principals for e in delegated) and not any(e.kind == "application" for e in evs):
            factors.append((-5, "Granted for a single user only"))
        if any(e.admin_consent is False for e in evs):
            if user_consent_allowed is False:
                factors.append((70, "A NON-ADMIN consented although user consent is disabled in this tenant"))
                alert = True
            else:
                if user_consent_allowed is None:  # (the setting could not be read: no guess is stated as a fact)
                    factors.append((0, "Whether users may consent to apps in this tenant could not be read - judged "
                                       "by what was granted"))
                if any(CONTENT_PERMISSION.match(s) for e in delegated for s in e.scopes):
                    factors.append((20, "User consent to mail/file access (illicit consent grant pattern)"))
                    alert = True
        usage: list[str] = []
        if app.lower() in {a.lower() for a in actors}:
            factors.append((0, "The app granted these permissions to itself (it can extend its own rights)"))
            for e in sorted((e for e in evs if e.kind == "application" and e.actor.lower() == app.lower()),
                            key=lambda e: e.when):
                used, removed = self_grant_usage(e.audit, batch or [])
                perm = ", ".join(sorted(e.scopes))
                usage.append(f"{perm}: " + ("; ".join(used) if used else "no change by the same program within "
                                                                         f"{int(SELF_GRANT_USE_WINDOW.total_seconds() // 60)} min")
                             + (f"; removed again after {int(removed)} s" if removed is not None else "; still assigned"))
                if removed is not None:
                    factors.append((0, f"Just-in-time use of {perm}: granted, used and removed within {int(removed)} s - "
                                       f"tidy, but an app that can grant itself permissions can do so at any time"))
        if all(_matches(a, automation) for a in actors):
            factors.append((-30, f"Known automation of the tenant ({actor})"))
        score = max(0, min(100, sum(p for p, _ in factors)))
        perms = {k: sorted(set().union(*(e.scopes for e in evs if e.kind == k))) for k in ("application", "delegated")}
        audits = [e.audit for e in evs]
        # the application by its id(s): another one may carry its name (linkify.APP_ID_FIELD)
        sp_ids = ", ".join(sorted({e.client_id.lower() for e in evs if e.client_id}))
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
            occurred_at=min(e.when for e in evs),
            fields={"Initiated by": actor, "App": app, **({linkify.APP_ID_FIELD: sp_ids} if sp_ids else {}),
                    "Application permissions": ", ".join(perms["application"]) or "-",
                    "Delegated permissions": ", ".join(perms["delegated"]) or "-",
                    "For": "all users" if any(e.all_principals for e in delegated) or perms["application"] else "one user",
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
        Rule("role_assignment", "Admin role assignments (no PIM activations)"),
        Rule("app_credentials", "App / service principal credentials added"),
        Rule("consent_grant", "App consent: tenant-wide app permissions (others only with other activity)"),
        Rule("conditional_access", "Conditional Access policy changes"),
        Rule("domain_federation", "Domain federation changes"),
        Rule("admin_credential_reset", "Admin password / MFA resets", default_enabled=False),
        Rule("guest_invites", "Guest invitations (only with other suspicious activity)"),
        Rule("mfa_exclusion_change", "Members added to groups excluded from Conditional Access"),
        Rule("sensitive_reads", "BitLocker keys / local admin passwords read"),
        Rule("app_owner_change", "Owners added to apps"),
        Rule("elevate_access", "Azure root access elevation by a Global Administrator"),
        Rule("device_registration", "Device registrations (shown when one follows on from a suspicion)"),
        Rule("session_revocations", "Session revocations (context: attack handled)"),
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
        "overlap_minutes": 30,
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
        checkpoint = ctx.state.get("checkpoint")
        since = (parse_time(checkpoint) - timedelta(minutes=float(s.get("overlap_minutes", 30))) if checkpoint
                 else now - timedelta(hours=float(s.get("initial_lookback_hours", 24))))
        ignore = list(s.get("ignore_initiators", []))
        system = list(s.get("system_initiators", SYSTEM_INITIATORS))  # (only Microsoft's own: _system_actor)
        owners = dict(ctx.state.get("app_owners") or {})  # service principal -> the tenant that owns its application
        known_owners = len(owners)
        automation = list(s.get("automation_initiators", []))
        active = [rid for rid in WATCHLIST if ctx.rule_enabled(rid)]

        exclusion_groups = self._exclusion_groups(ctx, now) if ctx.rule_enabled("mfa_exclusion_change") else {}
        groups: dict[tuple, list[tuple[dict, int, list]]] = defaultdict(list)
        invites: list[dict] = []
        exclusion_changes: list[tuple[dict, str, str]] = []
        privileged: list[tuple[dict, str]] = []
        pim_groups: dict[tuple, list[dict]] = defaultdict(list)  # (group, member, (eligible, owner), day) -> entries
        role_groups: dict[str, str] | None = None  # asked for when the first group change comes along
        disabled: list[dict] = []
        deleted: dict[tuple[str, str], list[dict]] = defaultdict(list)
        consents: list[dict] = []
        consent_policy: list[tuple[dict, str]] = []
        support_cases_opened: list[tuple[dict, str]] = []
        cross_tenant: list[tuple[dict, list]] = []
        context_signals: list[Finding] = []
        read: dict = {}
        audits = list(self._fetch(ctx, since, int(s.get("max_pages", 200)), read=read))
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
            # Groups that can hold admin roles: also checked before the system-actor filter (an approval adds the
            # member as a Microsoft service). PIM's own "Add member to group" is left out: it carries out an
            # assignment that PIM logs with the admin who made it - or an activation, which is routine.
            pim_grant = group_pim_grant(audit)
            if ctx.rule_enabled("privileged_group") and (audit.get("result") or "").lower() == "success" and (
                    pim_grant or (activity in ("add member to group", "add owner to group")
                                  and not self._system_actor(ctx, audit, PIM_ACTORS, owners))):
                if role_groups is None:
                    role_groups = self._role_groups(ctx, now)
                gid = _group_id(audit)
                if gid in role_groups:
                    if pim_grant:  # logged as requested and completed: one alert per assignment and day
                        pim_groups[(gid, _member(audit).lower(), pim_grant,
                                    when.astimezone().strftime("%Y-%m-%d"))].append(audit)
                    else:
                        privileged.append((audit, role_groups[gid]))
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
        findings += [self._privileged_group_finding([a], name, automation) for a, name in privileged]
        findings += [self._privileged_group_finding(entries, (role_groups or {})[gid], automation)
                     for (gid, *_rest), entries in pim_groups.items()]
        findings += [self._disabled_signal(a) for a in disabled]
        if deleted:
            gone = dict(ctx.state.get("deletions") or {})  # what the scans before saw, per actor and day
            findings += mass_deletion_findings(deleted, dict(s.get("mass_deletion") or {}), automation, gone)
            days = sorted({k.rsplit("|", 1)[1] for k in gone})[-3:]  # the last three days are enough to add up
            ctx.state.set("deletions", {k: v for k, v in gone.items() if k.rsplit("|", 1)[1] in days})
        findings += [self._support_case_record(a, by) for a, by in support_cases_opened]
        findings += [self._cross_tenant_finding(ctx, a, factors) for a, factors in cross_tenant]
        findings += context_signals
        owners = {k: v for k, v in owners.items() if v is not None}  # (a read that failed: asked again next scan)
        if len(owners) != known_owners:
            ctx.state.set("app_owners", owners)
        granted = self._consent_memory(ctx) if ctx.rule_enabled("consent_grant") else {}
        if consents:
            events = [e for e in (parse_consent(a) for a in consents) if e]
            findings += consent_findings(events, automation, self._user_consent_allowed(ctx, now), granted,
                                         self._app_names(ctx, events), batch=audits)
            ctx.state.set("consent_granted", granted)
        findings += [self._consent_policy_finding(a, reason) for a, reason in consent_policy]
        rule_names = {r.id: r.name for r in self.rules}
        # (``entries``, not ``audits``: after these alerts the whole batch is still needed - _add_app_origins finds
        # the app behind an alert of any of them by its correlation id; ``count`` is what the scan checked)
        for (rid, who, day), items in groups.items():
            entries = [a for a, _, _ in items]
            score, factors = max(((sc, f) for _, sc, f in items), key=lambda x: x[0])
            read = self._week_reads(ctx, who, day, entries) if rid == "sensitive_reads" else 0
            if read >= SENSITIVE_READS_BULK:
                factors = factors + [(25, f"{read} device secrets read by the same person in one week")]
                score = min(69, score + 25)
            activities = sorted({a.get("activityDisplayName", "") for a in entries})
            roles = sorted({_role_text(a) for a in entries} - {""})
            done_to = _done_to(entries, who)
            said = (f"{who} made {len(entries)} change(s) in {day}: {', '.join(activities)}. "
                    f"Targets: {_targets(entries[0])}" + (" ..." if len(entries) > 1 else ""))
            if rid == "role_assignment" and roles:
                # one assignment is logged several times (requested, completed, the directory's own entry): what
                # was given to whom is said once
                given: dict[str, set[str]] = {}
                for a in entries:
                    if _role_text(a):
                        given.setdefault(_role_text(a), set()).update(_receivers(a) or [""])
                assigned = sum(len(v) for v in given.values())
                own = any(_self_assigned(a) for a in entries)
                said = (f"{who} made {assigned} role assignment(s) in {day}: "
                        + linkify.cut_list((f"{role} for "
                                            f"{linkify.cut_list(sorted(x for x in to if x), 300) or 'an account'}"
                                            for role, to in sorted(given.items())), 500, "; ")
                        + (" - among them their own account" if own else "") + ".")
            findings.append(Finding(
                key=f"diraudit|{rid}|{who}|{day}", rule_id=rid, severity=severity_for(score), score=score,
                factors=factors,
                title=(f"{rule_names[rid]}: {who}" + (f" ({', '.join(roles[:3])})" if roles else "")),
                summary=said,
                occurred_at=min(parse_time(a["activityDateTime"]) for a in entries),
                fields={"Initiated by": who, "Activities": ", ".join(activities), "Roles": ", ".join(roles) or "-",
                        **({"Done to": ", ".join(done_to[:10]) + (" ..." if len(done_to) > 10 else "")} if done_to else {})},
                # everybody it is about: who did it, the accounts it was done to, the application it was done to
                subjects=_subject(who) + done_to + ([f"app:{n.lower()}" for n in _app_names(entries)]
                                                    if rid in APP_TARGET_RULES else []),
                evidence=[{
                    "Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
                    "Activity": a.get("activityDisplayName", ""),
                    "Category": a.get("category", ""),
                    "Initiated by": _initiator(a),
                    "Targets": _targets(a),
                    "Correlation ID": a.get("correlationId", ""),
                    "Audit ID": a.get("id", ""),
                } for a in sorted(entries, key=lambda a: a["activityDateTime"], reverse=True)[:50]],
                recommendation="Verify the change was planned and made by the right person. Revert it and "
                               "investigate the initiating account if not.",
                links=[("Open audit logs", AUDIT_URL)],
                # the next role given, secret added, policy changed by the same actor that day is a decision of
                # its own; help-desk routine (keys read, passwords reset) stays one reminder per person and week
                new_entries_reopen=rid not in ROUTINE_RULES,
            ))
        if findings:
            hostile = self._attacker_addresses(ctx, now)
            if hostile:
                mark_attacker_addresses(findings, acted_from, hostile)
        if s.get("app_origin_lookup", True):
            self._add_app_origins(ctx, findings, audits)
        if findings:
            try:  # what each finding saw that can tie it to another one - never in the way of the findings
                self._add_proof_keys(ctx, findings, audits, acted_from, now)
            except Exception:  # noqa: BLE001
                ctx.log.exception("What the audit findings saw could not be recorded")
        ctx.set_status(f"{count} audit event(s) checked, {len(findings)} finding(s)")
        return findings

    # ---- what a finding saw (proof keys, see radar.plugins.signin_threats.proofkeys) ----
    @staticmethod
    def _add_proof_keys(ctx: PluginContext, findings: list[Finding], audits: list[dict],
                        acted_from: dict[str, dict[str, datetime]], now) -> None:
        """Record on each finding what its audit entries saw: the account that did it to somebody else (actor), the
        address it was done from (whether that was the actor's own then: read from the sign-in checks' history, when
        it is there), the device it registered, the application credential it added - and the known attacker
        address it names. Responses (a revocation, a reset ...) are no step of anything: they carry none."""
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
                    f.keys = proofkeys.collapse(list(f.keys) + _proof_keys(ctx, f, by_id, by_row, acted_from, judge))
                except Exception:  # noqa: BLE001 - the alert matters more than what ties it to another one
                    ctx.log.exception("What finding %s saw could not be recorded", f.key)
        finally:
            if history is not None:
                history.close()

    @staticmethod
    def _week_reads(ctx: PluginContext, who: str, week: str, audits: list[dict]) -> int:
        """Device secrets read by one person in one week, the scans before this one included: twelve reads over
        three scans are a bulk as much as twelve in one. Each entry counts once (every scan reads the last half hour
        again); the weeks before the last three are forgotten."""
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
    def _role_groups(ctx: PluginContext, now) -> dict[str, str]:
        """{group id: name} of the groups that can hold admin roles (cached a few hours)."""
        cached = ctx.state.get("role_groups")
        if cached and now - parse_time(cached["at"]) < timedelta(hours=EXCLUSION_CACHE_HOURS):
            return cached["groups"]
        try:
            groups = entra.role_groups(ctx.graph)
        except Exception as exc:
            ctx.log.warning("Could not read the groups that can hold admin roles: %s", exc)
            return cached["groups"] if cached else {}
        ctx.state.set("role_groups", {"at": now.isoformat(), "groups": groups})
        return groups

    @staticmethod
    def _privileged_group_finding(audits: list[dict], group: str, automation: list[str]) -> Finding:
        """A member or owner added to a group that can hold admin roles: directly (one entry), or through PIM for
        Groups (the entries of one assignment: requested and completed - the admin who asked for it is the actor)."""
        audit = next((a for a in audits if (a.get("initiatedBy") or {}).get("user")), audits[0])
        who, when = _initiator(audit), min(parse_time(a["activityDateTime"]) for a in audits)
        grant = group_pim_grant(audit)
        eligible, owner = grant if grant else (False, "owner" in (audit.get("activityDisplayName") or "").lower())
        member = _member(audit)
        if eligible:  # one activation (with MFA, maybe an approval) away from it: a little less than having it
            factors = [(45, f"{member} was made eligible to own {group}, a group that can hold admin roles - one "
                            f"activation away from deciding who its members are (PIM for Groups)")] if owner else \
                [(50, f"{member} was made eligible for {group}, a group that can hold admin roles - one activation "
                      f"away from its roles, and no role assignment is logged for it (PIM for Groups)")]
        elif owner:
            factors = [(55, f"{member} was made an owner of {group}, a group that can hold admin roles - an owner "
                            f"decides who its members are" + (" (PIM for Groups)" if grant else ""))]
        else:
            factors = [(60, f"{member} was added to {group}, a group that can hold admin roles - its roles are now "
                            f"this account's, and no role assignment is logged for it" + (" (PIM for Groups)" if grant else ""))]
        if _matches(who, automation):
            factors.append((-30, f"Known automation of the tenant ({who})"))
        score = max(0, min(100, sum(p for p, _ in factors)))
        subjects = _subject(who) + ([str(member).lower()] if "@" in str(member) else [])
        what = ("eligible-owner" if owner else "eligible") if eligible else ("owner" if owner else "member")
        return Finding(
            # one assignment through PIM is logged more than once, and read again by the next scan: its key is what
            # was given to whom on which day
            key=(f"privgroup|pim|{_group_id(audit)}|{str(member).lower()}|{what}|{when.astimezone():%Y-%m-%d}" if grant
                 else f"privgroup|{audit.get('id')}"),
            rule_id="privileged_group", severity=severity_for(score), score=score, factors=factors, subjects=subjects,
            title=(f"Made eligible {'to own' if owner else 'for'} a group that can hold admin roles: {member} -> {group}"
                   if eligible else
                   f"{'Owner' if owner else 'Member'} added to a group that can hold admin roles: {member} -> {group}"),
            summary=f"{factors[0][1]}. Initiated by {who}.",
            occurred_at=when,
            fields={"Group": group, "Owner" if owner else "Member": member, "Initiated by": who,
                    **({"Through": "PIM for Groups" + (" (eligible)" if eligible else "")} if grant else {})},
            evidence=[{"Time": timefmt.sortable(parse_time(a["activityDateTime"]), seconds=True),
                       "Activity": a.get("activityDisplayName", ""), "Initiated by": _initiator(a), "Targets": _targets(a),
                       "Correlation ID": a.get("correlationId", ""), "Audit ID": a.get("id", "")}
                      for a in sorted(audits, key=lambda a: a["activityDateTime"], reverse=True)],
            recommendation=("Confirm it was requested and approved. Look at which roles the group holds (Entra ID > "
                            "Roles and administrators) - they apply to the new member at once"
                            + (", or as soon as the eligibility is activated." if eligible else ".")),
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
            out = list(self._fetch(ctx, start, max(1, int(ctx.settings.get("backlog_pages_per_run", 50))), end, read))
        owed.pop()
        if read.get("cut") and read.get("first") and read.get("last"):
            first, last = parse_time(read["first"]), parse_time(read["last"])
            rest = (start, last + timedelta(seconds=1)) if last <= first else (last, end)  # (newest first, or oldest)
            if rest[0] < rest[1]:
                owed.append([rest[0].isoformat(), rest[1].isoformat()])
        ctx.state.set("audit_backlog", owed)
        ctx.log.info("%d audit entr(ies) read afterwards%s", len(out), "; still owed: %d gap(s)" % len(owed) if owed else "")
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
