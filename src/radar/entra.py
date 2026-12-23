"""Entra ID helpers shared by plugins: who is covered by (or excluded from) Conditional Access MFA, and which admin
roles a group holds."""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from .plugin_api import OperationCancelled

log = logging.getLogger(__name__)

PHISHING_RESISTANT_STRENGTH = "00000000-0000-0000-0000-000000000004"  # built-in "Phishing-resistant MFA"
NESTED_LOOKUPS = 50  # excluded groups whose nested groups are read (a request each; the caller caches the result)


def mfa_policies(graph) -> list[dict[str, Any]]:
    """Enforced (state=enabled) CA policies that require MFA or an authentication strength."""
    out = []
    for p in graph.get("/v1.0/identity/conditionalAccess/policies").get("value", []):
        if p.get("state") != "enabled":
            continue  # report-only / disabled policies do not protect anything
        grant = p.get("grantControls") or {}
        controls = [str(c).lower() for c in grant.get("builtInControls") or []]
        strength = grant.get("authenticationStrength") or {}
        if "mfa" not in controls and not strength:
            continue
        users = (p.get("conditions") or {}).get("users") or {}
        out.append({
            "id": p.get("id"),
            "name": p.get("displayName") or p.get("id"),
            "all_users": "All" in (users.get("includeUsers") or []),
            "include_groups": list(users.get("includeGroups") or []),
            "exclude_users": list(users.get("excludeUsers") or []),
            "exclude_groups": list(users.get("excludeGroups") or []),
            "exclude_roles": list(users.get("excludeRoles") or []),
            "phishing_resistant": strength.get("id") == PHISHING_RESISTANT_STRENGTH
                                  or "phish" in str(strength.get("displayName", "")).lower(),
        })
    return out


def ca_exclusion_groups(graph) -> dict[str, dict[str, Any]]:
    """Groups excluded from ANY enforced Conditional Access policy: {gid: {"name", "policies", "mfa"[, "via"]}}.
    Adding someone to such a group switches a protection off for them (MFA, blocked countries, compliant
    device, legacy-auth block ...); "mfa" marks groups that bypass an all-user MFA policy; "via" names the excluded
    group that a nested group is inside."""
    mfa_ids = {p["id"] for p in mfa_policies(graph) if p["all_users"]}
    out: dict[str, dict[str, Any]] = {}
    for p in graph.get("/v1.0/identity/conditionalAccess/policies").get("value", []):
        if p.get("state") != "enabled":
            continue
        users = (p.get("conditions") or {}).get("users") or {}
        for gid in users.get("excludeGroups") or []:
            entry = out.setdefault(gid, {"name": group_name(graph, gid), "policies": [], "mfa": False})
            entry["policies"].append(p.get("displayName") or p.get("id"))
            entry["mfa"] = entry["mfa"] or p.get("id") in mfa_ids
    # A group inside an excluded group is excluded as well (its members are the outer group's members): adding
    # someone to it switches the same protection off. "via": the excluded group it is in.
    for gid, entry in list(out.items())[:NESTED_LOOKUPS]:
        try:
            inner = list(graph.get_all(f"/v1.0/groups/{gid}/transitiveMembers/microsoft.graph.group",
                                       {"$select": "id,displayName"}, max_pages=5))
        except Exception as exc:  # noqa: BLE001 - the group itself stays watched
            log.info("Groups inside exclusion group %s not readable: %s", gid, exc)
            continue
        for g in inner:
            if not g.get("id") or not str(g.get("@odata.type") or "group").lower().endswith("group"):
                continue
            nested = out.setdefault(g["id"], {"name": g.get("displayName") or g["id"], "policies": [], "mfa": False,
                                              "via": entry["name"]})
            nested["policies"] += [p for p in entry["policies"] if p not in nested["policies"]]
            nested["mfa"] = nested["mfa"] or entry["mfa"]
    return out


def role_groups(graph) -> dict[str, str]:
    """{group id: name} of the groups that can be given admin roles (role-assignable groups). Being a member of one
    is holding its roles - now, or as soon as somebody assigns it one - and no role assignment is logged for the
    person: the audit log only says "Add member to group"."""
    return {g["id"]: g.get("displayName") or g["id"]
            for g in graph.get_all("/v1.0/groups", {"$filter": "isAssignableToRole eq true", "$select": "id,displayName"})
            if g.get("id")}


ROLE_ASSIGNMENTS = "/v1.0/roleManagement/directory/roleAssignments"
# PIM's eligibilities: Entra ID P2 and RoleEligibilitySchedule.Read.Directory (or RoleManagement.Read.Directory) -
# most installations cannot read them, and that is no failure
ROLE_ELIGIBILITIES = "/v1.0/roleManagement/directory/roleEligibilitySchedules"


def role_definitions(graph) -> dict[str, tuple[str, str]]:
    """{role definition id: (name, template id)} of the directory's roles: the built-in ones by their id and their
    template id (the same in every tenant, whatever the role is called), and the tenant's own (custom) roles. The
    template id in lower case, '' where Graph gives none. Raises what Graph raises."""
    found: dict[str, tuple[str, str]] = {}
    for d in graph.get_all("/v1.0/roleManagement/directory/roleDefinitions", {"$select": "id,displayName,templateId"}):
        if d.get("id"):
            template = str(d.get("templateId") or "").lower()
            found[d["id"]] = (d.get("displayName") or d["id"], template)
            if template:
                found[d["templateId"]] = found[d["id"]]
    return found


#: what an eligibility's status says when it is not (yet, or any more) in force - a request that waits or was turned down
NOT_IN_FORCE = {"canceled", "cancelled", "denied", "failed", "revoked", "pendingapproval", "pendingprovisioning",
                "pendingadmindecision", "pendingscheduledcreation", "pendingrevocation"}


def _time(value) -> datetime | None:
    """A time Graph gives ('2026-11-03T10:05:00Z'), aware; None for none or what is no time."""
    try:
        at = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00")) if value else None
    except ValueError:
        return None
    return at if at is None or at.tzinfo else at.replace(tzinfo=timezone.utc)


def in_force(row: dict, now: datetime | None) -> bool:
    """Is a role assignment or eligibility in force at ``now``? One that says it begins later, ended before, or is
    waiting for (or was refused) its approval is not. What a row does not say counts as in force - a role that may be
    held is not left out."""
    if str(row.get("status") or "").replace(" ", "").lower() in NOT_IN_FORCE:
        return False
    if now is None:
        return True
    schedule = row.get("scheduleInfo") if isinstance(row.get("scheduleInfo"), dict) else {}
    begins = _time(schedule.get("startDateTime"))
    expiry = schedule.get("expiration") if isinstance(schedule.get("expiration"), dict) else {}
    ends = _time(expiry.get("endDateTime"))
    return not (begins and begins > now) and not (ends and ends <= now)


# the role listings Graph refused a $select for (role_rows): asked plainly for the rest of the run
PLAIN_LISTINGS: set[str] = set()
ROLE_FIELDS = "principalId,roleDefinitionId,directoryScopeId"


def role_rows(graph, listing: str, fields: str = ROLE_FIELDS) -> list[dict]:
    """The rows of a role listing (ROLE_ASSIGNMENTS, ROLE_ELIGIBILITIES), read to the end, with the properties
    ``fields`` at least. Not asked for: appScopeId - a role assignment of the directory has none, and Graph refuses a
    $select that names a property the type does not have (400 "Could not find a property named ..."), the whole
    listing with it; where Graph sends it all the same, it is in the rows. A $select Graph refuses for a property is asked
    again without one - everything it gives -, and plainly from then on (PLAIN_LISTINGS). Raises what Graph raises
    otherwise."""
    if listing not in PLAIN_LISTINGS:
        try:
            return list(graph.get_all(listing, {"$select": fields}))
        except Exception as e:
            # (a 400 that names no property is refused for another reason - PIM's eligibilities without the licence
            # for them: not asked twice)
            if getattr(e, "status", None) != 400 or "propert" not in str(getattr(e, "message", "")).lower():
                raise
            log.info("%s: Microsoft Graph refused the properties asked for (%s) - asked without naming them",
                     listing.rsplit("/", 1)[-1], getattr(e, "message", e))
            PLAIN_LISTINGS.add(listing)
    return list(graph.get_all(listing, {}))


def held_roles(graph, listing: str, principals, names: dict, now: datetime | None = None) -> dict[str, list[list[str]]]:
    """{principal id: [[role name, scope, role template id], ...]} of the ``principals`` that hold a role: assigned to
    them (``listing`` ROLE_ASSIGNMENTS) or that they are eligible for (ROLE_ELIGIBILITIES) - in force at ``now``
    (in_force: an eligibility that begins next month is none yet). The scope: "/" the whole tenant,
    "/administrativeUnits/<id>" an administrative unit, anything else a part of the directory (an application, a
    device ...) - a role given for an application's own scope (appScopeId, no directoryScopeId) is such a part, not the
    whole tenant; appScopeId "/" is the whole tenant (Graph: "use / for tenant-wide app scopes"). ``names``:
    role_definitions; a role not in it is named by its id.
    One listing of the whole tenant - a request per page - read to its end; raises what Graph raises."""
    wanted, out = set(principals), {}
    fields = ROLE_FIELDS + (",scheduleInfo,status" if listing == ROLE_ELIGIBILITIES else "")
    for a in role_rows(graph, listing, fields):
        if a.get("principalId") not in wanted or not in_force(a, now):
            continue
        role = str(a.get("roleDefinitionId") or "")
        name, template = names.get(role) or ("", "")
        scope = str(a.get("directoryScopeId") or "")
        if not scope:
            app_scope = str(a.get("appScopeId") or "").strip()
            scope = f"/appScopes/{app_scope}" if app_scope not in ("", "/") else "/"
        held = [name or role or "an unknown role", scope, template or ""]
        if held not in out.setdefault(a["principalId"], []):
            out[a["principalId"]].append(held)
    return out


def group_name(graph, group_id: str) -> str:
    try:
        return graph.get(f"/v1.0/groups/{group_id}", {"$select": "displayName"}).get("displayName") or group_id
    except Exception:
        return group_id


def group_user_ids(graph, group_id: str) -> list[str]:
    members = graph.get_all(f"/v1.0/groups/{group_id}/transitiveMembers", {"$select": "id"})
    return [m["id"] for m in members if str(m.get("@odata.type", "")).endswith("user")]


def mfa_exclusions(graph, resolve_members: bool = True) -> dict[str, Any]:
    """Exclusions from enforced MFA policies that otherwise apply to *all* users (= real MFA exposure).

    Returns {"policies": [...], "groups": {gid: {"name", "policies"}}, "users": {uid: [reason, ...]},
             "roles": {role_template_id: [policy, ...]}, "phishing_resistant_users": [uid, ...],
             "unread_groups": {gid: error}} - excluded groups whose members could not be read, with the error (the
    others are read all the same).
    """
    policies = mfa_policies(graph)
    result: dict[str, Any] = {"policies": [p["name"] for p in policies], "groups": {}, "users": {}, "roles": {},
                              "phishing_resistant_users": [], "unread_groups": {}}
    why: dict[str, Exception] = {}  # group -> why its members could not be read

    def members(gid: str) -> list[str]:
        """A group's users ([] when they cannot be read - deleted, throttled: the other groups are read all the same)."""
        why.pop(gid, None)
        try:
            return group_user_ids(graph, gid)
        except OperationCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("Members of group %s not readable", gid, exc_info=True)
            why[gid] = exc
            return []

    for p in policies:
        if p["phishing_resistant"] and resolve_members:
            for gid in p["include_groups"]:
                result["phishing_resistant_users"].extend(members(gid))  # (not read: nobody credited, logged)
        if not p["all_users"]:
            continue
        for uid in p["exclude_users"]:
            result["users"].setdefault(uid, []).append(f"{p['name']} (excluded directly)")
        for gid in p["exclude_groups"]:
            entry = result["groups"].setdefault(gid, {"name": group_name(graph, gid), "policies": []})
            entry["policies"].append(p["name"])
            if resolve_members:
                for uid in members(gid):
                    result["users"].setdefault(uid, []).append(f"{p['name']} (group {entry['name']})")
                if gid in why:
                    result["unread_groups"][gid] = why[gid]
        for role in p["exclude_roles"]:
            result["roles"].setdefault(role, []).append(p["name"])
    return result
