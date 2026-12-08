"""Account context: state, roles, MFA exposure - synced from Entra ID about once a day.

Used to judge accounts against the right expectations: admin accounts weigh more, accounts that can
sign in with a password only (excluded from MFA) are watched more strictly, disabled accounts must not
sign in. No account type gets an automatic discount.
"""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from ... import account_events, correlation, entra, timefmt
from ...plugin_api import OperationCancelled
from .models import graph_time, parse_time

log = logging.getLogger(__name__)

# The audit log and the sign-in log do not agree to the minute (correlation.RESPONSE_SLACK_MINUTES): a successful
# sign-in logged this little before the moment the audit log gives for enabling the account came after it - it could
# not have got through earlier. (The person signing in the minute the help desk says "done" is no disabled account.)
# The other way round the same: one logged this little after "Account disabled" is a race (a token in use that very
# moment), not a disabled account signing in.
ENABLED_SLACK = timedelta(minutes=correlation.RESPONSE_SLACK_MINUTES)
# what the audit watch keeps of an account being enabled or disabled (radar.account_events)
ENABLED, DISABLED = "Account enabled", "Account disabled"
# what is learned after the copy was read: kept in the file beside the accounts, never in them (AccountDirectory.save)
_BESIDE = {"beside": True}

TOP_ROLES = {"global administrator", "privileged role administrator", "privileged authentication administrator",
             "security administrator", "conditional access administrator", "hybrid identity administrator",
             "domain name administrator", "external identity provider administrator", "partner tier2 support",
             "directory synchronization accounts", "on premises directory sync account"}
NON_PERSON_HINTS = ("admin", "support", "info", "service", "svc", "sync", "bot", "test", "noreply", "no-reply",
                    "bounce", "room", "scanner", "calibration", "subscription", "onedrive", "production", "crm",
                    "jira", "confluence", "gitlab", "poc", "frameworks", "reception", "meeting", "helpdesk", "mailbox")


@dataclass
class AccountInfo:
    user_id: str
    upn: str
    display_name: str = ""
    enabled: bool = True
    user_type: str = "Member"
    created: str | None = None
    pwd_changed: str | None = None
    last_signin: str | None = None
    synced_onprem: bool = False
    roles: list[str] = field(default_factory=list)       # active directory role assignments
    pim_roles: list[str] = field(default_factory=list)   # roles activated via PIM in the last 30 days
    mfa_excluded: list[str] = field(default_factory=list)  # why the account can sign in without MFA
    phishing_resistant: bool = False
    breakglass: bool = False  # member of a break-glass group (see settings breakglass_groups)
    mfa_registered: bool | None = None  # any MFA method registered (registration report); None = unknown
    mfa_methods: list[str] = field(default_factory=list)
    licenses: list[str] = field(default_factory=list)  # product names of the assigned licences (skuPartNumber)
    # What is known of the account's state since the copy was read - gone with the next full read. ``enabled`` is the
    # state as last known (the copy's, or what Entra said since); these say how it got there:
    # enabled when the copy was read (None: as ``enabled`` - nothing learned since)
    at_sync: bool | None = field(default=None, compare=False, repr=False, metadata=_BESIDE)
    # what Entra said when it was asked again: (when, enabled)
    checked: tuple[datetime, bool] | None = field(default=None, compare=False, repr=False, metadata=_BESIDE)
    # "Account enabled" / "Account disabled" the audit watch logged after the copy was read: (when, enabled), oldest
    # first (AccountDirectory.learn - read from the audit watch's own file every time, never kept with the accounts)
    changes: tuple[tuple[datetime, bool], ...] = field(default=(), compare=False, repr=False, metadata=_BESIDE)

    def state_at(self, when: datetime) -> bool | None:
        """Enabled (True) or disabled (False) at that moment - None: not known. The one place this is worked out.

        A walk from the state the copy was read in, through what the audit watch logged since, oldest first, and what
        Entra said when it was asked again (the state at that moment). Where two of them do not fit together - Entra
        says enabled and no "Account enabled" is on file (the audit log comes minutes to an hour late, or the audit
        watch is off); a "disabled" after a copy that said disabled - a change between them is missing, and nobody
        knows when it was: the time between the two is not known. Within ENABLED_SLACK of a change the account counts
        as enabled: the two logs do not agree to the minute. (The copy cannot say since when an account it found
        disabled was: before the copy was read it counts in the copy's state - see AccountDirectory.disabled_at for
        what is certain.)"""
        state = self.enabled if self.at_sync is None else self.at_sync
        known, begin, begin_change = True, None, False   # (the stretch ``when`` lies in: its start and what began it)
        end, end_change = None, False
        points = [(t, on, True) for t, on in self.changes] + ([(*self.checked, False)] if self.checked else [])
        for t, on, change in sorted(points, key=lambda p: p[0]):
            # what the point says the state was until it: a change - the other one; Entra's answer - the same
            if state != ((not on) if change else on):
                known = False   # (a change is missing in this stretch)
            if when < t:
                end, end_change = t, change
                break
            state, known, begin, begin_change = on, True, t, change
        if not known:
            return None
        if state:
            return True
        if begin_change and when <= begin + ENABLED_SLACK:   # right after "Account disabled": a race
            return True
        if end_change and when >= end - ENABLED_SLACK:       # right before "Account enabled": after it
            return True
        return False

    def disabled_at(self, when: datetime) -> bool:
        """Was the account disabled at that moment, as far as this copy knows (state_at)? For the account's own reasons
        on a sign-in; whether a rule may say "disabled account signed in" is AccountDirectory.disabled_at."""
        return self.state_at(when) is False

    @property
    def latest(self) -> bool:
        """Enabled after the last that is known of it - the copy, the audit watch's events, Entra's answer (state_at)."""
        return self.state_at(datetime.max.replace(tzinfo=timezone.utc)) is not False

    @property
    def enabled_again(self) -> datetime | None:
        """Disabled when the copy was read and enabled now: the moment the audit watch logged for that (None: not
        enabled again - or not known when)."""
        if self.at_sync is not False or not self.enabled:
            return None
        last = max((t for t, on in self.changes if on), default=None)
        return last if last is not None and not any(t > last and not on for t, on in self.changes) else None

    def learned(self, enabled: bool, checked_at: datetime | None = None) -> None:
        """The account is enabled / disabled now: Entra said so at ``checked_at`` - or, when Entra could not be asked,
        the audit watch's events do (None). What the copy said when it was read is kept for state_at."""
        if self.at_sync is None:
            self.at_sync = self.enabled
        if checked_at is not None:
            self.checked = (checked_at, enabled)
        self.enabled = enabled

    @property
    def room(self) -> bool:
        """A meeting room: the account holds a Microsoft Teams Rooms licence (assigned in Entra to the resource
        account a room system signs in with) - Entra's own statement, no guessing from names or devices."""
        return any("ROOM" in (name or "").upper() for name in self.licenses)

    @property
    def mfa_gap(self) -> bool:
        """MFA is required but nothing is registered: whoever knows the password can register their own MFA.
        Members only - guests register MFA in their home organisation."""
        return (self.enabled and self.mfa_registered is False and not self.mfa_excluded
                and (self.user_type or "Member").lower() == "member")

    @property
    def privileged_tier(self) -> int:
        names = {r.lower() for r in self.roles + self.pim_roles}
        if names & TOP_ROLES:
            return 2
        return 1 if names else 0

    @property
    def person_like(self) -> bool:
        """first.last style name without service hints - a human behind an MFA exclusion?"""
        local = self.upn.split("@")[0].lower()
        if any(h in local for h in NON_PERSON_HINTS) or re.search(r"\d", local):
            return False
        return bool(re.fullmatch(r"[a-z]+[._][a-z]+", local)) and len((self.display_name or "").split()) >= 2

    def age_days(self, value: str | None, now: datetime) -> int | None:
        return (now - parse_time(value)).days if value else None

    def context(self, now: datetime | None = None) -> str:
        now = now or datetime.now(timezone.utc)
        parts = ["BREAK-GLASS account"] if self.breakglass else []
        if self.mfa_excluded:
            parts.append("excluded from MFA (" + self.mfa_excluded[0].split(" (", 1)[-1].rstrip(")") + ")")
        elif self.mfa_gap:
            parts.append("NO MFA method registered")
        elif self.phishing_resistant:
            parts.append("phishing-resistant MFA required")
        roles = self.roles + [f"{r} (PIM)" for r in self.pim_roles if r not in self.roles]
        if roles:
            parts.append("admin: " + ", ".join(roles[:3]))
        # (enabled again since the copy was read: said, or an alert about a sign-in from before that would contradict it)
        again = self.enabled_again
        parts.append(("enabled again" + (f" {timefmt.stamp(again)}" if again else "") if self.at_sync is False else "enabled")
                     if self.enabled else "DISABLED")
        if self.user_type and self.user_type != "Member":
            parts.append(self.user_type.lower())
        if self.created:
            parts.append(f"created {parse_time(self.created):%Y}")
        pwd_age = self.age_days(self.pwd_changed, now)
        if pwd_age is not None and pwd_age > 365:
            parts.append(f"password {pwd_age // 365}+ y old")
        return " · ".join(parts)


class AccountDirectory:
    def __init__(self, accounts: dict[str, AccountInfo] | None = None, synced_at: datetime | None = None,
                 exclusion_groups: dict[str, Any] | None = None, policies: list[str] | None = None,
                 breakglass_groups: list[str] | None = None):
        self.accounts = accounts or {}
        self.synced_at = synced_at
        self.exclusion_groups = exclusion_groups or {}
        self.policies = policies or []
        self.breakglass_groups = breakglass_groups or []  # groups that were asked for in this snapshot
        self.licenses_synced = True  # False for a copy saved before licences were read (-> read again)
        # what could not be read, in words -> whether it is so for good (a group that does not exist); the words before
        # the first " (" name the thing (the same thing is the same problem, whatever went wrong this time). Only that
        # part is read again by the next scan (read_missing), the rest of the copy at its time
        self.unread: dict[str, bool] = {}
        self.exclusions_read = True  # False: the MFA exclusions (Conditional Access) are to be read again
        self.breakglass_unread: list[str] = []  # break-glass groups asked for that could not be read (read again)

    def get(self, user_id: str) -> AccountInfo | None:
        return self.accounts.get(user_id or "")

    def mfa_excluded(self) -> list[AccountInfo]:
        return sorted((a for a in self.accounts.values() if a.mfa_excluded), key=lambda a: a.upn.lower())

    def disabled_at(self, acct: AccountInfo | None, when: datetime) -> bool:
        """Was the account certainly disabled at that moment - the one place this is decided before a rule says so.
        Only a moment after the copy was read counts: before it, the copy does not know since when the account was
        disabled. After it: what AccountInfo.state_at works out from the copy, the audit watch's events since and
        what Entra said when it was asked again."""
        return bool(acct and self.synced_at and when > self.synced_at and acct.state_at(when) is False)

    def unknown_at(self, acct: AccountInfo | None, when: datetime) -> bool:
        """After the copy was read, and nobody knows yet whether the account was enabled at that moment (a change that
        is not on file yet: AccountInfo.state_at)."""
        return bool(acct and self.synced_at and when > self.synced_at and acct.state_at(when) is None)

    def learn(self, events: Iterable[dict]) -> None:
        """What the audit watch logged of accounts being enabled and disabled after the copy was read (radar.
        account_events): each account gets its own, oldest first - in place of what it had."""
        seen: dict[str, list[tuple[datetime, bool]]] = {}
        for e in events:
            user_id = str(e.get("user_id") or "")
            if e.get("kind") != "account" or e.get("title") not in (ENABLED, DISABLED) or user_id not in self.accounts:
                continue
            try:
                when = parse_time(str(e["ts"]))
            except (KeyError, ValueError):
                continue  # (a line the file should not hold decides nothing)
            if self.synced_at and when > self.synced_at:
                seen.setdefault(user_id, []).append((when, e["title"] == ENABLED))
        for user_id, acct in self.accounts.items():
            acct.changes = tuple(sorted(seen.get(user_id, ())))

    # -------------------------------------------------------- persistence
    @staticmethod
    def events_path(path: Path) -> Path:
        """Where the audit watch keeps its account events, seen from the copy of the accounts (both plugins' folders
        lie side by side)."""
        return Path(path).parent.parent / account_events.PLUGIN / account_events.FILE

    @classmethod
    def load(cls, path: Path) -> "AccountDirectory":
        """The copy as saved - with what was learned since it was read, and the audit watch's account events (read
        afresh from its file: every reader works out an account's state from the same, see AccountInfo.state_at)."""
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        directory = cls({k: AccountInfo(**v) for k, v in data.get("accounts", {}).items()},
                        parse_time(data["synced_at"]) if data.get("synced_at") else None,
                        data.get("exclusion_groups", {}), data.get("policies", []), data.get("breakglass_groups", []))
        directory.licenses_synced = bool(data.get("licenses_synced"))
        unread = data.get("unread")
        directory.unread = {str(k): bool(v) for k, v in unread.items()} if isinstance(unread, dict) else {}
        directory.exclusions_read = data.get("exclusions_read") is not False
        directory.breakglass_unread = [str(g) for g in data.get("breakglass_unread") or []]
        since = data.get("since_sync")
        for user_id, known in (since.items() if isinstance(since, dict) else ()):
            acct = directory.accounts.get(user_id)
            if acct is None or not isinstance(known, dict):
                continue
            if isinstance(known.get("enabled_at_sync"), bool):
                acct.at_sync = known["enabled_at_sync"]
            try:
                when, said = known.get("checked") or (None, None)
                if when and isinstance(said, bool):
                    acct.checked = (parse_time(str(when)), said)
            except (TypeError, ValueError):
                pass  # (what cannot be read was not learned)
        directory.learn(account_events.load(cls.events_path(path)))
        return directory

    def save(self, path: Path) -> None:
        """Written whole, then put in the place of the old file. A window or the live map may be reading the old one
        at that moment - Windows does not let a file that is open be replaced: tried again for a moment."""
        # What was learned after the copy was read is kept beside the accounts, not in them: a RADAR before 1.0.14
        # builds each account from exactly the fields it knows and would fail on any other (installing an older
        # version must not break its scans). The audit watch's events are not kept here at all: they are its own.
        beside = [f.name for f in fields(AccountInfo) if f.metadata.get("beside")]
        rows = {k: {n: v for n, v in asdict(a).items() if n not in beside} for k, a in self.accounts.items()}
        since = {k: {"enabled_at_sync": a.at_sync, "checked": [a.checked[0].isoformat(), a.checked[1]] if a.checked else None}
                 for k, a in self.accounts.items() if a.at_sync is not None or a.checked}
        tmp = Path(path).with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "synced_at": self.synced_at.isoformat() if self.synced_at else None,
            "exclusion_groups": self.exclusion_groups, "policies": self.policies,
            "breakglass_groups": self.breakglass_groups, "licenses_synced": True, "unread": self.unread,
            "exclusions_read": self.exclusions_read, "breakglass_unread": self.breakglass_unread,
            "accounts": rows, "since_sync": since,
        }), encoding="utf-8")
        for attempt in range(8):
            try:
                tmp.replace(path)
                return
            except PermissionError:
                if attempt == 7:
                    raise
                time.sleep(0.05 * (attempt + 1))


def sync_directory(graph, now: datetime, breakglass_groups: list[str] | None = None) -> AccountDirectory:
    """Read users, role assignments, PIM activations and MFA exclusions (all read-only)."""
    select = ("id,userPrincipalName,displayName,accountEnabled,userType,createdDateTime,lastPasswordChangeDateTime,"
              "onPremisesSyncEnabled,assignedLicenses")
    skus: dict[str, str] = {}
    try:  # names of the tenant's licences (to recognise e.g. meeting rooms by their Teams Rooms licence)
        for sku in graph.get_all("/v1.0/subscribedSkus", {"$select": "skuId,skuPartNumber"}):
            skus[sku.get("skuId")] = sku.get("skuPartNumber") or ""
    except Exception:
        log.warning("Licence names not readable", exc_info=True)
    try:
        users = list(graph.get_all("/v1.0/users", {"$select": select + ",signInActivity", "$top": "999"}))
    except Exception as exc:  # signInActivity needs AuditLog.Read.All; fall back without it
        log.warning("Users with signInActivity not readable (%s); retrying without", exc)
        users = list(graph.get_all("/v1.0/users", {"$select": select, "$top": "999"}))
    accounts: dict[str, AccountInfo] = {}
    for u in users:
        activity = u.get("signInActivity") or {}
        accounts[u["id"]] = AccountInfo(
            user_id=u["id"], upn=(u.get("userPrincipalName") or "").lower(), display_name=u.get("displayName") or "",
            enabled=bool(u.get("accountEnabled", True)), user_type=u.get("userType") or "Member",
            created=u.get("createdDateTime"), pwd_changed=u.get("lastPasswordChangeDateTime"),
            last_signin=activity.get("lastSuccessfulSignInDateTime") or activity.get("lastSignInDateTime"),
            synced_onprem=bool(u.get("onPremisesSyncEnabled")),
            licenses=sorted({skus[lic.get("skuId")] for lic in u.get("assignedLicenses") or [] if skus.get(lic.get("skuId"))}))

    try:  # MFA registration state per user (reports/authenticationMethods - readable as Global Reader)
        for r in graph.get_all("/v1.0/reports/authenticationMethods/userRegistrationDetails",
                               {"$select": "id,isMfaRegistered,methodsRegistered", "$top": "999"}):
            acct = accounts.get(r.get("id"))
            if acct:
                acct.mfa_registered = bool(r.get("isMfaRegistered"))
                acct.mfa_methods = list(r.get("methodsRegistered") or [])
    except Exception:
        log.warning("MFA registration details not readable", exc_info=True)

    role_names, role_members = _read_roles(graph, accounts)

    try:  # PIM eligibilities need RoleEligibilitySchedule.Read.Directory: use 30 days of activations instead
        since = graph_time(now - timedelta(days=30))
        for audit in graph.get_all("/v1.0/auditLogs/directoryAudits", {
                "$filter": f"activityDateTime ge {since} and "
                           f"activityDisplayName eq 'Add member to role completed (PIM activation)'"}):
            user = (audit.get("initiatedBy") or {}).get("user") or {}
            acct = accounts.get(user.get("id"))
            role = next((t.get("displayName") for t in audit.get("targetResources") or []
                         if str(t.get("type", "")).lower() == "role" and t.get("displayName")), None)
            if acct and role and role not in acct.pim_roles:
                acct.pim_roles.append(role)
    except Exception:
        log.warning("PIM activations not readable", exc_info=True)

    unread: dict[str, bool] = {}  # (AccountDirectory.unread)
    exclusions = _read_exclusions(graph, unread)
    found = exclusions or _no_exclusions()
    _apply_exclusions(accounts, found, role_names, role_members)
    resolved = _read_breakglass(graph, accounts, breakglass_groups or [], unread)
    log.info("Account directory synced: %d accounts, %d excluded from MFA, %d without any MFA method, %d with admin "
             "roles, %d break-glass", len(accounts), sum(1 for a in accounts.values() if a.mfa_excluded),
             sum(1 for a in accounts.values() if a.mfa_gap),
             sum(1 for a in accounts.values() if a.roles or a.pim_roles), sum(1 for a in accounts.values() if a.breakglass))
    directory = AccountDirectory(accounts, now, found["groups"], found["policies"], list(breakglass_groups or []))
    directory.unread = unread
    directory.exclusions_read = exclusions is not None and not exclusions["unread_groups"]
    directory.breakglass_unread = [g for g in breakglass_groups or [] if g not in resolved]
    return directory


def read_missing(graph, directory: AccountDirectory) -> bool:
    """Read again only what the copy could not read - the MFA exclusions, break-glass groups - and put it into the
    copy; the rest is read again at its time (account_sync_hours). False: nothing was missing."""
    if directory.exclusions_read and not directory.breakglass_unread:
        directory.unread = {}
        return False
    unread: dict[str, bool] = {}
    if not directory.exclusions_read:
        exclusions = _read_exclusions(graph, unread)
        if exclusions is not None:
            role_names, role_members = _read_roles(graph, {}) if exclusions["roles"] else ({}, {})
            _apply_exclusions(directory.accounts, exclusions, role_names, role_members)
            directory.exclusion_groups, directory.policies = exclusions["groups"], exclusions["policies"]
            directory.exclusions_read = not exclusions["unread_groups"]
    resolved = _read_breakglass(graph, directory.accounts, directory.breakglass_unread, unread)
    directory.breakglass_unread = [g for g in directory.breakglass_unread if g not in resolved]
    directory.unread = unread
    return True


def _read_roles(graph, accounts: dict[str, AccountInfo]) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Role names (by id and by template id) and who holds which role; each role is noted on its holder in
    ``accounts``."""
    role_names: dict[str, str] = {}
    try:
        for d in graph.get_all("/v1.0/roleManagement/directory/roleDefinitions", {"$select": "id,displayName,templateId"}):
            role_names[d["id"]] = d.get("displayName") or d["id"]
            if d.get("templateId"):
                role_names[d["templateId"]] = d.get("displayName") or d["id"]
        role_members: dict[str, list[str]] = {}
        for a in graph.get_all("/v1.0/roleManagement/directory/roleAssignments", {"$select": "principalId,roleDefinitionId"}):
            name = role_names.get(a.get("roleDefinitionId"), a.get("roleDefinitionId"))
            role_members.setdefault(a.get("roleDefinitionId"), []).append(a.get("principalId"))
            acct = accounts.get(a.get("principalId"))
            if acct and name not in acct.roles:
                acct.roles.append(name)
    except Exception:
        log.warning("Directory role assignments not readable", exc_info=True)
        role_members = {}
    return role_names, role_members


def _no_exclusions() -> dict[str, Any]:
    return {"policies": [], "groups": {}, "users": {}, "roles": {}, "phishing_resistant_users": [], "unread_groups": {}}


def _read_exclusions(graph, unread: dict[str, bool]) -> dict[str, Any] | None:
    """entra.mfa_exclusions, with what of it could not be read noted in ``unread``. None: not readable now (read again
    by the next scan). Not allowed (403) is no failure: Policy.Read.All is optional - the connection check says so,
    not every scan - and the accounts are read without the exclusions."""
    try:
        exclusions = entra.mfa_exclusions(graph)
    except OperationCancelled:
        raise
    except Exception as exc:  # noqa: BLE001
        if getattr(exc, "status", None) == 403:
            log.info("Conditional Access policies not readable (no permission): accounts read without MFA exclusions")
            return _no_exclusions()
        log.warning("Conditional Access policies not readable: accounts read without MFA exclusions", exc_info=True)
        unread[f"the Conditional Access policies ({_why(exc)}; accounts excluded from MFA are not marked as such)"] = False
        return None
    for gid, exc in exclusions["unread_groups"].items():
        if _gone(exc):
            unread[f"the group {gid} excluded from MFA (it does not exist: a Conditional Access policy still excludes "
                   f"a deleted group)"] = True
        else:
            unread[f"the group {gid} excluded from MFA ({_why(exc)}; its members are not marked as excluded from "
                   f"MFA)"] = False
    return exclusions


def _apply_exclusions(accounts: dict[str, AccountInfo], exclusions: dict[str, Any], role_names: dict[str, str],
                      role_members: dict[str, list[str]]) -> None:
    for acct in accounts.values():  # (read again into a copy: what it said before goes)
        acct.mfa_excluded, acct.phishing_resistant = [], False
    for uid, reasons in exclusions["users"].items():
        if uid in accounts:
            accounts[uid].mfa_excluded = sorted(set(reasons))
    for role, policies in exclusions["roles"].items():
        for uid in role_members.get(role, []):
            if uid in accounts:
                accounts[uid].mfa_excluded = sorted(set(accounts[uid].mfa_excluded) |
                                                    {f"{p} (role {role_names.get(role, role)})" for p in policies})
    for uid in exclusions["phishing_resistant_users"]:
        if uid in accounts:
            accounts[uid].phishing_resistant = True


def _read_breakglass(graph, accounts: dict[str, AccountInfo], groups: list[str], unread: dict[str, bool]) -> list[str]:
    """Marks the members of the break-glass groups; returns the groups that were read (the others are noted in
    ``unread`` and read again by the next scan)."""
    resolved: list[str] = []
    for gid in groups:
        try:
            members = entra.group_user_ids(graph, gid)
        except OperationCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - a wrong id, a deleted group, throttling
            log.warning("Break-glass group %s not readable", gid, exc_info=True)
            if _gone(exc):
                unread[f"the break-glass group {gid} (it does not exist - check its id in the settings; no sign-in is "
                       f"judged as break-glass by it)"] = True
            else:
                unread[f"the break-glass group {gid} ({_why(exc)}; sign-ins of its members are not judged as "
                       f"break-glass)"] = False
            continue
        resolved.append(gid)
        for uid in members:
            if uid in accounts:
                accounts[uid].breakglass = True
    return resolved


def _gone(exc: BaseException) -> bool:
    """Graph says there is no such group (404: deleted, or a wrong id; 400: not an id at all) - that does not heal by
    itself."""
    return getattr(exc, "status", None) in (400, 404)


def _why(exc: BaseException) -> str:
    """What went wrong, in one short line (no full stop: it stands inside a sentence)."""
    return (str(exc).splitlines()[0][:120] if str(exc) else type(exc).__name__).rstrip(" .")
