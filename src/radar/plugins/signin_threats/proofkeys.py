"""What a finding saw that can tie it to another one (plugin_api.ProofKey): the sessions, addresses and devices of the
sign-ins behind it, the address an audit entry names and the one session the account had from there, the admin who
did it to somebody else, a known attacker address. Recorded when the finding is made, from the sign-ins and audit
entries at hand then - background sign-ins are purged after a few hours, the key stays (radar.ties).

Each key says whether it was the account's own at the time of the finding's FIRST event: an address or device the
account used before it, an office or a trusted named location, an address several accounts regularly sign in from.
What became known only after that first event - a named location added later, a device that has been in use long
enough only by now - makes nothing the account's own: an attacker who adds the one or registers the other must not
make his own steps look like the person's. An own key never ties two findings together."""
from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from ... import linkify
from ...plugin_api import KEY_KINDS, Finding, ProofKey
from . import indicators
from .history import TimeLimit
from .models import AccountChange, SignIn
from .scoring import OWN_DEVICE_NEARBY, subnet

log = logging.getLogger(__name__)

CAP = 40  # keys of one kind per finding, the newest (a finding shows at most 50 sign-ins: rules.MAX_EVIDENCE)
MATCH_BEFORE, MATCH_AFTER = timedelta(minutes=60), timedelta(minutes=5)  # the account's sign-ins around an audit entry
SHARED_BEFORE = timedelta(days=3)  # regular users of an address: since this long before the event (indicators.derive)
ENROLMENT_FIELD = "Enrolment"      # a device enrolled through the organisation's own programme (enrolment.py, rules.py)
# rules whose sign-ins are not the person's own: the enrolment service signing in for a device (enrolment.py)
NOT_THE_PERSONS = {"device_enrolment"}
_EVENT = {"interactiveUser": True, "nonInteractiveUser": False}
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
# on a finding whose keys could not be worked out (the time for them ran out, or they failed): it says nothing about
# where the step came from - neither the person's own place nor another one (radar.ties ties it in time to nothing). Not
# one of KEY_KINDS: it is shared with no other alert and ties nothing by itself
NOT_WORKED_OUT = ProofKey("unknown", "keys not worked out")


def _version(ip: str) -> int:
    try:
        return ipaddress.ip_address(ip).version
    except ValueError:
        return 0


def device_value(device_id: str) -> str:
    """A device or credential id as a key: lower case (Entra writes the same id in either case)."""
    return str(device_id or "").strip().lower()


def collapse(keys: Iterable[ProofKey]) -> list[ProofKey]:
    """One key per kind, value and source - at its newest use, own only when every use was the account's own - and at
    most CAP of a kind, the newest. In KEY_KINDS order, newest first."""
    merged: dict[tuple[str, str, str], ProofKey] = {}
    for k in keys:
        if not k.value or k.kind not in KEY_KINDS:
            continue
        old = merged.get((k.kind, k.value, k.source))
        if old is not None:
            at = max((t for t in (old.at, k.at) if t is not None), default=None)
            k = ProofKey(k.kind, k.value, at, old.own and k.own, k.source)
        merged[(k.kind, k.value, k.source)] = k
    out: list[ProofKey] = []
    for kind in KEY_KINDS:
        same = sorted((k for k in merged.values() if k.kind == kind),
                      key=lambda k: (k.at or _EPOCH, k.value, k.source), reverse=True)
        out += same[:CAP]
    return out


class Judge:
    """What was the account's own at the time of a finding's first event, for one run of the rules (``rc``: a
    rules.RuleContext - the sign-in history, the offices, the assessor's view of the account's devices and places)."""

    def __init__(self, rc: Any):
        self.rc = rc
        self._shared: dict[tuple[str, datetime], bool] = {}
        self._new: dict[tuple[str, bool | None], SignIn] | None = None
        self._upn_ids: dict[str, str] | None = None

    # ----------------------------------------------------------- what was the account's own
    def devices(self, user_id: str, first: datetime) -> set[str]:
        """The account's own devices at the first event (Assessor.devices: in use long enough, and vouched for)."""
        return self.rc.assessor.devices(SignIn(id="", created=first, user_id=user_id)) if user_id else set()

    def device(self, device_id: str, user_id: str, first: datetime) -> bool:
        return bool(device_id) and device_id in self.devices(user_id, first)

    def shared(self, ip: str, first: datetime) -> bool:
        """An address indicators.SHARED_USERS accounts regularly signed in from before the first event (a hotel, a
        carrier's gateway, an office nobody set up as one)."""
        if (ip, first) not in self._shared:
            users = self.rc.history.ip_regular_users(ip, first - SHARED_BEFORE)
            self._shared[(ip, first)] = users >= indicators.SHARED_USERS
        return self._shared[(ip, first)]

    def address(self, ip: str, user_id: str, at: datetime, first: datetime, named: bool | None = None) -> bool:
        """Was the address the account's own at the first event ``first`` (``at``: when it was used)? An office or
        trusted address of the settings; a trusted named location that was one at the first event already (``named``:
        Entra said so for this sign-in - None: an address from the audit log, no sign-in says); an address several
        accounts regularly sign in from; or the account's own place (Assessor.own_address) as it was at the first
        event: its /24 (/64) used since before it - by as long as a device needs to become the account's own - or a
        device that was the account's own then signing in from that network around ``at``."""
        rc = self.rc
        if not ip:
            return False
        if ip in rc.trusted_ips:
            return True
        if rc.use_named_locations and named is not False and (
                (named and at <= first) or rc.history.trusted_at(ip, first)):
            return True
        if self.shared(ip, first):
            return True
        if not user_id:
            return False
        a = rc.assessor
        net = subnet(ip)
        since = a._cached(("snfirst", user_id, net), lambda: a._subnet_first_use(user_id, net))
        if since is not None and since < first - a.familiar_after:
            return True
        mine = self.devices(user_id, first)
        for o, begin, last in a._subnet_devices(user_id).get(net, ()):
            if begin <= at + OWN_DEVICE_NEARBY and last >= at - OWN_DEVICE_NEARBY and (
                    o.device_id in mine or (o.corp_device and self._known(user_id, o.device_id, first))):
                return True
        return False

    def _known(self, user_id: str, device_id: str, first: datetime) -> bool:
        seen = self.rc.history.first_use(user_id, "device", device_id)
        return seen is not None and seen <= first

    def gateway(self, ip: str, user_id: str, at: datetime) -> bool:
        """For a client on IPv6 Entra writes one of Microsoft's own IPv4 addresses into the audit log: no sign-in of the
        account from it around then, and the account on IPv6 at the time (as rules.role_activation reads it). Such an
        address is shared by everybody - nobody's own place, nothing to tie by either."""
        if not user_id or _version(ip) != 4:
            return False
        rows = self.rc.history.query(at - MATCH_BEFORE, at + MATCH_AFTER, user_id=user_id, success=True)
        return not any(s.ip == ip for s in rows) and any(_version(s.ip) == 6 for s in rows)

    # ----------------------------------------------------------- what the finding saw
    def signin(self, sid: str, interactive: bool | None) -> SignIn | None:
        """The sign-in behind an evidence row: the one this run has in hand, else the stored one."""
        if self._new is None:
            self._new = {}
            for s in self.rc.new:
                self._new.setdefault((s.id, s.interactive), s)
                self._new.setdefault((s.id, None), s)
        found = self._new.get((sid, interactive))
        if found is None and interactive is not None:
            found = self.rc.history.get(sid, interactive)
        return found or self._new.get((sid, None)) or self.rc.history.get(sid)

    def maker(self, c: AccountChange) -> str:
        """The account that made a change: the account itself, or the admin (by name, from the account copy)."""
        if not c.by_admin:
            return c.user_id
        upn = (c.actor or "").strip().lower()
        if "@" not in upn:
            return ""
        if self._upn_ids is None:
            self._upn_ids = {}
            for acct in (self.rc.accounts.accounts.values() if self.rc.accounts else ()):
                if acct.upn and acct.user_id:
                    self._upn_ids.setdefault(acct.upn.lower(), acct.user_id)
            for s in self.rc.new:
                if s.upn and s.user_id:
                    self._upn_ids.setdefault(s.upn.lower(), s.user_id)
        return self._upn_ids.get(upn, "")

    def signin_keys(self, s: SignIn, first: datetime) -> list[ProofKey]:
        """Address, session and device of a sign-in. Its session is the account's own when it was used from an
        address or a device of the account's own."""
        address = self.address(s.ip, s.user_id, s.created, first, bool(s.trusted_network))
        device = self.device(s.device_id, s.user_id, first)
        out = []
        if s.ip:
            out.append(ProofKey("address", s.ip, s.created, address, "sign-in"))
        if s.session_id:
            out.append(ProofKey("session", s.session_id, s.created, address or device, "sign-in"))
        if s.device_id:
            out.append(ProofKey("device", device_value(s.device_id), s.created, device, "sign-in"))
        return out

    def change_keys(self, c: AccountChange, first: datetime) -> list[ProofKey]:
        """The admin who made a change to the account (actor), the address the audit entry names, and - when the one
        who made it had exactly one session among the sign-ins from that address in the hour before (up to 5 minutes
        after) - that session ("matched")."""
        out = []
        if c.by_admin and "@" in (c.actor or ""):
            out.append(ProofKey("actor", c.actor.strip().lower(), c.created, False, "audit"))
        ip = (c.actor_ip or "").strip()
        if not ip:
            return out
        maker = self.maker(c)
        own = self.gateway(ip, maker, c.created) or self.address(ip, maker, c.created, first)
        out.append(ProofKey("address", ip, c.created, own, "audit"))
        if not maker:
            return out
        rows = self.rc.keep(self.rc.history.query(c.created - MATCH_BEFORE, c.created + MATCH_AFTER, user_id=maker,
                                                  ip=ip))
        sessions = {s.session_id for s in rows if s.session_id}
        if len(sessions) == 1:
            sid = sessions.pop()
            carriers = [s for s in rows if s.session_id == sid]
            nearest = min(carriers, key=lambda s: abs((s.created - c.created).total_seconds()))
            mine = all(self.address(s.ip, s.user_id, s.created, first, bool(s.trusted_network))
                       or self.device(s.device_id, s.user_id, first) for s in carriers)
            out.append(ProofKey("session", sid, nearest.created, mine, "matched"))
        return out

    def keys_of(self, f: Finding) -> list[ProofKey]:
        signins: list[SignIn] = []
        changes: list[AccountChange] = []
        carried: dict[str, list[tuple[datetime, str]]] = {}  # address -> (when, source) of the rows that show it
        for row in f.evidence or []:
            sid, aid = str(row.get("Sign-in ID") or ""), str(row.get("Audit ID") or "")
            when, source = None, "audit" if aid and not sid else "sign-in"
            if sid:
                s = self.signin(sid, _EVENT.get(str(row.get("_event") or "")))
                if s is not None:
                    signins.append(s)
                    when = s.created
            elif aid:
                c = self.rc.history.change(aid)
                if c is not None:
                    changes.append(c)
                    when = c.created
            if when is None and row.get("_created"):
                try:
                    when = datetime.fromisoformat(str(row["_created"]))
                except ValueError:
                    when = None
            ip = str(row.get("IP address") or "").strip()
            if ip:
                carried.setdefault(ip, []).append((when or f.occurred_at or self.rc.now, source))
        times = [s.created for s in signins] + [c.created for c in changes] + ([f.occurred_at] if f.occurred_at else [])
        first = min(times) if times else self.rc.now
        out: list[ProofKey] = []
        if f.rule_id not in NOT_THE_PERSONS:
            for s in signins:
                out += self.signin_keys(s, first)
        for c in changes:
            out += self.change_keys(c, first)
        when = f.occurred_at or first
        session = str(f.fields.get("Session ID") or "").strip()
        if session and not any(k.kind == "session" and k.value == session for k in out):
            out.append(ProofKey("session", session, when, False, "sign-in"))  # (its sign-ins no longer at hand)
        device = device_value(f.fields.get(linkify.DEVICE_ID_FIELD) or "")
        if device:  # the device the finding saw being registered: the organisation's own when it was enrolled
            out.append(ProofKey("device", device, when, bool(f.fields.get(ENROLMENT_FIELD)), "registered"))
        # known attacker addresses: as indicators.annotate names them (a re-run of the rules names none) - never own
        hostile = self.rc.hostile_index()
        named = indicators.addresses_in(f.fields)
        own_completion = getattr(self.rc, "own_completion", None)

        def counts(ip: str) -> bool:
            """Not where every sign-in of the finding from there is the person's own completion of the stopped attempt
            that proved the mark (RuleContext.own_completion): annotate names no such address either."""
            rows = [s for s in signins if s.ip == ip]
            return ip in named or not rows or own_completion is None or any(
                not own_completion(m, s) for m in hostile.get(ip, ()) for s in rows)

        for ip in dict.fromkeys(named + [ip for ip in carried if ip in hostile and counts(ip)]):
            at, source = max(carried[ip]) if carried.get(ip) else (when, "sign-in")
            out.append(ProofKey("attacker", ip, at, False, source))
        return out


def not_worked_out(findings: Iterable[Finding]) -> None:
    """Mark findings whose keys could not be worked out (NOT_WORKED_OUT, once each)."""
    for f in findings:
        if NOT_WORKED_OUT not in f.keys:
            f.keys = list(f.keys) + [NOT_WORKED_OUT]


def attach(rc: Any, findings: list[Finding]) -> None:
    """Record on each finding what it saw (Finding.keys), with what was the account's own then. Called once the rules
    made their findings - by a scan and by a re-run of the rules alike. A finding whose keys cannot be worked out
    keeps what it has and is marked NOT_WORKED_OUT: it is reported all the same."""
    if not findings:
        return
    judge = Judge(rc)
    for i, f in enumerate(findings):
        try:
            f.keys = collapse(list(f.keys) + judge.keys_of(f))
        except TimeLimit as exc:
            # the time for all of them is up: the caller says so once (plugin._record_keys) - ``left``: those not done
            exc.left = findings[i:]
            not_worked_out(exc.left)
            raise
        except Exception:  # noqa: BLE001 - the alert matters more than what ties it to another one
            log.exception("What finding %s saw could not be recorded", f.key)
            not_worked_out([f])
