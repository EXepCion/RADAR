"""Detection rules. Each rule looks at the newly ingested sign-ins plus the local history.

Context-dependent rules (geo, sessions, risky sign-ins, ...) are scored by :mod:`.scoring`, which
explains its verdict; pure volume patterns (spray, brute force, MFA fatigue) use fixed scores.
"""
from __future__ import annotations

from ... import linkify, timefmt
import bisect
import dataclasses
import fnmatch
import functools
import ipaddress
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable

from ...correlation import REPORT_SIGNAL, SECURE_FIELD
from ...plugin_api import Finding, Rule, Severity
from . import indicators, netintel, registrations
from .history import AccountProfile, CountryTimes, SignInHistory
from .models import (CHANGE_KINDS, NEW_MFA, NOT_ACCOUNT_CHANGES, REPORT_KIND, ROLE_KIND, AccountChange,  # noqa: F401
                     SignIn, os_family, parse_time)  # (os_family re-exported)
from .accounts import AccountDirectory  # noqa: F401  (type of RuleContext.accounts)
from .machines import Machines
from .scoring import (LABEL_HABITUAL_VPN, NOT_TIED, UNANCHORED_KNOWN_CLIENT, Assessment, Assessor, Factor,
                      severity_for, subnet)

SIGNIN_LOGS_URL = "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/SignIns"
RISKY_SIGNINS_URL = "https://portal.azure.com/#view/Microsoft_AAD_IAM/IdentityProtectionMenuBlade/~/RiskySignIns"

# Wrong password / locked / unknown user / disabled: what a spray or brute force produces.
SPRAY_CODES = (50126, 50053, 50056, 50034, 50057)
BRUTE_CODES = (50126, 50053, 50056)
MFA_DENIED_CODE = 500121
# Errors raised only AFTER the password was accepted (MFA required, CA block, device requirements ...).
PASSWORD_ACCEPTED_CODES = (50074, 50076, 50079, 50072, 50158, 53000, 53001, 53002, 53003, 530032)
LEGACY_CLIENT_APPS = netintel.LEGACY_CLIENT_APPS
RISK_LEVELS = {"low": 1, "medium": 2, "high": 3}
# Entra ID Protection detections of a stolen or relayed token (an adversary-in-the-middle proxy, a replayed token)
TOKEN_RISK_EVENTS = {"attackerinthemiddle", "adversaryinthemiddle", "anomaloustoken", "tokenissueranomaly"}
PIN_TO_TRUSTED = {"trusted_ips", "@trusted_ips", "offices"}
MAX_EVIDENCE = 50
# How long after a sign-in a scan has judged it when RADAR is running: a scan every 10 minutes, and Entra delivers a
# sign-in up to about an hour late (interactive_overlap_minutes). Read later than that - after days with the PC off -
# what came after this was not there yet when the sign-in would have been judged on time.
SCAN_LAG = timedelta(hours=1)


def user_url(user_id: str) -> str:
    return f"https://portal.azure.com/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/{user_id}"


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


class IpMatcher:
    """Matches IPs against addresses / CIDR ranges: a list, or a dict {ip_or_cidr: "label"}."""

    def __init__(self, entries: Iterable[str] | dict[str, str]):
        self._nets: list[tuple[ipaddress._BaseNetwork, str]] = []
        items = entries.items() if isinstance(entries, dict) else ((e, "") for e in entries or [])
        for e, label in items:
            try:
                self._nets.append((ipaddress.ip_network(str(e).strip(), strict=False), str(label or "")))
            except ValueError:
                pass

    def label(self, ip: str) -> str | None:
        """Label of the matching entry ('' if unnamed), or None if the IP does not match."""
        if not ip or not self._nets:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((label for net, label in self._nets if addr.version == net.version and addr in net), None)

    def __contains__(self, ip: str) -> bool:
        return self.label(ip) is not None


class UserMatcher:
    """Case-insensitive UPN list with shell wildcards, e.g. ``meetingroom-*@contoso.com``."""

    def __init__(self, patterns: Iterable[str]):
        self._patterns = [str(p).strip().lower() for p in patterns or [] if str(p).strip()]

    def __contains__(self, upn: str) -> bool:
        upn = (upn or "").lower()
        return bool(upn) and any(fnmatch.fnmatchcase(upn, p) for p in self._patterns)


class _Without:
    """The sign-in history without some sign-ins: the rules do not see them, whatever they ask for. (Everything else -
    the time limit of a check, ``timed_out``, ``check_time`` - is the history's own.)"""

    def __init__(self, history: SignInHistory, ids: frozenset[str]):
        self._history, self._ids = history, ids
        self._signins: list[SignIn] | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._history, name)

    def query(self, *args: Any, **kw: Any) -> list[SignIn]:
        return [s for s in self._history.query(*args, **kw) if s.id not in self._ids]

    def get(self, signin_id: str, interactive: bool | None = None) -> SignIn | None:
        return None if signin_id in self._ids else self._history.get(signin_id, interactive)

    def _hidden(self) -> list[SignIn]:
        if self._signins is None:
            self._signins = [s for s in (self._history.get(i) for i in self._ids) if s is not None]
        return self._signins

    def user_countries(self, user_id: str, before: datetime, interactive_only: bool) -> Counter:
        found = self._history.user_countries(user_id, before, interactive_only)
        for s in self._hidden():
            if s.user_id == user_id and s.success and s.country and s.created < before \
                    and (s.interactive or not interactive_only):
                found[s.country] -= 1
        return +found  # (what is left with a count)

    def country_times(self, user_id: str) -> CountryTimes:
        return self._history.country_times(user_id, [s for s in self._hidden() if s.user_id == user_id])

    def previous_geo_success(self, user_id: str, before: datetime, after: datetime, exclude_id: str,
                             interactive_only: bool) -> SignIn | None:
        while True:
            s = self._history.previous_geo_success(user_id, before, after, exclude_id, interactive_only)
            if s is None or s.id not in self._ids:
                return s
            before = s.created - timedelta(milliseconds=1)

    def activity(self, *args: Any, **kw: Any) -> list:
        return [run for run in self._history.activity(*args, **kw) if run[0].id not in self._ids]

    def signins_at(self, *args: Any, **kw: Any) -> list[SignIn]:
        return [s for s in self._history.signins_at(*args, **kw) if s.id not in self._ids]


@dataclass
class RuleContext:
    new: list[SignIn]
    history: SignInHistory
    settings: dict
    now: datetime
    ignore_users: UserMatcher = field(default_factory=lambda: UserMatcher([]))
    ignore_ips: IpMatcher = field(default_factory=lambda: IpMatcher([]))
    trusted_ips: IpMatcher = field(default_factory=lambda: IpMatcher([]))
    use_named_locations: bool = True
    pins: list[tuple[str, list[str], IpMatcher]] = field(default_factory=list)
    enabled_rules: frozenset[str] | None = None  # None = all rules
    asn_resolver: Callable[[int], str | None] | None = None  # AS number -> holder name (optional)
    accounts: "AccountDirectory | None" = None  # account context (roles, MFA exposure, state)
    breakglass: UserMatcher = field(default_factory=lambda: UserMatcher([]))
    virtual_hosts: Any = None  # hosts.HostMatcher: virtual desktops / shared hosts (their place is not the person's)
    learning: frozenset[str] = frozenset()  # MFA-excluded accounts whose pattern is not learned yet
    _assessor: Assessor | None = None
    _computer_nets: dict = field(default_factory=dict)  # user id -> networks the user's computers sign in from
    _hostile: dict | None = None  # address -> [Indicator] (see hostile_index)
    _hostile_nets: dict | None = None  # AS number -> Indicator (see hostile_network)
    enrolments: list = field(default_factory=list)  # records of proven device enrolments (see enrolment.py)
    registrations: dict = field(default_factory=dict)  # sign-in id -> what the audit log says it was (registrations.py)
    # the sign-ins to the registration service whose outcome a scan settled and kept - on a re-run of the rules
    # (plugin.reevaluate), which asks no audit log: only those are judged again. None (a scan): every one it judges is
    # settled (what is not waits outside: registrations.settle)
    settled_registrations: frozenset[str] | None = None
    _machines: Machines | None = None  # (see machines.py)
    _activity: dict = field(default_factory=dict)  # user id -> runs of activity (see runs)
    # where the scan read the directory audit from (plugin._scan): the account changes it read are judged however old
    # they are (see window_start). None: only the rules' own windows
    changes_read_from: datetime | None = None
    # a re-run of the rules over the stored history (plugin.reevaluate): its "new" is everything of the last hours,
    # not what was read late - the rules keep to their own windows (see window_start)
    rerun: bool = False
    _sessions: dict = field(default_factory=dict)  # session id -> (from, to, its sign-ins, their times): session_signins
    _session_spans: dict | None = None
    _countries: dict = field(default_factory=dict)  # user id -> when it was in which country (see countries)
    _profiles: dict = field(default_factory=dict)  # user id -> its 30-day profile (see profile)

    def check_time(self) -> None:
        """Raise TimeLimit when the time the running check has is up (SignInHistory.time_limit) - for a long loop in
        Python that asks the history nothing for a while."""
        self.history.check_time()

    def forget_reads(self) -> None:
        """Forget what was read once for this run of the rules (the fields above whose names begin with "_"). A check
        that was stopped half-way - its time ran out, it crashed - may have left one of them half-filled, and the
        checks after it would take that for all there is: they read it again, whole."""
        for f in dataclasses.fields(self):
            if f.name.startswith("_"):
                setattr(self, f.name, f.default if f.default_factory is dataclasses.MISSING else f.default_factory())

    def session_signins(self, session_id: str, start: datetime, end: datetime) -> list[SignIn]:
        """The session's successful sign-ins between two times, oldest first - what
        ``history.query(start, end, session_id=..., success=True)`` gives, but read once for a run of the rules: a
        session has thousands of background sign-ins a day, and after days off thousands of them are new at once.
        The first read takes the day before the session's first new sign-in up to a quarter of an hour after its
        last one; a call that reaches beyond what was read reads again, wider."""
        have = self._sessions.get(session_id)
        if have is None or start < have[0] or end > have[1]:
            if self._session_spans is None:  # each session's first and last new sign-in, worked out once
                spans: dict[str, tuple[datetime, datetime]] = {}
                for s in self.new:
                    if s.session_id:
                        first, last = spans.get(s.session_id, (s.created, s.created))
                        spans[s.session_id] = (min(first, s.created), max(last, s.created))
                self._session_spans = spans
            lo, hi = start, end
            if have is not None:
                lo, hi = min(lo, have[0]), max(hi, have[1])
            elif session_id in self._session_spans:
                first, last = self._session_spans[session_id]
                lo, hi = min(lo, first - timedelta(hours=24)), max(hi, last + timedelta(minutes=15))
            rows = self.history.query(lo, hi, session_id=session_id, success=True)
            have = self._sessions[session_id] = (lo, hi, rows, [r.created for r in rows])
        _lo, _hi, rows, times = have
        return rows[bisect.bisect_left(times, start):bisect.bisect_right(times, end)]

    @classmethod
    def build(cls, new: list[SignIn], history: SignInHistory, settings: dict, now: datetime,
              enabled_rules: Iterable[str] | None = None,
              asn_resolver: Callable[[int], str | None] | None = None,
              accounts: "AccountDirectory | None" = None, excluded: Iterable[str] = ()) -> "RuleContext":
        excluded = frozenset(excluded)
        if excluded:  # sign-ins that are not the user's own (a proven enrolment) or wait for that to be settled
            history, new = _Without(history, excluded), [s for s in new if s.id not in excluded]  # type: ignore[assignment]
        pinned = (settings.get("pinned_accounts") or {}).get("accounts") or {}
        from . import hosts, offices  # office addresses + other trusted addresses, each with its label

        trusted = offices.trusted_map(settings)

        def expand(ips: Iterable[str]) -> dict[str, str]:
            """'trusted_ips' in a pin list stands for every office IP in trusted_ips."""
            out: dict[str, str] = {}
            for ip in ips or []:
                out.update(trusted if str(ip).strip().lower() in PIN_TO_TRUSTED else {str(ip): ""})
            return out

        rc = cls(new=[], history=history, settings=settings, now=now,
                 ignore_users=UserMatcher(settings.get("ignore_users", [])),
                 ignore_ips=IpMatcher(settings.get("ignore_ips", [])),
                 trusted_ips=IpMatcher(trusted),
                 virtual_hosts=hosts.matcher(settings),
                 use_named_locations=bool(settings.get("trust_named_locations", True)),
                 pins=[(str(user).strip().lower(),
                        [f"{ip} ({label})" if label else ip for ip, label in expand(ips).items()],
                        IpMatcher(expand(ips)))
                       for user, ips in pinned.items() if str(user).strip()],
                 enabled_rules=frozenset(enabled_rules) if enabled_rules is not None else None,
                 asn_resolver=asn_resolver, accounts=accounts,
                 breakglass=UserMatcher(settings.get("breakglass_accounts", [])))
        rc.new = rc.keep(new)
        return rc

    @property
    def assessor(self) -> Assessor:
        if self._assessor is None:
            self._assessor = Assessor(self)
        return self._assessor

    def cfg(self, rule_id: str) -> dict:
        value = self.settings.get(rule_id)
        return value if isinstance(value, dict) else {}

    def hostile_index(self) -> dict[str, list]:
        """Addresses an attacker demonstrably used, from earlier findings (indicators.py): address -> indicators."""
        if self._hostile is None:
            self._hostile = {}
            if indicators.settings(self)[0]:
                for ind in self.history.indicators(self.now):
                    if ind.kind == "ip":
                        self._hostile.setdefault(ind.value, []).append(ind)
        return self._hostile

    def hostile(self, s: SignIn) -> "indicators.Indicator | None":
        """The strongest indicator that counts against this sign-in: its address was proved an attacker's before this
        sign-in, on whatever account - whatever scan judged which (never the sign-ins it was proved with: its time is
        that of the latest of them)."""
        if not s.ip or self.trusted(s):
            return None
        hits = [i for i in self.hostile_index().get(s.ip, ()) if s.created > i.when]
        return max(hits, key=lambda i: (i.points, i.when), default=None)

    def hostile_network(self, s: SignIn) -> "indicators.Indicator | None":
        """The mark of a network that only guesses passwords here (indicators.derive_networks), if this sign-in
        came from one after that was proved."""
        if self._hostile_nets is None:
            self._hostile_nets = {}
            if indicators.settings(self)[0]:
                for ind in self.history.indicators(self.now):
                    if ind.kind == indicators.NETWORK:
                        self._hostile_nets[ind.value] = ind
        mark = self._hostile_nets.get(str(s.asn)) if s.asn and not self.trusted(s) else None
        return mark if mark is not None and s.created > mark.when else None

    def rule_on(self, rule_id: str) -> bool:
        return self.enabled_rules is None or rule_id in self.enabled_rules

    def pin_for(self, upn: str) -> tuple[list[str], IpMatcher] | None:
        """Allowed IPs of a pinned account (UPN patterns may use wildcards), or None if not pinned."""
        upn = (upn or "").lower()
        for pattern, ips, matcher in self.pins:
            if upn and fnmatch.fnmatchcase(upn, pattern):
                return ips, matcher
        return None

    def keep(self, signins: Iterable[SignIn]) -> list[SignIn]:
        return [s for s in signins if s.upn not in self.ignore_users and s.ip not in self.ignore_ips]

    def phone_on_own_network(self, s: SignIn) -> bool:
        """A phone or tablet outside the networks the person's computers use: on mobile data (or a foreign Wi-Fi).
        Its address is located at the carrier's gateway - often another city or country than the person is in -
        so it is no end of a "journey" (see presence.py, rank 5)."""
        from . import presence

        if not presence.is_mobile_os(s) or not s.user_id:
            return False
        nets = self._computer_nets.get(s.user_id)
        if nets is None:
            rows = self.history.query(self.now - timedelta(days=30), self.now, user_id=s.user_id, success=True)
            nets = self._computer_nets[s.user_id] = presence.computer_networks(
                [r for r in rows if not self.on_virtual_host(r)], self.trusted)
        e = presence.assess(s, self.trusted(s), nets, self.assessor.extra_asns)
        return e is not None and e.rank == 5

    @property
    def machines(self) -> Machines:
        if self._machines is None:
            self._machines = Machines(self)
        return self._machines

    def runs(self, user_id: str) -> list[tuple[SignIn, datetime, datetime, int]]:
        """The account's runs of activity of the last 31 days (SignInHistory.activity), read once per run."""
        if user_id not in self._activity:
            self._activity[user_id] = self.history.activity(self.now - timedelta(days=31), self.now, user_id)
        return self._activity[user_id]

    def machine(self, s: SignIn, begin: datetime | None = None) -> str:
        """What the sign-in was made on when its place is not the person's, in words ('' when it is the person's
        place): a virtual desktop, a machine in a cloud data centre or one reached by remote desktop, the machine
        that asked for a device code (machines.py). ``begin``: when its run of activity began, if known."""
        return self.machines.label(s, begin)

    def on_virtual_host(self, s: SignIn, begin: datetime | None = None) -> bool:
        """Sign-in made on a machine whose place is not the person's (see ``machine``): the country and city are
        those of the machine - a data centre, an office the person reaches remotely, the computer that asked for a
        device code - not of the person."""
        return bool(self.machine(s, begin))

    def device_code_flow(self, s: SignIn) -> bool:
        """The device-code sign-in itself or a token it issued (machines.Machines.device_code): one event, judged by
        the device_code rule."""
        return self.machines.device_code(s)

    def countries(self, user_id: str, before: datetime, interactive_only: bool) -> Counter:
        """The countries the account signed in from before ``before``, and how often (SignInHistory.user_countries) -
        not counting what was done on machines whose place is not the person's (``machine``). The account's sign-ins are
        read once per run of the rules (history.country_times) and counted for each time asked: new_country asks for
        every sign-in it judges, and after days off thousands of an account's sign-ins are new at once."""
        known = self._countries.get(user_id)
        if known is None:
            known = self._countries[user_id] = self.history.country_times(user_id)
        found = known.before(before, interactive_only)
        found.subtract(self.machines.signins(user_id, before, interactive_only))
        return +found  # (what is left with a count)

    def profile(self, user_id: str) -> AccountProfile:
        """The account's 30-day profile (devices, networks, addresses, clients ... and since when), read once per run of
        the rules (history.account_profile): the assessor and the rules ask it for every sign-in they judge."""
        known = self._profiles.get(user_id)
        if known is None:
            known = self._profiles[user_id] = self.history.account_profile(user_id)
        return known

    def profile_countries(self, user_id: str, before: datetime) -> set[str]:
        """The countries of all the account's successful sign-ins (the 30-day profile), the same way."""
        return self.profile(user_id).values("country", before) - self.machines.countries(user_id, before)

    def first_in_country(self, user_id: str, country: str) -> datetime | None:
        """When the account was first in a country, the same way (None: never)."""
        return self.machines.first_in_country(user_id, country)

    def trusted(self, s: SignIn) -> bool:
        """Sign-in from a corporate/VPN network: its geolocation says nothing about the user."""
        return s.ip in self.trusted_ips or (self.use_named_locations and s.trusted_network)

    def trusted_label(self, s: SignIn) -> str:
        """Human name of the trusted network, e.g. 'UK office' or the Entra named location."""
        label = self.trusted_ips.label(s.ip)
        if label:
            return label
        if self.use_named_locations and s.trusted_network and s.network_names:
            return ", ".join(s.network_names)
        return "trusted IP" if label is not None else "trusted location"

    def span(self, items: list[SignIn], before: timedelta) -> tuple[datetime, datetime]:
        return min(s.created for s in items) - before, max(s.created for s in items)

    def window_start(self, window: timedelta, reach: timedelta | None = None, changes: bool = False,
                     interactive_only: bool = False) -> datetime:
        """Where a rule that looks back ``window`` from now begins. What a scan judges can lie further back - RADAR
        was off over the weekend, Entra delivered late - and it is judged all the same: the rule then also begins at
        the oldest sign-in it judges (of those by hand, ``interactive_only``), ``reach`` before it - as far back as
        what such a sign-in bears on can lie (None: what is new does not move this rule) -, and an account-change rule
        (``changes``) where the scan read the audit log from. What the history no longer keeps is not found anyway."""
        start = self.now - window
        if reach is not None and not self.rerun:
            oldest = min((s.created for s in self.new if s.interactive or not interactive_only), default=None)
            if oldest is not None:
                start = min(start, oldest - reach)
        if changes and self.changes_read_from is not None:
            start = min(start, self.changes_read_from)
        return start


# ------------------------------------------------------------- helpers
def _report_prompt(rc: RuleContext, c: AccountChange) -> SignIn | None:
    """The sign-in that caused a reported MFA prompt: the account's sign-in that failed at the MFA step closest to
    the report (the two logs share no id; the audit entry is written seconds after the sign-in)."""
    cfg = rc.cfg("mfa_report")
    before = timedelta(seconds=float(cfg.get("match_seconds_before", 180)))
    after = timedelta(seconds=float(cfg.get("match_seconds_after", 60)))
    rows = rc.history.query(c.created - before, c.created + after, user_id=c.user_id, codes=(MFA_DENIED_CODE,),
                            interactive_only=True)
    return min(rows, key=lambda x: abs((x.created - c.created).total_seconds())) if rows else None


def _subnet(ip: str) -> str:
    """An address's /24 (IPv6: /64) - see scoring.subnet: the assessor weighs it as well."""
    return subnet(ip)


def _ip_version(ip: str) -> int:
    try:
        return ipaddress.ip_address(ip).version
    except ValueError:
        return 0


def _own_address(rc: RuleContext, s: SignIn, before: datetime | None = None) -> str:
    """What makes the sign-in's address the account's own, in words ('' when nothing does): an address it used before
    ``before``, or one its own device signs in from at the time (Assessor.own_address - the assessor's discounts rest
    on the same)."""
    return rc.assessor.own_address(s, before)


def _own_place(rc: RuleContext, s: SignIn, before: datetime | None = None) -> str:
    """What makes the sign-in the account's own, in words ('' when nothing does): an office network, a device of its
    own, an address of its own (Assessor.own_place). Never the network alone."""
    return rc.assessor.own_place(s, before)


def _foreign_to_user(rc: RuleContext, s: SignIn, networks: bool = True) -> bool:
    """Not the user's own surroundings: no office network, no device, network or address the account used before.
    ``networks=False``: a network the account uses is not its surroundings by itself - an attacker can rent an
    address with the person's own provider; only an office, a device or an address of its own count (_own_place).
    (What costs least is asked first - an address it used is the common case: whether a device is the account's own
    takes looking at what vouches for each of its devices.)"""
    if rc.trusted(s):
        return False
    if networks:
        known_ips = rc.profile(s.user_id).values("ip", s.created)
        if s.ip in known_ips or _ip_net(s.ip) in {_ip_net(i) for i in known_ips}:
            return False
    if rc.assessor.known_device(s):
        return False
    if not networks:
        return not _own_place(rc, s)
    return not (s.asn and s.asn in rc.assessor.asns(s))


def _day(dt: datetime) -> str:
    return dt.astimezone().strftime("%Y-%m-%d")


def _evidence(signins: Iterable[SignIn]) -> list[dict[str, str]]:
    ordered = sorted(signins, key=lambda s: s.created, reverse=True)
    rows = []
    for s in ordered[:MAX_EVIDENCE]:
        row = s.evidence()
        row["_created"] = s.created.isoformat()  # hidden: lets the UI fetch the exact log entry quickly
        row["_event"] = s.event_type
        rows.append(row)
    return rows


@functools.lru_cache(maxsize=1 << 16)  # (asked for every sign-in a check goes through, of a few thousand addresses)
def _ip_net(ip: str) -> str:
    """IPv6 -> its /64 (privacy addresses rotate inside the user's own prefix); IPv4 stays as is."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{ip}/64", strict=False)) if addr.version == 6 else ip


def _user_links(s: SignIn) -> list[tuple[str, str]]:
    links = [("Entra: sign-in logs", SIGNIN_LOGS_URL)]
    if s.user_id:
        links.append(("Entra: user", user_url(s.user_id)))
    return links


def _scored(a: Assessment, **kw) -> Finding:
    fields = dict(kw.pop("fields", {}))
    fields["Risk score"] = f"{a.score}/100" + (f"  ({a.label})" if a.label else "")
    if a.context:
        fields["Account context"] = a.context
    return Finding(severity=a.severity, score=a.score, factors=a.as_tuples(), fields=fields, **kw)


def _best(assessed: list[tuple[SignIn, Assessment]]) -> tuple[SignIn, Assessment]:
    return max(assessed, key=lambda x: x[1].score)


def _max_in_window(items: list[SignIn], window: timedelta,
                   key: Callable[[SignIn], str] | None = None) -> tuple[int, list[SignIn]]:
    """Sliding time window with the most sign-ins (or most distinct ``key`` values), in O(n).

    Returns (count, sign-ins inside that window).
    """
    items = sorted(items, key=lambda s: s.created)
    counts: Counter = Counter()
    best, best_range, start = (0, 0), (0, 0), 0
    for end, s in enumerate(items):
        counts[key(s) if key else end] += 1
        while s.created - items[start].created > window:
            k = key(items[start]) if key else start
            counts[k] -= 1
            if counts[k] <= 0:
                del counts[k]
            start += 1
        score = (len(counts), end + 1 - start)  # most distinct first, then the fullest window as evidence
        if score > best:
            best, best_range = score, (start, end + 1)
    return best[0], items[best_range[0]:best_range[1]]


def _judged_windows(rc: RuleContext, window: timedelta, start: datetime, judged: Iterable[datetime],
                    counted: Callable[[datetime, datetime], list[SignIn]], minimum: int, min_ips: int = 0,
                    pool: Iterable[SignIn] | None = None) -> list[tuple[datetime, datetime]]:
    """The times a rule that counts sign-ins within ``window`` looks at - each episode it finds, the latest first: the
    window up to now, as always, and every window that ends at one of the sign-ins this run judges (``judged``: their
    times). Read late - after days with the PC off - such a sign-in is judged with what came a window before it, as it
    would have been on time: an attack on Tuesday is found as well as the one on Friday. One window at a time: a
    sign-in within an episode found is the end of no other, so the episodes never overlap - a later one wins - and
    what lies further apart than the window is never added up. No window begins before ``start``
    (RuleContext.window_start), and a re-run of the rules (rc.rerun: everything of the last hours is "new" there)
    keeps to the window up to now. ``counted(begin, end)``: what the rule counts in that time - ``minimum`` of them,
    from ``min_ips`` addresses. ``pool``: sign-ins that hold everything ``counted`` can return (and may hold more):
    where too few of them lie in a window, it is not counted at all - one sweep over them, so a backlog of thousands
    of sign-ins costs about as much as reading it. []: no window holds enough."""
    late = [] if rc.rerun else sorted({t for t in judged if start <= t < rc.now}, reverse=True)
    rows = None if pool is None else sorted(pool, key=lambda s: s.created, reverse=True)
    ips: Counter = Counter()
    top = bottom = 0  # rows[top:bottom]: the pool in the window (newest first - the window only moves back)
    found: list[tuple[datetime, datetime]] = []
    for end in [rc.now, *late]:
        if found and end >= found[-1][0]:
            continue  # within the episode found last
        begin = max(start, end - window)
        if rows is not None:
            while bottom < len(rows) and rows[bottom].created >= begin:
                ips[rows[bottom].ip] += 1
                bottom += 1
            while top < bottom and rows[top].created > end:
                ips[rows[top].ip] -= 1
                if ips[rows[top].ip] <= 0:
                    del ips[rows[top].ip]
                top += 1
            if bottom - top < minimum or len(ips) < min_ips:
                continue
        inside = counted(begin, end)
        if inside and len(inside) >= minimum and len({s.ip for s in inside}) >= min_ips:
            found.append((begin, end))
    return found


EPISODES_FIELD = "Separate episodes"
EPISODE_LINES = 8  # the episodes an alert names one by one (the rest it counts)


def _episode(first: datetime, last: datetime, what: str) -> str:
    """One episode of a rule that counts within a window, in words: from when to when, and what it counted."""
    if first == last:
        return f"{timefmt.stamp(first)}: {what}"
    same_day = first.astimezone().date() == last.astimezone().date()
    return f"{timefmt.stamp(first)} - {timefmt.clock(last) if same_day else timefmt.stamp(last)}: {what}"


def _began(f: Finding) -> float:
    return f.occurred_at.timestamp() if f.occurred_at else 0.0


def _name_episodes(lead: Finding, group: list[tuple[Finding, str]]) -> Finding:
    """``lead`` stands for the episodes of ``group`` - (finding, the episode in words: _episode), ``lead`` among them -
    that fall in the period of one alert (the same key: the same day or week), being the worst of them. Its counts
    stay its own, never added up with the others' as if they were one stream; a field names each episode with its
    own count, the evidence shows each, and the alert begins with the first."""
    if len(group) < 2:
        return lead
    group = sorted(group, key=lambda x: _began(x[0]))
    shown = [x for x in group if x[0] is lead] + [x for x in reversed(group) if x[0] is not lead][:EPISODE_LINES - 1]
    lines = [line + (" (the figures above)" if f is lead else "") for f, line in group if any(f is y[0] for y in shown)]
    if len(group) > len(shown):
        lines.append(f"+{len(group) - len(shown)} more, each counted by itself")
    lead.fields[EPISODES_FIELD] = "\n".join(lines)
    share = max(3, MAX_EVIDENCE // len(group))
    own = lead.evidence[:share]  # (its own rows always; of the others the latest, as many as fit)
    others = sorted((r for f, _ in group if f is not lead for r in f.evidence[:share]), key=lambda r: r.get("Time", ""),
                    reverse=True)[:MAX_EVIDENCE - len(own)]
    lead.evidence = sorted(own + others, key=lambda r: r.get("Time", ""), reverse=True)
    lead.occurred_at = min((f.occurred_at for f, _ in group if f.occurred_at), default=lead.occurred_at)
    return lead


def _one_per_key(found: list[tuple[Finding, int, str]]) -> list[Finding]:
    """The episodes a rule found (_judged_windows), one alert for each key: where several share one, the worst - by
    score, then by how many it counted, then the latest - stands for them (_name_episodes). ``found``: (finding, how
    many it counted, the episode in words)."""
    groups: dict[str, list[tuple[Finding, int, str]]] = defaultdict(list)
    for item in found:
        groups[item[0].key].append(item)
    out = []
    for group in groups.values():
        lead = max(group, key=lambda x: (x[0].score or 0, x[1], _began(x[0])))
        out.append(_name_episodes(lead[0], [(f, line) for f, _, line in group]))
    return out


def _attacks(items: list[SignIn], window: timedelta, minimum: int,
             key: Callable[[SignIn], str] | None = None) -> list[tuple[int, list[SignIn]]]:
    """Each attack among ``items`` that reaches ``minimum`` within ``window`` (counted as _max_in_window counts): (the
    count, the sign-ins of its busiest window). The items are split where nothing came for longer than the window -
    what lies further apart is two attacks, never added up - and of each the busiest window counts, as it always did:
    an attack that goes on for hours is one. Only one that goes on past midnight has the busiest window of each further
    day as well (of that day's own sign-ins): its alerts go by the day, and on time it would have had one each day.
    Read on time - minutes of sign-ins, one attack - the first it finds is the window _max_in_window finds, and as a
    rule the only one; read late, after days with the PC off, Tuesday's attack is found as well as Friday's. Cost: one
    sort, and one sweep per attack and day."""
    rows = sorted(items, key=lambda s: s.created)
    found: list[tuple[int, list[SignIn]]] = []
    begin = 0
    for stop in range(1, len(rows) + 1):
        if stop < len(rows) and rows[stop].created - rows[stop - 1].created <= window:
            continue
        rest, begin = rows[begin:stop], stop
        days: dict[int, str] = {}
        while rest:
            n, inside = _max_in_window(rest, window, key)
            if n < max(minimum, 1):
                break
            found.append((n, inside))
            if not days:
                if _day(rest[0].created) == _day(rest[-1].created):
                    break  # (all of one day)
                days = {id(s): _day(s.created) for s in rest}
            taken, that_day = {id(s) for s in inside}, days[id(inside[0])]
            rest = [s for s in rest if id(s) not in taken and days[id(s)] != that_day]
    return found


def _busiest_windows(items: list[SignIn], window: timedelta, minimum: int,
                     key: Callable[[SignIn], str]) -> list[list[SignIn]]:
    """Every window of ``items`` that holds ``minimum`` distinct ``key`` values: the busiest, then the busiest of what is
    left, and so on (as signin_wave finds its waves) - a sign-in is in one of them only. For a campaign spread thin over
    the window, where pauses tell nothing: what it does at another time (another day, read late after days with the PC
    off) is one of its own, and one that goes on for days is about one a day, as on time. Read on time the first it
    finds is the window _max_in_window finds, and as a rule the only one. Cost: one sweep per window found - about one
    per window's time in what was read."""
    rest = sorted(items, key=lambda s: s.created)
    found: list[list[SignIn]] = []
    while len({key(s) for s in rest}) >= max(minimum, 1):
        n, inside = _max_in_window(rest, window, key)
        if n < max(minimum, 1):
            break
        found.append(inside)
        taken = {id(s) for s in inside}
        rest = [s for s in rest if id(s) not in taken]
    return found


# ---------------------------------------------------------------- rules
def risky_signin(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("risky_signin")
    minimum = RISK_LEVELS.get(str(cfg.get("min_risk_level", "medium")).lower(), 2)
    include_remediated = bool(cfg.get("include_remediated", True))
    include_failed = bool(cfg.get("include_failed", False))
    groups: dict[tuple[str, str], list[tuple[SignIn, Assessment]]] = defaultdict(list)
    for s in rc.new:
        if not s.success and not include_failed:
            continue  # blocked attempts are attack evidence (distributed_attack / spray), not a risky sign-in
        if s.risk_state in ("dismissed", "confirmedSafe"):
            continue
        if s.risk_state == "remediated" and not include_remediated:
            continue
        level = max(RISK_LEVELS.get(s.risk_during, 0), RISK_LEVELS.get(s.risk_aggregated, 0))
        if s.risk_state == "confirmedCompromised":
            base, reason = 90, "Entra ID Protection: user confirmed compromised"
        elif level >= minimum:
            base = {1: 30, 2: 50, 3: 70}[level]
            reason = f"Entra ID Protection rated the sign-in {s.risk_during or s.risk_aggregated} risk"
        else:
            continue
        extra = []
        if s.risk_state == "remediated":
            # "Remediated" mostly means the MFA was completed - and a phishing proxy completes the MFA itself: where
            # Entra saw a stolen or relayed token, that clears nothing unless the sign-in is on a device of the
            # account's own or an office network
            token = {e.lower() for e in s.risk_events} & TOKEN_RISK_EVENTS
            if token and not (rc.trusted(s) or rc.assessor.known_device(s) or s.corp_device):
                extra.append(Factor(0, f"Risk marked remediated (MFA completed) - not counted: Entra saw "
                                       f"{', '.join(sorted(token))}, and a phishing proxy completes the MFA itself"))
            else:
                extra.append(Factor(-15, "Risk remediated (MFA / password change completed)"))
        # Entra flagged it: never drop below Low, but let context rank it.
        groups[(s.user_id or s.who, _day(s.created))].append((s, rc.assessor.assess(
            s, base, reason, extra, floor=30, covers=("risk_rating",),
            floor_reason="Entra ID Protection flagged it - confirm it safe or compromised there")))
    out = []
    for (user, day), items in groups.items():
        signins = [s for s, _ in items]
        s, a = _best(items)
        detections = sorted({e for x in signins for e in x.risk_events})
        out.append(_scored(
            a, key=f"risky|{user}|{day}", rule_id="risky_signin",
            title=f"Risky sign-in: {s.who}" + (f" ({a.label})" if a.label else ""),
            summary=(f"{len(signins)} sign-in(s) flagged by Entra ID Protection"
                     f"{' (' + ', '.join(detections) + ')' if detections else ''} from "
                     f"{', '.join(sorted({x.location for x in signins}))}. Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in signins),
            fields={"User": s.who, "Risk state": ", ".join(sorted({x.risk_state for x in signins})),
                    "Detections": ", ".join(detections) or "-",
                    "IP addresses": ", ".join(sorted({x.ip for x in signins}))},
            evidence=_evidence(signins),
            recommendation=(("Known pattern: the user habitually uses a commercial VPN on a device without company "
                             "identity, and passed MFA. Not an attack indicator - but company data is accessed from an "
                             "unmanaged device; consider requiring a compliant device or app-enforced restrictions for "
                             "browser access. " if a.label == LABEL_HABITUAL_VPN and not s.device_id else "")
                            + "Review the risky sign-in in Entra ID Protection. If it was not the user, confirm "
                              "compromise, revoke sessions and reset the password; otherwise confirm safe."),
            links=_user_links(s) + [("Entra: risky sign-ins", RISKY_SIGNINS_URL)],
        ))
    return out


def fold_same_signin(findings: list[Finding]) -> list[Finding]:
    """A sign-in that Entra ID Protection rates risky AND that is the first from a new country is one event: it is
    reported once, as the risky sign-in, which says so and counts it. The new-country finding is left out (and an
    alert it already has is closed into this one)."""
    def ids(f: Finding, ending: str = "") -> set[str]:
        return {r["Sign-in ID"] for r in f.evidence if r.get("Sign-in ID") and str(r.get("Location", "")).endswith(ending)}

    risky = [f for f in findings if f.rule_id == "risky_signin"]
    out = []
    for f in findings:
        country = f.fields.get("Country", "")
        host = next((r for r in risky if f.rule_id == "new_country" and country
                     and r.fields.get("User") == f.fields.get("User") and ids(r) & ids(f, f", {country}")), None)
        if host is None:
            out.append(f)
            continue
        why = next((text for _points, text in f.factors), f"First sign-in from {country}")
        # where a cloud, VPN or hosting address is counted to says nothing about where the person is: the network
        # is already counted, the country is named only
        elsewhere = any(str(text).split(" network: ")[0].lower() in netintel.ASN_CATEGORY_POINTS
                        for _points, text in host.factors if " network: " in str(text))
        points = 0 if elsewhere else 10
        host.factors = list(host.factors) + [(points, f"{why} - the same sign-in" + (
            " (the country of such a network's address says little: not counted)" if elsewhere else ""))]
        host.score = min(100, (host.score or 0) + points)
        host.severity = severity_for(host.score)
        label = host.fields.get("Risk score", "").partition("/100")[2]
        host.fields["Risk score"] = f"{host.score}/100{label}"
        host.fields["New country"] = why
        host.supersedes = list(host.supersedes) + [f.key]
    return out


def password_spray(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("password_spray")
    window = timedelta(minutes=float(cfg.get("window_minutes", 60)))
    min_users = int(cfg.get("min_distinct_users", 5))
    failures = [s for s in rc.new if s.error_code in SPRAY_CODES and s.ip]
    if not failures:
        return []
    start, end = rc.span(failures, window)
    found = []
    for ip in rc.history.candidates(start, end, SPRAY_CODES, "ip", min_users, distinct_users=True):
        if ip in rc.ignore_ips:
            continue
        rows = rc.keep(rc.history.query(start, end, ip=ip, codes=SPRAY_CODES))
        targeted = {s.user_id or s.upn for s in rows}
        # each spray by itself - read late (days with the PC off), Tuesday's as well as Friday's (_attacks)
        for users, window_rows in _attacks(rows, window, min_users, key=lambda s: s.user_id or s.upn):
            # what came of it: up to a window after its last attempt (read late: not what the address carried days later)
            until = min(end, window_rows[-1].created + window) + window
            successes = rc.keep(rc.history.query(window_rows[0].created, until, ip=ip, success=True))
            # Mostly successful traffic is a shared egress (a hotel, a campus, a carrier's gateway), not a spray -
            # counted by the accounts the spray did not target, or by what signed in from there before it began: the
            # accounts it broke into and their token refreshes are what a spray is after, not proof of a busy address.
            # (On an office network every success counts, as always: people mistyping after a password change.)
            busy = successes if any(rc.trusted(s) for s in window_rows) else [
                s for s in rc.keep(rc.history.query(window_rows[0].created - window, until, ip=ip, success=True))
                if (s.user_id or s.upn) not in targeted or s.created < window_rows[0].created]
            if len(busy) > len(window_rows):
                continue
            found.append((_spray_finding(rc, ip, users, window_rows, successes, window), users,
                          _episode(window_rows[0].created, window_rows[-1].created,
                                   f"{len(window_rows)} failed sign-ins against {users} accounts")))
    return _one_per_key(found)  # (several sprays of one day: one alert, the worst standing for them)


def _spray_finding(rc: RuleContext, ip: str, users: int, window_rows: list[SignIn], successes: list[SignIn],
                   window: timedelta) -> Finding:
    """The alert about one password spray from ``ip`` (see password_spray)."""
    compromised = sorted({s.who for s in successes})
    first = window_rows[0]
    net = rc.assessor.network(first)
    return Finding(
        key=f"spray|{ip}|{_day(first.created)}", rule_id="password_spray", severity=Severity.HIGH,
        score=90 if compromised else 80,
        title=f"Password spray from {ip}",
        summary=(f"{len(window_rows)} failed sign-ins against {users} different accounts from {ip} "
                 f"({first.location}{', ' + net[0] if net else ''}) within {int(window.total_seconds() // 60)} minutes."
                 + (f" Successful sign-ins from this IP: {', '.join(compromised)}." if compromised else "")),
        occurred_at=first.created,
        fields={"IP address": ip, "Location": first.location,
                "Network": (f"{net[0]} ({net[1]})" if net else rc.assessor.asn_label(first.asn)) if first.asn else "-",
                "Targeted accounts": str(users), "Failed attempts": str(len(window_rows)),
                "Successful sign-ins from IP": ", ".join(compromised) or "none"},
        evidence=_evidence(window_rows + successes),
        recommendation="Block the IP (Conditional Access named location / firewall), make sure every targeted "
                       "account has MFA, and investigate any successful sign-in from this IP immediately.",
        links=[("Entra: sign-in logs", SIGNIN_LOGS_URL), ("Look up IP (AbuseIPDB)", f"https://www.abuseipdb.com/check/{ip}")],
    )


def brute_force(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("brute_force")
    window = timedelta(minutes=float(cfg.get("window_minutes", 60)))
    minimum = int(cfg.get("min_failures", 10))
    relevant = [s for s in rc.new if s.user_id and (s.error_code in BRUTE_CODES or s.success)]
    if not relevant:
        return []
    start, end = rc.span(relevant, window)
    found = []
    for user_id in rc.history.candidates(start, end, BRUTE_CODES, "user_id", minimum):
        rows = rc.keep(rc.history.query(start, end, user_id=user_id, codes=BRUTE_CODES))
        # each attack by itself - read late (days with the PC off), Tuesday's as well as Friday's (_attacks)
        for count, window_rows in _attacks(rows, window, minimum):
            first, last = window_rows[0], window_rows[-1]
            bad_ips = {s.ip for s in window_rows}
            # A success where the failures came from is a guess that worked - unless it is the person: on the office
            # network (where a phone or a mapped drive with an old password keeps failing) or on their own known device.
            followed = [s for s in rc.keep(rc.history.query(first.created, last.created + window, user_id=user_id,
                                                             success=True))
                        if s.ip in bad_ips and not rc.trusted(s) and not rc.assessor.known_device(s)]
            ips = Counter(s.ip for s in window_rows)
            fields = {"User": first.who, "Failed attempts": str(count),
                      "Source IPs": ", ".join(f"{ip} ({n})" for ip, n in ips.most_common(10))}
            rec = ("Verify with the user, check that MFA is enforced, consider blocking the source IPs and "
                   "resetting the password if any attempt could have succeeded.")
            what = f"{count} failed password attempts"
            found.append((Finding(
                key=f"brute|{user_id}|{_day(first.created)}", rule_id="brute_force", severity=Severity.MEDIUM, score=55,
                title=f"Brute force against {first.who}",
                summary=f"{what} for {first.who} within {int(window.total_seconds() // 60)} minutes.",
                occurred_at=first.created, fields=fields, evidence=_evidence(window_rows), recommendation=rec,
                links=_user_links(first),
            ), count, _episode(first.created, last.created, what)))
            if followed:
                came_in = ", ".join(sorted({s.ip for s in followed}))
                found.append((Finding(
                    key=f"brute-success|{user_id}|{_day(first.created)}", rule_id="brute_force",
                    severity=Severity.HIGH, score=85,
                    title=f"Brute force followed by successful sign-in: {first.who}",
                    summary=(f"{what} were followed by a successful sign-in from the same IP ({came_in}). The account "
                             f"may be compromised."),
                    occurred_at=followed[0].created, fields=dict(fields), evidence=_evidence(followed + window_rows),
                    recommendation="Treat as a likely compromise: revoke sessions, reset the password, review MFA "
                                   "methods and recent activity of the account.",
                    links=_user_links(first),
                ), count, _episode(first.created, followed[-1].created, f"{what}, then a sign-in from {came_in}")))
    # (several attacks of one day: one alert of each kind, the worst standing for them - a break-in's alert for the
    # attacks that were followed by one)
    return _one_per_key(found)


FAILED_PASSWORD_CODES = (50126, 50053, 50056)
# 50055 = expired password (i.e. the right old password), 500121 = MFA step reached
PAST_PASSWORD_CODES = PASSWORD_ACCEPTED_CODES + (500121, 50055)


def _iso_week(dt: datetime) -> str:
    year, week, _ = dt.astimezone().isocalendar()
    return f"{year}-W{week:02d}"


ATTACK_ADVICE = ("The attacker is guessing the password from rotating proxy IPs. Make sure MFA is enforced for "
                 "this account (ideally phishing-resistant), reset the password if it may be reused or leaked, "
                 "and consider blocking admin tools (Azure AD PowerShell / Azure CLI) for non-admins with "
                 "Conditional Access. Smart Lockout may also lock the user out from unfamiliar locations.")


@dataclass
class _Target:
    """One account of a rotating-IP attack, as the rule worked it out - one episode of it (_judged_windows)."""
    user_id: str
    who: str
    upn: str
    finding: Finding
    failures: list[SignIn]
    flagged: int
    tools: Counter
    account: list[Factor]   # what the account itself adds (no MFA, admin ...)
    disabled: bool
    plain: bool             # every attempt failed at the password, and nobody is locked out or reported a prompt
    end: datetime           # where the episode's window ends: now, or a wrong password read late (_judged_windows)
    episode: str = ""       # the episode in words (_episode)


def _campaign(rc: RuleContext, targets: list[_Target], disabled: list[_Target], hours: int) -> Finding:
    """One alert for a campaign that guesses at several accounts and got nowhere with any of them."""
    failures = [s for t in targets for s in t.failures]
    ips, networks = {s.ip for s in failures}, {s.asn for s in failures if s.asn}
    countries = Counter(s.country for s in failures if s.country)
    lead = max(targets, key=lambda t: (sum(f.points for f in t.account), len(t.failures)))  # the most exposed account
    factors = [Factor(40, f"{len(failures)} failed passwords against {len(targets)} accounts from {len(ips)} IPs, "
                          f"{len(networks)} networks, {len(countries)} countries in {hours} h")]
    flagged = sum(t.flagged for t in targets)
    if flagged:
        factors.append(Factor(10, f"Entra ID Protection flagged {flagged} attempt(s) as risky"))
    tools = sum((t.tools for t in targets), Counter())
    if tools:
        factors.append(Factor(10, "Attack-tool fingerprints: " + ", ".join(f"{t} x{n}" for t, n in tools.most_common(4))))
    factors.append(Factor(-10, "Every attempt failed at the password (Smart Lockout is blocking)"))
    factors.extend(Factor(f.points, f"Most exposed account {lead.who}: {f.text}") for f in lead.account)
    score = max(0, min(100, sum(f.points for f in factors)))
    names = sorted(t.who for t in targets)
    shown = ", ".join(names[:3]) + (f" +{len(names) - 3}" if len(names) > 3 else "")
    fields = {"Accounts": linkify.cut_list(names, 400),
              "Per account": linkify.cut_list(
                  (f"{t.who}: {len(t.failures)} attempts from {len({s.ip for s in t.failures})} IPs"
                   for t in sorted(targets, key=lambda t: -len(t.failures))), 900, "\n"),
              "Failed attempts": str(len(failures)), "Distinct IPs": str(len(ips)),
              "Top countries": ", ".join(f"{c} ({n})" for c, n in countries.most_common(6)),
              "Targeted apps": ", ".join(f"{app} ({n})" for app, n in Counter(s.app for s in failures).most_common(4))}
    if disabled:
        fields["Disabled accounts also tried"] = linkify.cut_list(sorted(t.who for t in disabled), 300)
    share = max(3, MAX_EVIDENCE // len(targets))  # every account is seen in the evidence
    rows = [s for t in targets for s in sorted(t.failures, key=lambda s: s.created, reverse=True)[:share]]
    return _scored(
        Assessment(score=score, factors=factors, label="", context=""),
        # (the week of the attack, not of the scan: read late, it updates the alert raised before the PC was off)
        key=f"dpa-campaign|{_iso_week(max(t.end for t in targets))}", rule_id="distributed_attack",
        title=f"Password attack from rotating IPs on {len(targets)} accounts: {shown}",
        summary=(f"One campaign is guessing passwords of {len(targets)} accounts from {len(ips)} different IPs in "
                 f"{len(countries)} countries (about one attempt per IP, typical of residential-proxy botnets). "
                 f"All attempts failed at the password."
                 + (f" {len(disabled)} disabled account(s) are tried as well: nothing can come of that."
                    if disabled else "")),
        occurred_at=min(s.created for s in failures),
        fields=fields, subjects=sorted({t.upn.lower() for t in targets if "@" in t.upn}),
        evidence=_evidence(rows), recommendation=ATTACK_ADVICE.replace("this account", "these accounts"),
        links=_user_links(lead.failures[0]),
        supersedes=[t.finding.key for t in targets + disabled],
    )


def _guessed(rc: RuleContext, user_id: str, rows: list[SignIn], begin: datetime, end: datetime
             ) -> tuple[list[SignIn], set[int], list[SignIn]]:
    """An account's sign-ins (of ``rows``) from ``begin`` to ``end``, the networks that are its own then - used before
    ``begin``, or where its own devices sign in meanwhile - and the wrong passwords from anywhere else."""
    attempts = [s for s in rows if begin <= s.created <= end]
    familiar = rc.profile(user_id).asns(begin) | {s.asn for s in attempts if s.success and s.asn and s.device_id}
    failures = [s for s in attempts if not s.success and not rc.trusted(s) and (s.asn not in familiar or not s.asn)
                and s.error_code in FAILED_PASSWORD_CODES]
    return attempts, familiar, failures


def distributed_attack(rc: RuleContext, merge: bool = True) -> list[Finding]:
    """Low-and-slow password guessing against one account from rotating (residential proxy) IPs.

    Per-IP rules (spray) and per-hour rules (brute force) miss it: every IP tries ~once.

    One campaign usually guesses at several accounts. Where it got nowhere, that is ONE thing to know and to handle:
    such accounts are reported together (``merge``), a disabled account among them as a line - nothing can come of
    guessing at it. An account where something happened (the password worked, a break-in, the person is locked
    out, a prompt was reported) keeps an alert of its own.
    """
    cfg = rc.cfg("distributed_attack")
    window = timedelta(hours=float(cfg.get("window_hours", 72)))
    min_failures = int(cfg.get("min_failures", 8))
    min_ips = int(cfg.get("min_distinct_ips", 6))
    users: dict[str, list[datetime]] = defaultdict(list)  # account -> when the wrong passwords this run judges were made
    for s in rc.new:
        if s.user_id and s.error_code in FAILED_PASSWORD_CODES:
            users[s.user_id].append(s.created)
    if not users:
        return []
    # Wrong passwords read late (after days off) are judged with the window before them, as on time: the rule looks
    # back from there too - each episode by itself, so attempts days apart are not added up (_judged_windows)
    since = rc.window_start(window, reach=window)
    # cheap pre-filter: no episode without min_failures wrong passwords from min_ips addresses in that time
    targeted = rc.history.candidates(since, rc.now, FAILED_PASSWORD_CODES, "user_id", min_failures, min_ips=min_ips)
    scope: dict[str, dict[str, str]] = defaultdict(dict)  # week -> account -> name: what that week's attack targets
    targets: list[_Target] = []
    episodes = []
    for user_id in targeted:
        rc.check_time()
        acct = rc.accounts.get(user_id) if rc.accounts else None
        if acct and acct.mfa_excluded and rc.rule_on("mfa_exempt_watch"):
            continue  # stricter thresholds for password-only accounts in mfa_exempt_watch
        known = rc.profile(user_id).asns(since)  # (known then, known in every window: _guessed counts no more)
        # its wrong passwords first: all else the account did (thousands of background sign-ins) is read only for a
        # window that holds enough of them
        pool = [s for s in rc.keep(rc.history.query(since, rc.now, user_id=user_id, codes=FAILED_PASSWORD_CODES))
                if not rc.trusted(s) and (not s.asn or s.asn not in known)]
        read: list[list[SignIn]] = []

        def everything() -> list[SignIn]:
            if not read:
                read.append(rc.keep(rc.history.query(since, rc.now, user_id=user_id)))
            return read[0]
        episodes += [(user_id, acct, everything(), *span) for span in _judged_windows(
            rc, window, since, users.get(user_id, ()), lambda begin, end: _guessed(rc, user_id, everything(), begin, end)[2],
            min_failures, min_ips, pool=pool)]
    for user_id, acct, rows, start, end in episodes:
        rc.check_time()
        # (familiar: the networks the account used before, + those its own devices sign in from meanwhile)
        attempts, familiar, failures = _guessed(rc, user_id, rows, start, end)
        ips = {s.ip for s in failures}
        scope[_iso_week(end)][user_id] = failures[0].who
        if user_id not in users and not merge:
            continue  # nothing new for this account in this run; only counted for campaign scope
        # A correct password from the user's own IP/network (or followed by his completed sign-in from the same
        # IP) is the user answering an MFA prompt, not the attacker - e.g. after a password reset. An unknown
        # ASN alone proves nothing: Entra logs some MFA interrupts first without network details.
        known_ips = rc.profile(user_id).values("ip", start) | {s.ip for s in attempts if s.success and s.device_id}
        known_nets = {_ip_net(ip) for ip in known_ips}

        def own(s: SignIn) -> bool:
            if (s.asn and s.asn in familiar) or (s.ip and (s.ip in known_ips or _ip_net(s.ip) in known_nets)):
                return True
            return bool(rc.history.query(s.created - timedelta(minutes=5), s.created + timedelta(minutes=30),
                                         user_id=user_id, ip=s.ip, success=True, limit=1))

        accepted = [s for s in attempts if s.error_code in PAST_PASSWORD_CODES and not rc.trusted(s)]
        own_prompts = [s for s in accepted if own(s)]
        past_password = [s for s in accepted if s not in own_prompts]
        # A break-in has no company-registered device behind it and comes from a network the user never used
        # (his own phone/laptop on a new network carries its device id, e.g. Samsung on mobile data).
        break_ins = [s for s in attempts if s.success and not rc.trusted(s) and not s.device_id
                     and s.asn not in familiar]
        # Smart Lockout normally refuses only the attacker's unfamiliar addresses (their 50053 are counted above as
        # failed attempts). When the person's own office, network or device is refused as "locked" too, the attack
        # has become their problem: they cannot sign in.
        locked_out = [s for s in attempts if s.error_code == 50053
                      and (rc.trusted(s) or (s.asn and s.asn in familiar) or s.device_id)]
        networks = {s.asn for s in failures if s.asn}
        countries = {s.country for s in failures if s.country}
        flagged = sum(1 for s in failures if s.risk_during in ("medium", "high"))
        tools = Counter(rc.assessor.suspicious_agent(s) for s in failures if rc.assessor.suspicious_agent(s))
        factors = [Factor(40, f"{len(failures)} failed passwords from {len(ips)} IPs, {len(networks)} networks, "
                              f"{len(countries)} countries in {int(window.total_seconds() // 3600)} h")]
        if flagged:
            factors.append(Factor(10, f"Entra ID Protection flagged {flagged} attempt(s) as risky"))
        if tools:
            factors.append(Factor(10, "Attack-tool fingerprints: " + ", ".join(f"{t} x{n}" for t, n in tools.most_common(4))))
        if past_password:
            factors.append(Factor(30, f"Attacker got past the password {len(past_password)} time(s) "
                                      f"(error {', '.join(sorted({str(s.error_code) for s in past_password}))})"))
        if break_ins:
            factors.append(Factor(30, f"{len(break_ins)} successful sign-in(s) from unfamiliar networks without a known "
                                      f"device during the attack"))
        if not past_password and not break_ins:
            factors.append(Factor(-10, "Every attempt failed at the password (Smart Lockout is blocking)"))
        if locked_out:
            factors.append(Factor(30, f"The person is locked out too: {len(locked_out)} sign-in(s) from their own "
                                      f"network or device were refused as locked (50053)"))
        reported = [c for c in rc.history.changes(start, end, user_id) if c.kind == REPORT_KIND]
        if reported:
            factors.append(Factor(25, f"The person reported an MFA prompt as not theirs "
                                      f"({timefmt.stamp(reported[-1].created)}): the password is known"))
        account_factors = Assessor.account_factors(acct, failures[0],
                                                   breakglass=rc.assessor.is_breakglass(acct, failures[0].upn))
        factors.extend(account_factors)
        off = bool(acct and not acct.enabled)
        plain = not (past_password or break_ins or locked_out or reported)
        if merge and off and plain:
            factors.append(Factor(-30, "Only tried, and the account is disabled: nothing can come of it"))
        score = max(0, min(100, sum(f.points for f in factors)))
        a = Assessment(score=score, factors=factors, label="", context=acct.context(rc.now) if acct else "")
        first = failures[0]
        apps = Counter(s.app for s in failures)
        fields = {"Account": first.who, "Failed attempts": str(len(failures)), "Distinct IPs": str(len(ips)),
                  "Top countries": ", ".join(f"{c} ({n})" for c, n in Counter(s.country for s in failures).most_common(6)),
                  "Targeted apps": ", ".join(f"{app} ({n})" for app, n in apps.most_common(4))}
        if own_prompts:
            fields["Not counted"] = (f"{len(own_prompts)} MFA prompt(s) from the user's own IP/network "
                                     f"({', '.join(sorted({f'{s.app} from {s.ip}' for s in own_prompts})[:3])}): "
                                     f"the user signing in, not the attacker")
        targets.append(_Target(user_id, first.who, first.upn or first.who, _scored(
            # (the week of the attack, not of the scan: read late, it updates the alert raised before the PC was off)
            a, key=f"dpa|{user_id}|{_iso_week(end)}", rule_id="distributed_attack",
            title=(f"Password attack {'got past the password' if past_password else 'with possible break-in' if break_ins else 'locked the person out' if locked_out else 'from rotating IPs'}: "
                   f"{first.who}"),
            summary=(f"{first.who} is targeted by password guessing from {len(ips)} different IPs in {len(countries)} "
                     f"countries (about one attempt per IP, typical of residential-proxy botnets). "
                     + ("Some attempts used the correct password! " if past_password else "")
                     + ("A sign-in from an unfamiliar network succeeded during the attack! " if break_ins else "")
                     + ("All attempts failed at the password." if not past_password and not break_ins else "")
                     + (f" The person was refused {len(locked_out)} time(s) from their own network or device: the "
                        f"account is locked for them as well." if locked_out else "")),
            occurred_at=min(s.created for s in failures),
            fields=fields,
            evidence=_evidence(break_ins + past_password + locked_out + failures),
            recommendation=ATTACK_ADVICE,
            links=_user_links(first),
        ), failures, flagged, tools, account_factors, off, plain, end,
            _episode(failures[0].created, failures[-1].created, f"{len(failures)} failed passwords from {len(ips)} IPs")))
    # Each week's attack by itself, as its alerts go by the week: an account's episodes of one week are its one alert
    # - the worst stands for them (_name_episodes) -, and a campaign is the accounts it guessed at that week.
    weeks: dict[str, dict[str, list[_Target]]] = defaultdict(lambda: defaultdict(list))  # week -> key -> episodes
    for t in targets:
        weeks[_iso_week(t.end)][t.finding.key].append(t)
    out = []
    for week, accounts in weeks.items():
        group = [max(found, key=lambda t: (not t.plain, t.finding.score or 0, len(t.failures), t.end))
                 for found in accounts.values()]
        for t in group:
            _name_episodes(t.finding, [(x.finding, x.episode) for x in accounts[t.finding.key]])
            if len(scope[week]) > 1:
                others = sorted(name for name in scope[week].values() if name != t.finding.fields["Account"])
                t.finding.fields["Same campaign also targets"] = ", ".join(others)
        if not merge:
            out += [t.finding for t in group]
            continue
        quiet = [t for t in group if t.plain]
        live = [t for t in quiet if not t.disabled]
        dead = [t for t in quiet if t.disabled]
        out += [t.finding for t in group if not t.plain and t.user_id in users]
        if any(t.user_id in users for t in quiet):  # something new in this run
            if len(live) >= 2:
                out.append(_campaign(rc, live, dead, int(window.total_seconds() // 3600)))
            elif live:
                f = live[0].finding
                if dead:
                    f.fields["Disabled accounts also tried"] = linkify.cut_list(sorted(t.who for t in dead), 300)
                    f.supersedes = [t.finding.key for t in dead]
                out.append(f)
            else:
                out.extend(t.finding for t in dead if t.user_id in users)  # logged only (below Low)
    return out


# a wrong password the person put right from the same address this soon before / after it: a typo, not a guess
TYPO_PUT_RIGHT = (timedelta(minutes=5), timedelta(minutes=30))
SPRAY_MEDIUM_AT_MOST = 69  # nobody got past the password: a campaign worth a look, not an emergency
# the right password, with no MFA done, from where only the account's own wrong password came from: the person whose
# typo that was, or a guess that worked on another try (see _own_retries) - with more of the campaign, High
SPRAY_OWN_RETRY = 15
OWN_RETRY_FIELD = "Signed in where their own wrong password came from"
# (what says most about the person last; "a new MFA method": one that may be the guesser's own - _mfa_not_theirs)
OWN_RETRY = ("right password, stopped after it", "without MFA", "with a new MFA method", "with MFA")


def slow_spray(rc: RuleContext) -> list[Finding]:
    """Password guessing spread thin across the organisation: one or two wrong passwords per account, each address
    used about once (residential proxies). Per account that stays below the rotating-IP rule, per address below the
    password spray - only counted across the tenant is it a campaign. Every campaign in what was read is found - also
    one that lies days before the latest, when a backlog is read late (_busiest_windows).

    Counted are wrong passwords from an address foreign to the account - no office network, no device, network or
    address it used up to a window before (also when read days later: as on time, not as before the whole backlog) -
    that the person did not put right from the same address minutes later (a typo on the road).
    A device with an old password fails from the person's own network or device and is not counted. A campaign is
    ``min_accounts`` such accounts within ``window_hours``, or ``network_min_accounts`` from one network nobody in the
    tenant signs in from (a mobile carrier or home provider that colleagues use is never that). One alert per campaign
    and day; High only when an account got past the password from the campaign's addresses or networks - one another
    account was tried from that is no person there itself, or with an attack tool (_tied_to_campaign). Where only the
    account's own wrong password came from, a sign-in is the person whose typo that was, or a guess that worked: named,
    and weighed unless its MFA proves the person (_mfa_not_theirs)."""
    cfg = rc.cfg("slow_spray")
    window = timedelta(hours=float(cfg.get("window_hours", 24)))
    minimum = int(cfg.get("min_accounts", 10))
    per_network = int(cfg.get("network_min_accounts", 5))
    lowest = min((n for n in (minimum, per_network) if n > 0), default=0)
    if not lowest or not any(s.user_id and s.error_code in FAILED_PASSWORD_CODES for s in rc.new):
        return []
    h = rc.history
    start = rc.window_start(window, reach=window, interactive_only=True)
    rows = [s for s in rc.keep(h.query(start, rc.now, codes=FAILED_PASSWORD_CODES)) if s.user_id and not rc.trusted(s)]
    if len({s.user_id for s in rows}) < lowest:
        return []
    profiles: dict[str, tuple[set[str], set[int], set[str]]] = {}
    signed_in: dict[str, tuple[list[SignIn], dict[tuple[str, Any], datetime]]] = {}

    def known(user_id: str) -> tuple[set[str], set[int], set[str]]:
        """What the account used before ``start``: addresses (an IPv6 address by its /64), networks and devices."""
        if user_id not in profiles:
            profile = rc.profile(user_id)
            profiles[user_id] = ({_ip_net(i) for i in profile.values("ip", start)}, profile.asns(start),
                                 profile.devices(start))
        return profiles[user_id]

    def successes(user_id: str) -> tuple[list[SignIn], dict[tuple[str, Any], datetime]]:
        """The account's successful sign-ins from ``start`` on (asked only for an account with a foreign failure), and
        when each address (/64), network and device first comes up among them."""
        if user_id not in signed_in:
            found = h.query(start, rc.now, user_id=user_id, success=True)
            first: dict[tuple[str, Any], datetime] = {}
            for x in found:  # (oldest first)
                for item in (("ip", _ip_net(x.ip)), ("asn", x.asn), ("device", x.device_id)):
                    if item[1]:
                        first.setdefault(item, x.created)
            signed_in[user_id] = (found, first)
        return signed_in[user_id]

    def foreign(s: SignIn) -> bool:
        """No office network, and nothing the account used up to a window before the sign-in - as the scan that read it
        on time knew the account: no device, network or address of it (read late, days after it: also what it began
        to use in the days of the backlog before it - never what came closer to it, the attacker's own sign-in with a
        guessed password among that) -, and no device of its own on that network within a window of it."""
        nets, asns, devices = known(s.user_id)
        if rc.trusted(s) or (s.device_id and s.device_id in devices) or (s.asn and s.asn in asns) or _ip_net(s.ip) in nets:
            return False
        signed, first = successes(s.user_id)
        before = s.created - window - SCAN_LAG  # (read on time that lies before ``start``: all of it is in ``known``)

        def used(kind: str, value: Any) -> bool:
            return bool(value) and first.get((kind, value), before) < before

        if used("ip", _ip_net(s.ip)) or used("asn", s.asn) or used("device", s.device_id):
            return False
        # (where the account's own devices are within the window is its own as well: the laptop in a hotel - not where
        # one turns up days later, in what a backlog brings along)
        until = s.created + window + SCAN_LAG
        return not any(x.created <= until and (x.device_id in devices or used("device", x.device_id))
                       and (_ip_net(x.ip) == _ip_net(s.ip) or (s.asn and x.asn == s.asn))
                       for x in signed if x.device_id)

    typed: dict[str, dict[str, list[datetime]]] = {}

    def put_right(s: SignIn) -> bool:
        """A successful sign-in of the account from the same address (/64) within TYPO_PUT_RIGHT of the wrong password
        - looked up by the address and the time, not by going through all the account did each time."""
        if s.user_id not in typed:
            by_net: dict[str, list[datetime]] = defaultdict(list)
            for o in successes(s.user_id)[0]:
                by_net[_ip_net(o.ip)].append(o.created)
            typed[s.user_id] = {net: sorted(times) for net, times in by_net.items()}
        before, after = TYPO_PUT_RIGHT
        times = typed[s.user_id].get(_ip_net(s.ip), [])
        first = bisect.bisect_left(times, s.created - before)  # (the first one from then on)
        return first < len(times) and times[first] <= s.created + after

    counted = []
    for s in rows:
        rc.check_time()
        if foreign(s) and not put_right(s):
            counted.append(s)
    # Every campaign in what was read, each window by itself (read late after days with the PC off: Tuesday's as well
    # as Friday's; one that goes on for days about once a day, as on time - _busiest_windows)
    tenant = _busiest_windows(counted, window, minimum, key=lambda s: s.user_id) if minimum > 0 else []
    found = [(_spray_campaign(rc, inside, window, minimum, foreign), inside) for inside in tenant]
    merged = {key for f, _ in found for key in f.supersedes}  # a network's alert merged into the tenant's of its day
    # A network's campaign at the time of one across the tenant is part of that one, as always - its sign-ins are not
    # reported twice; at another time it is one of its own
    taken = {id(s) for inside in tenant for s in inside}
    by_network: dict[int, list[SignIn]] = defaultdict(list)
    for s in counted:
        if s.asn and id(s) not in taken:
            by_network[s.asn].append(s)
    for asn, items in by_network.items():
        if per_network <= 0 or len({s.user_id for s in items}) < per_network:
            continue
        for inside in _busiest_windows(items, window, per_network, key=lambda s: s.user_id):
            if any(inside[0].created <= t[-1].created and t[0].created <= inside[-1].created for t in tenant) \
                    or h.asn_user_count(asn, min(rc.now - window, inside[0].created)):
                continue
            f = _spray_campaign(rc, inside, window, per_network, foreign, network=asn)
            if f.key not in merged:
                found.append((f, inside))
    # (two campaigns of one day: one alert, the worst standing for them - the networks both cover are merged into it)
    covers: dict[str, set[str]] = defaultdict(set)
    for f, _ in found:
        covers[f.key].update(f.supersedes)
    out = _one_per_key([(f, len({s.user_id for s in inside}), _episode(
        inside[0].created, inside[-1].created, f"{len({s.user_id for s in inside})} accounts, {len(inside)} wrong "
                                               f"passwords")) for f, inside in found])
    for f in out:
        f.supersedes = list(f.supersedes) + sorted(covers[f.key] - set(f.supersedes))
    return out


def _spray_campaign(rc: RuleContext, fails: list[SignIn], window: timedelta, threshold: int,
                    foreign: Callable[[SignIn], bool], network: int | None = None) -> Finding:
    """The alert about a slow spray (see slow_spray): the whole tenant, or one network nobody here signs in from."""
    h = rc.history
    users = sorted({s.user_id for s in fails})
    ips, nets = {s.ip for s in fails}, {s.asn for s in fails if s.asn}
    countries = Counter(s.country for s in fails if s.country)
    hours = int(window.total_seconds() // 3600)
    began = fails[0].created
    # Past the password (signed in, or stopped only after it) from one of the campaign's addresses, or from one of its
    # networks nobody here signs in from - on no device and no network the account knows. Up to a window after its
    # last attempt: read late, what its addresses did days later belongs to that day's campaign, if any
    hostile_nets = {asn for asn in nets if not h.asn_user_count(asn, min(rc.now - window, began))}
    until = min(rc.now, max(s.created for s in fails) + window)
    # (from a window before the campaign: what proves a person at one of its addresses - see below)
    since = began - window
    reach = [x for x in rc.keep(h.signins_from(since, until, ips, hostile_nets)) if x.user_id and not rc.trusted(x)]
    got_in = [x for x in reach if x.created >= began and Assessor._past_password(x)
              and not rc.assessor.known_device(x) and foreign(x)]
    # Whether a sign-in's MFA proves the person (_mfa_not_theirs: '' when it does), asked once per sign-in
    doubts: dict[str, str] = {}

    def doubt(x: SignIn) -> str:
        if x.id not in doubts:
            doubts[x.id] = _mfa_not_theirs(rc, x, since)
        return doubts[x.id]

    def person(x: SignIn) -> bool:
        return x.success and (x.mfa or x.fresh_mfa) and not doubt(x)

    # Where an account the campaign tried is a person: one of its own sign-ins from that address (/64) or network proves
    # it, from a window before the campaign until as far as it reaches - the colleague at the hotel the evening before,
    # or later that day
    people: dict[str, set[tuple[str, Any]]] = defaultdict(set)
    tried = set(users)
    for x in reach:
        if x.user_id in tried and person(x):
            people[x.user_id] |= {("ip", _ip_net(x.ip)), ("asn", x.asn)}
    # ... but a break-in only where something ties it to the campaign rather than to the person (_tied_to_campaign);
    # where only the account's own wrong password came from, it may be the person whose typo that was (_own_retries)
    taken = [x for x in got_in if _tied_to_campaign(rc, x, fails, hostile_nets, people, person(x))]
    winners = sorted({x.who for x in taken})
    retried = _own_retries([x for x in got_in if x.who not in winners], doubt)
    with_mfa = sorted(who for who, (how, _why) in retried.items() if how == OWN_RETRY[-1])
    without = sorted(who for who, (how, _why) in retried.items() if how != OWN_RETRY[-1])
    where = f"from {rc.assessor.asn_label(network)}" if network else "across the organisation"
    factors = [Factor(45, f"{len(users)} accounts got a wrong password {where}, each from an address foreign to it: "
                          f"{len(fails)} attempts from {len(ips)} addresses on {len(nets)} networks within {hours} h")]
    if len(users) > threshold:
        factors.append(Factor(min(15, len(users) - threshold), f"{len(users)} accounts (from {threshold} it counts as a "
                                                               f"campaign)"))
    if len(ips) >= 5 and len(ips) >= 0.8 * len(fails):
        factors.append(Factor(5, "About one attempt per address: rotating proxies"))
    flagged = sum(1 for s in fails if s.risk_during in ("medium", "high"))
    if flagged:
        factors.append(Factor(10, f"Entra ID Protection flagged {flagged} attempt(s) as risky"))
    tools = Counter(rc.assessor.suspicious_agent(s) for s in fails if rc.assessor.suspicious_agent(s))
    if tools:
        factors.append(Factor(10, "Attack-tool fingerprints: " + ", ".join(f"{t} x{n}" for t, n in tools.most_common(4))))
    if taken:
        factors.append(Factor(30, f"{len(winners)} account(s) got past the password from the campaign's addresses or "
                                  f"networks: {linkify.cut_list(winners, 200)}"))
    if with_mfa:
        factors.append(Factor(0, f"Signed in with MFA from where only their own wrong password came from: "
                                 f"{linkify.cut_list(with_mfa, 200)} - most likely the person, whose typo that was; not "
                                 f"counted as a break-in: who only guessed the password cannot complete MFA"))
    if without and not any(retried[who][1] for who in without):
        factors.append(Factor(SPRAY_OWN_RETRY, f"The right password, with no MFA done, from where only their own wrong "
                                               f"password came from: {linkify.cut_list(without, 200)} - the person whose "
                                               f"typo that was, or a guess that worked on another try; the address "
                                               f"alone cannot tell them apart"))
    elif without:
        # (an MFA that may be the guesser's own proves no more than none: said why, once - the date is in it)
        named = "; ".join(f"{who} {retried[who][1]}" if retried[who][1] else f"{who} ({retried[who][0]})"
                          for who in without[:5])
        factors.append(Factor(SPRAY_OWN_RETRY, f"The right password from where only their own wrong password came "
                                               f"from, and nothing that proves the person: {named} - the person whose "
                                               f"typo that was, or a guess that worked on another try (whoever has the "
                                               f"password can set up an MFA method of his own); neither the address "
                                               f"nor that MFA can tell them apart"))
    total = sum(f.points for f in factors)
    if not taken and not without and total > SPRAY_MEDIUM_AT_MOST:
        nobody = "Nothing tied to the campaign" if with_mfa else "Nobody"
        factors.append(Factor(SPRAY_MEDIUM_AT_MOST - total, f"{nobody} got past the password: Medium at most"))
    score = max(0, min(100, sum(f.points for f in factors)))
    names = sorted({s.who for s in fails})
    exposed = []
    for user_id in users:
        acct = rc.accounts.get(user_id) if rc.accounts else None
        if acct and (acct.privileged_tier or acct.mfa_excluded or acct.mfa_gap):
            exposed.append(f"{acct.upn} ({'admin' if acct.privileged_tier else 'no MFA'})")
    day = _day(max(s.created for s in fails))
    fields = {"Accounts": linkify.cut_list(names, 400), "Failed attempts": str(len(fails)), "Distinct IPs": str(len(ips)),
              "Networks": ", ".join(f"{rc.assessor.asn_label(asn)} ({n})" for asn, n in Counter(
                  s.asn for s in fails if s.asn).most_common(6)),
              "Top countries": ", ".join(f"{c} ({n})" for c, n in countries.most_common(6)),
              "Targeted apps": ", ".join(f"{app} ({n})" for app, n in Counter(s.app for s in fails).most_common(4))}
    if taken:
        fields["Got in"] = linkify.cut_list(winners, 300)
    if retried:
        fields[OWN_RETRY_FIELD] = linkify.cut_list((f"{who} ({how})" for who, (how, _why) in sorted(retried.items())), 300)
    if taken or without:  # (who must be secured for a response to count: radar.correlation.SECURE_FIELD - parsed
        # back, so never shortened. By the account's UPN, as its subjects: a sign-in Entra logged without it - a
        # preliminary record - names the account by its display name; its other attempts give the UPN)
        upn = {x.user_id: x.upn.lower() for x in fails + got_in if "@" in x.upn}
        fields[SECURE_FIELD] = ", ".join(sorted({upn.get(x.user_id) or x.who.lower() for x in got_in
                                                 if x in taken or x.who in without}))
    if exposed:
        fields["Admins / no MFA among them"] = linkify.cut_list(sorted(exposed), 300)
    share = max(1, (MAX_EVIDENCE - len(got_in)) // len(users))  # every account is seen in the evidence
    rows = got_in + [s for user_id in users
                     for s in sorted((s for s in fails if s.user_id == user_id), key=lambda s: s.created)[-share:]]
    return _scored(
        Assessment(score=score, factors=factors),
        key=f"slowspray|{f'AS{network}' if network else 'tenant'}|{day}", rule_id="slow_spray",
        title=(f"Slow password spray {where}: {len(users)} accounts"
               + (" - an account got past the password" if taken else " - a sign-in to check" if without else "")),
        summary=(f"Within {hours} h, {len(users)} accounts got a wrong password from addresses foreign to them "
                 f"({len(fails)} attempts from {len(ips)} addresses on {len(nets)} networks in {len(countries)} "
                 f"countries) - one or two per account, each address used about once. Per account and per address "
                 f"that stays below every other check; together it is one campaign working through the accounts."
                 + (f" {linkify.cut_list(winners, 200)} got past the password from its addresses or networks!" if taken
                    else "")),
        occurred_at=began, fields=fields,
        subjects=sorted({x.upn.lower() for x in fails + got_in if "@" in x.upn}),
        evidence=_evidence(rows),
        recommendation=(("Treat the accounts that got past the password as taken over: revoke their sessions and reset "
                         "their passwords. " if taken else "")
                        + (f"Ask {linkify.cut_list(sorted(retried), 200)} whether that sign-in was their own; if not, "
                           f"revoke their sessions and reset their password"
                           # (a method the guesser registered stays, and lets him reset the password himself)
                           + (" - and delete any MFA method they did not set up themselves" if any(
                               how == OWN_RETRY[2] for how, _why in retried.values()) else "") + ". "
                           if retried else "")
                        + "Make sure every targeted account uses MFA (phishing-resistant for admins) and that legacy "
                          "authentication is blocked; Smart Lockout keeps the guessing slow. If the attempts come from "
                          "countries or networks nobody in the organisation works from, Conditional Access can block "
                          "them."),
        links=[("Entra: sign-in logs", SIGNIN_LOGS_URL)],
        supersedes=[] if network else [f"slowspray|AS{asn}|{day}" for asn in sorted(nets)],
    )


def _tied_to_campaign(rc: RuleContext, x: SignIn, fails: list[SignIn], hostile: set[int],
                      people: dict[str, set[tuple[str, Any]]], person: bool) -> bool:
    """Does this sign-in past the password belong to the campaign rather than to the person? It comes from an address a
    wrong password of ANOTHER account came from, or from a network nobody here signs in from that another account was
    tried from: the attacker's, who works through the accounts from there. Or it comes with an attack tool (an old mail
    client is none: Entra names every legacy sign-in BAV2ROPC). A place only the account's own wrong password came
    from - its new home line, a hotel, also another address of that network nobody else here uses - is no more the
    campaign's than the person's.

    Another account's wrong password says so only where that account is no person there itself (``people``: one of its
    sign-ins from that address - for the network: from that network - proves the person): two colleagues at one hotel
    each mistype there, and each one's typo is the colleague's own, not the attacker's. And the sign-in itself, when its
    MFA proves the person (``person``) and the account's own wrong password came from there as well, is the person
    putting the typo right, whoever else mistyped there."""
    others = [s for s in fails if s.user_id != x.user_id]
    mine = [s for s in fails if s.user_id == x.user_id]
    tried_at = {s.ip for s in others if ("ip", _ip_net(s.ip)) not in people.get(s.user_id, ())}
    tried_on = {s.asn for s in others if ("asn", s.asn) not in people.get(s.user_id, ())}
    here = person and any(_ip_net(s.ip) == _ip_net(x.ip) for s in mine)
    there = person and any(s.asn == x.asn for s in mine)
    if (x.ip in tried_at and not here) or (x.asn in hostile and x.asn in tried_on and not there):
        return True
    return bool(x.interactive and x.client_app.lower() not in LEGACY_CLIENT_APPS and rc.assessor.suspicious_agent(x))


def _own_retries(signins: list[SignIn], doubt: Callable[[SignIn], str]) -> dict[str, tuple[str, str]]:
    """Accounts past the password where only their own wrong password came from: how (OWN_RETRY), and why an MFA does
    not prove the person ('' when it does or there was none). "with MFA" when one of their sign-ins there completed MFA
    that proves the person - who only guessed the password cannot (Entra logs "MFA required" first and the completed
    sign-in a moment later) -, "with a new MFA method" when that MFA may be the guesser's own (``doubt``:
    _mfa_not_theirs), else "without MFA" when one signed in with the password alone, else "right password, stopped after
    it" (MFA or Conditional Access - also what stops the person on a private laptop)."""
    out: dict[str, tuple[str, str]] = {}
    for x in signins:
        why = doubt(x) if x.success and (x.mfa or x.fresh_mfa) else ""
        how = (OWN_RETRY[2] if why else OWN_RETRY[3]) if x.success and (x.mfa or x.fresh_mfa) \
            else OWN_RETRY[1] if x.success else OWN_RETRY[0]
        if x.who not in out or OWN_RETRY.index(how) > OWN_RETRY.index(out[x.who][0]):
            out[x.who] = (how, why)
    return out


def _mfa_not_theirs(rc: RuleContext, x: SignIn, since: datetime) -> str:
    """Why the MFA of a sign-in does not prove the person, in words ('' when it does). Who only guessed the password
    cannot complete MFA - unless the MFA is his own: on an account without any MFA method, or with one set up once the
    guessing had begun, he registers a method of his own (or a help desk gives him one) and completes it. What tells,
    the strongest first: (1) the MFA was approved on an Authenticator the account used before ``since`` - the person's
    own phone, whatever was registered meanwhile; (2) an MFA method registered or changed, MFA reset or a Temporary
    Access Pass issued for the account from ``since`` on, up to an hour after the sign-in (a method registered in the
    middle of a sign-in is logged after it); (3) the copy of the accounts says it had no MFA method when it was read.
    (A copy read after the guesser registered his method no longer says so: (2) is what sees that.) With nothing on
    record either way the MFA proves the person, as before: every MFA method registered is in the audit log RADAR reads
    with each scan, and is judged there by itself (mfa_change)."""
    if not (x.success and (x.mfa or x.fresh_mfa)):
        return ""
    if x.mfa_device_id and x.mfa_device_id in rc.assessor.authenticators(x, min(since, rc.assessor.familiar_before(x))):
        return ""
    new = [c for c in rc.history.changes(since, x.created + timedelta(hours=1), x.user_id) if c.kind in NEW_MFA]
    if new:
        return f"with {NEW_MFA[new[-1].kind]} only on {timefmt.stamp(new[-1].created)}"
    acct = rc.accounts.get(x.user_id) if rc.accounts else None
    if acct and (acct.mfa_gap or (acct.mfa_excluded and acct.mfa_registered is False)):
        read = rc.accounts.synced_at
        return "with MFA on an account that had no MFA method registered" + (f" on {timefmt.stamp(read)}" if read else "")
    return ""


def mfa_fatigue(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("mfa_fatigue")
    window = timedelta(minutes=float(cfg.get("window_minutes", 60)))
    minimum = int(cfg.get("min_denials", 3))
    denials = [s for s in rc.new if s.error_code == MFA_DENIED_CODE and s.user_id]
    if not denials:
        return []
    out = []
    for s in denials:
        if "fraud" in f"{s.additional_details} {s.failure_reason}".lower():
            out.append(Finding(
                key=f"mfa-fraud|{s.id}", rule_id="mfa_fatigue", severity=Severity.HIGH, score=90,
                title=f"MFA fraud reported by {s.who}",
                summary=f"{s.who} reported an MFA request as fraudulent ({s.additional_details}) - sign-in from "
                        f"{s.ip} ({s.location}) to {s.app}.",
                occurred_at=s.created, fields={"User": s.who, "IP address": s.ip, "Location": s.location},
                evidence=_evidence([s]),
                recommendation="Someone else knows the user's password. Reset it, revoke sessions and block the IP.",
                links=_user_links(s),
            ))
    start, end = rc.span(denials, window)
    found = []
    for user_id in rc.history.candidates(start, end, (MFA_DENIED_CODE,), "user_id", minimum):
        rc.check_time()
        rows = rc.keep(rc.history.query(start, end, user_id=user_id, codes=(MFA_DENIED_CODE,)))
        # each round of prompts by itself - read late (days with the PC off), Tuesday's as well as Friday's (_attacks)
        for count, window_rows in _attacks(rows, window, minimum):
            first, last = window_rows[0], window_rows[-1]
            matches = sorted({m for s in window_rows for m in s.number_match.split(",") if m})
            minutes = int(window.total_seconds() // 60)
            # Who caused the prompts is told by where they came from: the person's own computer on their own network
            # is a person not getting through (phone out of reach, a prompt that timed out) - a network and device the
            # account never used is somebody who has the password and hopes for a tap on "Approve".
            extra = []
            if any("Deny" in m for m in matches):
                extra.append(Factor(15, "The user DENIED a request in the Authenticator (number match)"))
            # The sign-in completed from the address of the prompts afterwards: the person getting through at last -
            # when it is their own place (an office, a device or an address of the account's own from before the
            # prompts). From anywhere else it is whoever kept asking, let in by a tap on "Approve".
            done = rc.history.query(first.created, last.created + timedelta(minutes=30), user_id=user_id, ip=last.ip,
                                    success=True)
            mine = next((w for w in (_own_place(rc, x, rc.assessor.familiar_before(first)) for x in done) if w), "")
            got_in = bool(done) and not mine
            if mine:
                extra.append(Factor(-15, f"The sign-in was completed from the same address afterwards - the account's "
                                         f"own ({mine})"))
            elif got_in:
                extra.append(Factor(15, f"The sign-in was completed from the same address afterwards ({last.ip}), which "
                                        "is not the account's own: whoever sent the prompts got in"))
            what = f"{count} MFA requests denied or unanswered"
            s, a = _best([(x, rc.assessor.assess(x, 60, f"{what} within {minutes} minutes", extra)) for x in window_rows])
            own = not any(_foreign_to_user(rc, x, networks=False) for x in window_rows)
            found.append((_scored(
                a, key=f"mfa-fatigue|{user_id}|{_day(first.created)}", rule_id="mfa_fatigue",
                title=f"Repeated MFA denials for {first.who}" + (f" ({a.label})" if a.label else ""),
                summary=(f"{what} within {minutes} minutes from {', '.join(sorted({x.ip for x in window_rows}))}. "
                         + ("They all came from the account's own surroundings: most likely the person's own attempts. "
                            if own else "Typical of MFA fatigue / push bombing: somebody who has the password keeps "
                                        "asking. ")
                         + (f"The sign-in was then completed from {last.ip}: somebody got in. " if got_in else "")
                         + f"Assessment: {a.top_reasons()}."),
                occurred_at=first.created,
                fields={"User": first.who, "Denials": str(count),
                        "Locations": ", ".join(sorted({x.location for x in window_rows})),
                        **({"Number match": ", ".join(matches)} if matches else {})},
                evidence=_evidence(window_rows),
                recommendation="Contact the user. If they did not try to sign in, their password is known to an "
                               "attacker: reset it, revoke sessions, and enable number matching for push notifications.",
                links=_user_links(first),
            ), count, _episode(first.created, last.created, what)))
    return out + _one_per_key(found)  # (several rounds of one day: one alert, the worst standing for them)


def _previous_position(rc: RuleContext, s: SignIn, lookback: timedelta, interactive_only: bool,
                       ignore_phones: bool) -> SignIn | None:
    """The previous located sign-in that says where the person was: sign-ins from virtual desktops and from phones
    on mobile data are passed over (the one before them counts), so that such a sign-in right before an
    attacker's does not hide the jump."""
    prev = rc.history.previous_geo_success(s.user_id, s.created, s.created - lookback, s.id, interactive_only)

    def no_position(r: SignIn) -> bool:
        return rc.on_virtual_host(r) or (ignore_phones and rc.phone_on_own_network(r))

    if prev is None or not no_position(prev):
        return prev
    rows = rc.history.query(s.created - lookback, s.created, user_id=s.user_id, success=True, interactive_only=interactive_only)
    for r in reversed(rows):
        if r.id != s.id and r.lat is not None and r.lon is not None and not no_position(r):
            return r
    return None


def impossible_travel(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("impossible_travel")
    min_km = float(cfg.get("min_distance_km", 500))
    max_kmh = float(cfg.get("max_speed_kmh", 900))
    lookback = timedelta(hours=float(cfg.get("lookback_hours", 24)))
    same_device_ok = bool(cfg.get("ignore_same_device", True))
    same_country_ok = bool(cfg.get("ignore_same_country", True))
    interactive_only = not bool(cfg.get("include_non_interactive", False))
    ignore_phones = bool(cfg.get("ignore_phone_networks", True))
    out = []
    for s in sorted(rc.new, key=lambda x: x.created):
        rc.check_time()
        if not (s.success and s.user_id and s.lat is not None) or (interactive_only and not s.interactive):
            continue
        if not s.city or rc.trusted(s):  # country-level geolocation only, or corporate/VPN egress
            continue
        if rc.on_virtual_host(s):  # a virtual desktop in a data centre: its place is not the person's
            continue
        # A phone on mobile data is located at its carrier's gateway: not an end of a journey. (A sign-in through a
        # VPN or hosting network stays one - 30-day replay: ignoring those would have dropped both High alerts.)
        if ignore_phones and rc.phone_on_own_network(s):
            continue
        prev = _previous_position(rc, s, lookback, interactive_only, ignore_phones)
        if not prev or prev.ip == s.ip or prev.ip in rc.ignore_ips or not prev.city or rc.trusted(prev):
            continue
        if same_device_ok and s.device_id and s.device_id == prev.device_id:
            continue
        if same_country_ok and s.country and s.country == prev.country:
            continue
        km = haversine_km(prev.lat, prev.lon, s.lat, s.lon)
        hours = max((s.created - prev.created).total_seconds() / 3600, 1 / 60)
        speed = km / hours
        if km < min_km or speed < max_kmh:
            continue
        a = rc.assessor.assess(s, 45, f"{km:,.0f} km from the previous sign-in in {hours * 60:,.0f} min")
        pair = "-".join(sorted({prev.country or "?", s.country or "?"}))
        out.append(_scored(
            a, key=f"travel|{s.user_id}|{_day(s.created)}|{pair}", rule_id="impossible_travel",
            title=f"Impossible travel: {s.who}" + (f" ({a.label})" if a.label else ""),
            summary=(f"{s.who} signed in from {prev.location} and {km:,.0f} km away from {s.location} "
                     f"{hours * 60:,.0f} minutes later (~{speed:,.0f} km/h). Assessment: {a.top_reasons()}."),
            occurred_at=s.created,
            fields={"User": s.who, "From": f"{prev.location} ({prev.ip})", "To": f"{s.location} ({s.ip})",
                    "Distance": f"{km:,.0f} km", "Time between": f"{hours * 60:,.0f} min",
                    "Implied speed": f"{speed:,.0f} km/h"},
            evidence=_evidence([prev, s]),
            recommendation="Check with the user whether they use a VPN / travelled. If not, revoke sessions and "
                           "reset the password.",
            links=_user_links(s),
        ))
    return out


def _new_country_verdict(rc: RuleContext, s: SignIn) -> tuple[int, str] | None:
    """What new_country makes of a sign-in, by its settings: (base points, why) for a success from a country new to
    the account - or one not on the allowed list -, None for what it passes over (a background sign-in unless
    ``include_non_interactive``, an office network, a machine whose place is not the person's, too few sign-ins known
    of the account, a country it knows). Whether the rule is switched on is not asked here. The background rule asks
    the same before it leaves a country to new_country (_handed_over): the two cannot disagree about what it reports."""
    cfg = rc.cfg("new_country")
    interactive_only = not bool(cfg.get("include_non_interactive", False))
    if not (s.success and s.user_id and s.country) or (interactive_only and not s.interactive):
        return None
    if rc.trusted(s) or rc.on_virtual_host(s):
        return None
    allowed = {c.strip().upper() for c in cfg.get("allowed_countries", []) if c}
    if allowed and s.country not in allowed:
        return 55, f"{s.country} is not on the list of allowed countries"
    baseline = rc.countries(s.user_id, s.created, interactive_only)
    if sum(baseline.values()) < int(cfg.get("min_baseline_signins", 5)) or s.country in baseline:
        return None
    return 35, f"First sign-in from {s.country} (usually {', '.join(c for c, _ in baseline.most_common(5))})"


def new_country(rc: RuleContext) -> list[Finding]:
    out, seen = [], set()
    for s in sorted(rc.new, key=lambda x: x.created):
        rc.check_time()
        if (s.user_id, s.country) in seen:
            continue
        verdict = _new_country_verdict(rc, s)
        if verdict is None:
            continue
        base, why = verdict
        seen.add((s.user_id, s.country))
        extra = []
        other = rc.assessor.vpn_switch(s)
        if other:
            extra.append(Factor(-15, f"Same device also active from {other.country} within 60 min (VPN/proxy switch)"))
        a = rc.assessor.assess(s, base, why, extra)
        out.append(_scored(
            a, key=f"country|{s.user_id}|{s.country}", rule_id="new_country",
            title=f"Sign-in from new country ({s.country}): {s.who}" + (f" - {a.label}" if a.label else ""),
            summary=f"Successful sign-in for {s.who} from {s.location} ({s.ip}) to {s.app}. {why}. "
                    f"Assessment: {a.top_reasons()}.",
            occurred_at=s.created,
            fields={"User": s.who, "Country": s.country, "IP address": s.ip, "Application": s.app,
                    "Classification": a.label or "-"},
            evidence=_evidence([s] + ([other] if other else [])),
            recommendation="Confirm the user is travelling or using a VPN. If not, revoke sessions and reset the password.",
            links=_user_links(s),
        ))
    return out


OWN_DEVICE = "Known device of the user"
APP_SERVER_NETWORKS = ("cloud", "hosting")  # where applications run that act for the people who use them
OWN_NETWORKS = ("User's usual network", "Habitual network of the user")


def _device_elsewhere(rc: RuleContext, s: SignIn, first: datetime, last: datetime) -> tuple[SignIn, datetime] | None:
    """The same device active in another country at a time it cannot have been in both: at or after its first
    sign-in here, or so shortly before that no journey covers the distance. (Its activity there, and when.)"""
    max_kmh = float(rc.cfg("impossible_travel").get("max_speed_kmh", 900))
    # (only that device's runs are read: its key in the record is its id - not each run of the account's, every time)
    runs = rc.history.activity(first - timedelta(hours=24), last + timedelta(hours=1), s.user_id, device=s.device_id or None)
    for o, begin, end in ((o, b, e) for o, b, e, _n in runs):
        if o.device_id != s.device_id or not o.country or o.country == s.country or rc.on_virtual_host(o, begin):
            continue  # (a device-code sign-in carries the approving device's id at the address of another machine)
        if end >= first:
            return o, end
        hours = max((first - end).total_seconds() / 3600, 1 / 60)
        if None in (o.lat, o.lon, s.lat, s.lon):
            if hours < 1:
                return o, end
        elif haversine_km(o.lat, o.lon, s.lat, s.lon) / hours > max_kmh:
            return o, end
    return None


def _background_assessment(rc: RuleContext, s: SignIn, why: str, span: tuple[datetime, datetime] | None = None) -> Assessment:
    """Background activity abroad stays at least Low - except on a device the person has long used AND a network
    they use anyway (their phone or laptop, wherever the address is counted to), and except when that device is
    nowhere else at the same time: it travelled with its owner. Both are logged only. The same device in two
    countries at once stays an alert - a device is in one place; its sign-in token need not be."""
    a = rc.assessor.assess(s, 25, why)
    net = rc.assessor.network(s)
    if net and net[1] in APP_SERVER_NETWORKS and s.app_id and s.asn and s.app_owner_tenant not in netintel.MICROSOFT_TENANTS:
        minimum = int(rc.cfg("new_country_background").get("app_server_min_accounts", 3))
        # (the 30 days before the sign-in - read late, days after it, as well)
        served = rc.history.app_network_users(s.app_id, s.asn, s.created - timedelta(days=30))
        if 0 < minimum <= served:
            # the application runs there and fetches its tokens from there, for everybody who uses it
            a.factors.append(Factor(min(0, 20 - a.score), f"{s.app or 'The application'} signs in for {served} accounts "
                                    f"from this network: the application's own server, not a device of the person - "
                                    f"logged only"))
            a.score = min(a.score, 20)
            return a
    texts = [f.text for f in a.factors]
    own = any(t.startswith(OWN_DEVICE) for t in texts) and any(t.startswith(OWN_NETWORKS) for t in texts)
    if own:
        a.factors.append(Factor(0, "The person's own device on a network they use anyway: logged only"))
        return a
    if span and s.device_id and a.score <= 25 and any(t.startswith(OWN_DEVICE) for t in texts):
        other = _device_elsewhere(rc, s, *span)
        if other is None:
            a.factors.append(Factor(min(0, 20 - a.score), "The person's own device, and it is nowhere else at the same "
                                    "time: it travelled with its owner - logged only"))
            a.score = min(a.score, 20)
            return a
        a.factors.append(Factor(0, f"The same device was active in {other[0].location} at {timefmt.stamp(other[1])}: a "
                                   "device is in one place - its sign-in token may be in use elsewhere (or a VPN, or "
                                   "the carrier's address is counted to another country)"))
    a.score = max(25, a.score)
    return a


def _handed_over(rc: RuleContext, user_id: str, country: str, since: datetime, until: datetime,
                 background: Iterable[SignIn] = ()) -> bool:
    """Activity in a country is new_country's to report, not the background rule's, when the person signed in by hand
    from there between ``since`` and ``until`` - about when the activity was seen - and new_country raises its alert
    for that sign-in (_new_country_verdict): one alert, not two. ``background``: the background sign-ins in question,
    which new_country judges itself when it includes background sign-ins. So it is when a sign-in by hand there was on
    an office network: the person is there. Not when new_country passes the sign-in over (too few sign-ins by hand
    known of the account) or is switched off - nobody would report the country then."""
    rows = [x for x in rc.keep(rc.history.query(since, until, user_id=user_id, success=True, interactive_only=True))
            if x.country == country and not rc.on_virtual_host(x)]
    if any(rc.trusted(x) for x in rows):
        return True
    if not rc.rule_on("new_country"):
        return False
    if rc.cfg("new_country").get("include_non_interactive", False):
        rows += list(background)
    # the first decides: after it the country is one the account knows (new_country raises one alert per country)
    first = min(rows, key=lambda x: x.created, default=None)
    return first is not None and _new_country_verdict(rc, first) is not None


def new_country_background(rc: RuleContext) -> list[Finding]:
    """Background activity (no sign-in by hand) from a country the account was not seen in: a phone or laptop
    travelling - or a sign-in token of the account in use somewhere else. new_country only sees sign-ins by hand
    (unless it is set to include background sign-ins)."""
    from . import presence

    cfg = rc.cfg("new_country_background")
    min_baseline = int(cfg.get("min_baseline_signins", 5))
    groups: dict[tuple[str, str], list[SignIn]] = defaultdict(list)
    for s in rc.new:
        if s.success and not s.interactive and s.user_id and s.country and not rc.trusted(s) and not rc.on_virtual_host(s) \
                and presence.device_class(s) != presence.SERVICE:
            groups[(s.user_id, s.country)].append(s)
    out = []
    # account -> (the first sign-in it was worked out for, its countries before, where its runs were - worked out only
    # when the country is not among the first -, the hour before and the 30 days before that)
    known: dict[str, list] = {}
    for (user_id, country), items in groups.items():
        rc.check_time()
        first = min(items, key=lambda x: x.created)
        # What the account did before the first of these sign-ins - also when they are read late. Countries that
        # begin within the hour share it; read late, Friday's country is judged with the days up to Friday, not with
        # what was known before Tuesday's.
        if user_id not in known or abs(first.created - known[user_id][0]) > timedelta(hours=1):
            before, since = first.created - timedelta(hours=1), first.created - timedelta(days=30)
            known[user_id] = [first.created, rc.countries(user_id, before, False), None, before, since]
        _first, baseline, active_in, before, since = known[user_id]
        if sum(baseline.values()) < min_baseline or country in baseline:
            continue
        if active_in is None:  # (the activity record: only for a country the sign-ins do not know - seldom)
            runs = rc.runs(user_id) if since >= rc.now - timedelta(days=31) else rc.history.activity(since, before, user_id)
            active_in = known[user_id][2] = {x.country for x, b, e, _n in runs  # (the runs overlapping the 30 days before)
                                             if b <= before and e >= since and x.country and not rc.on_virtual_host(x, b)}
        if country in active_in:
            continue
        # signed in by hand from there as well about then - by the time a scan saw this on time, not days later in
        # what a backlog brings along -, and new_country reports that: its alert
        if _handed_over(rc, user_id, country, _first - timedelta(hours=1),  # (what lies before is in the baseline)
                        min(rc.now, first.created + SCAN_LAG), items):
            continue
        usual = ", ".join(c for c, _ in baseline.most_common(5))
        why = f"First activity from {country} (usually {usual}), in the background only"
        span = (first.created, max(x.created for x in items))
        s, a = _best([(x, _background_assessment(rc, x, why, span)) for x in items])
        devices = sorted({x.device_name or " ".join(p for p in (x.os, x.browser) if p) or "unidentified device" for x in items})
        out.append(_scored(
            a, key=f"country-bg|{user_id}|{country}", rule_id="new_country_background",
            title=f"Background activity from new country ({country}): {s.who}" + (f" - {a.label}" if a.label else ""),
            summary=(f"{len(items)} background sign-in(s) of {s.who} from {s.location} on {linkify.cut_list(devices, 80)}, "
                     f"without a sign-in by hand there. {why}. Assessment: {a.top_reasons()}."),
            occurred_at=first.created,
            fields={"User": s.who, "Country": country, "Usual countries": usual, "Device": linkify.cut_list(devices, 120),
                    "IP address": s.ip, "Classification": a.label or "-"},
            evidence=_evidence(sorted(items, key=lambda x: x.created)[:25]),
            recommendation=("Most often a phone or laptop travelling with its owner. Check that the device is one of the "
                            "person's own (registered long ago, their usual model); if it is not, or the person is not "
                            "travelling, revoke the sessions and reset the password."),
            links=_user_links(s),
        ))
    out.extend(_back_at_home(rc, {f.key for f in out}))
    return out


def _back_at_home(rc: RuleContext, already: set[str]) -> list[Finding]:
    """A device that was judged to have travelled (logged only) is watched: when it signs in from a country the
    account is usually in while its activity abroad is too recent - or goes on - for any journey, it is in two
    places after all. The finding about that country is raised then, under the same key."""
    from . import presence

    watch = timedelta(hours=float(rc.cfg("new_country_background").get("watch_hours", 48)))
    out, raised = [], set(already)
    # a device's sign-ins in one country are judged by the first of them since it was elsewhere: what a scan reads
    # late can hold its last hours abroad and its sign-ins at home after them
    where: dict[tuple[str, str], str] = {}
    for s in sorted(rc.new, key=lambda x: x.created):
        rc.check_time()
        if not (s.success and not s.interactive and s.user_id and s.device_id and s.country) \
                or presence.device_class(s) == presence.SERVICE or rc.on_virtual_host(s):
            continue
        if where.get((s.user_id, s.device_id)) == s.country:
            continue
        where[(s.user_id, s.device_id)] = s.country
        other = _device_elsewhere(rc, s, s.created, s.created)
        if other is None:
            continue
        o, when = other
        key = f"country-bg|{s.user_id}|{o.country}"
        began = rc.first_in_country(s.user_id, o.country)
        home = rc.first_in_country(s.user_id, s.country)
        if key in raised or began is None or s.created - began > watch or home is None or home >= began:
            continue  # only a country that is new for the account, left for one it was in before (the watch counts
            #           from its first activity there to this sign-in - not to when it is read, days later perhaps)
        if not rc.assessor.known_device(o) or _handed_over(rc, s.user_id, o.country, began,
                                                           min(rc.now, s.created + SCAN_LAG)):
            continue  # not a device that was judged to have travelled / signed in by hand there by the time a scan saw
            #           this on time, and new_country reports that (its alert)
        usual = ", ".join(c for c, _ in rc.countries(s.user_id, began, False).most_common(5))
        why = f"First activity from {o.country} (usually {usual}), in the background only"
        a = rc.assessor.assess(o, 25, why)
        a.factors.append(Factor(0, f"The same device is at home again ({s.location}, {timefmt.stamp(s.created)}) while it "
                                   f"was active in {o.location} at {timefmt.stamp(when)}: a device is in one place - "
                                   "its sign-in token may be in use elsewhere (or a VPN, or a carrier's address)"))
        a.score = max(25, a.score)
        raised.add(key)
        out.append(_scored(
            a, key=key, rule_id="new_country_background",
            title=f"Background activity from new country ({o.country}): {o.who}" + (f" - {a.label}" if a.label else ""),
            summary=(f"{o.who}: {o.device_name or 'a device'} was active in {o.location} and is at home again sooner than "
                     f"any journey allows. {why}. Assessment: {a.top_reasons()}."),
            occurred_at=began,
            fields={"User": o.who, "Country": o.country, "Usual countries": usual,
                    "Device": o.device_name or "unidentified device", "IP address": o.ip, "Classification": a.label or "-"},
            evidence=_evidence([o, s]),
            recommendation=("Ask the person where the device is. If it never left: revoke the sessions and reset the "
                            "password - a sign-in token of the account is in use somewhere else."),
            links=_user_links(o),
        ))
    return out


def legacy_auth(rc: RuleContext) -> list[Finding]:
    allowed = UserMatcher(rc.cfg("legacy_auth").get("allowed_users", []))
    groups: dict[tuple, list[SignIn]] = defaultdict(list)
    for s in rc.new:
        if not s.success or s.client_app.lower() not in LEGACY_CLIENT_APPS or s.upn in allowed:
            continue
        pin = rc.pin_for(s.upn)
        if pin is not None and (s.ip in pin[1] or rc.rule_on("pinned_accounts")):
            continue  # expected from its pinned IP; from anywhere else the pinned_accounts rule reports it
        groups[(s.user_id or s.who, s.client_app, _day(s.created))].append(s)
    out = []
    for (user, client, day), items in groups.items():
        s, a = _best([(x, rc.assessor.assess(x, 45, f"Legacy protocol {client} (cannot enforce MFA)", floor=35,
                                             floor_reason="a protocol without MFA stays worth knowing wherever it is used"))
                      for x in items])
        out.append(_scored(
            a, key=f"legacy|{user}|{client}|{day}", rule_id="legacy_auth",
            title=f"Legacy authentication ({client}): {s.who}",
            summary=(f"{len(items)} successful sign-in(s) for {s.who} using {client}, which cannot enforce MFA, "
                     f"from {', '.join(sorted({x.ip for x in items}))}."),
            occurred_at=min(x.created for x in items),
            fields={"User": s.who, "Client app": client, "Applications": ", ".join(sorted({x.app for x in items}))},
            evidence=_evidence(items),
            recommendation="Block legacy authentication with Conditional Access and move the client to modern auth "
                           "(or pin the account to its IP in pinned_accounts if it is an expected device).",
            links=_user_links(s),
        ))
    return out


def pinned_accounts(rc: RuleContext) -> list[Finding]:
    """Service accounts (scanners, printers, ...) that may only sign in from specific IPs."""
    groups: dict[tuple, list[SignIn]] = defaultdict(list)
    allowed_by_user: dict[str, list[str]] = {}
    for s in rc.new:
        if not s.success:
            continue
        pin = rc.pin_for(s.upn)
        if pin is None or s.ip in pin[1]:
            continue
        allowed_by_user[s.upn] = pin[0]
        groups[(s.user_id or s.who, s.ip, _day(s.created))].append(s)
    out = []
    for (user, ip, day), items in groups.items():
        first = items[0]
        allowed = ", ".join(allowed_by_user[first.upn]) or "(none)"
        clients = ", ".join(sorted({s.client_app or "-" for s in items}))
        out.append(Finding(
            key=f"pinned|{user}|{ip}|{day}", rule_id="pinned_accounts", severity=Severity.HIGH, score=85,
            title=f"Pinned account used from unexpected IP: {first.who}",
            summary=(f"{first.who} signed in {len(items)} time(s) from {ip} ({first.location}) via {clients} "
                     f"to {', '.join(sorted({s.app for s in items}))}. It is only allowed from {allowed}."),
            occurred_at=min(s.created for s in items),
            fields={"Account": first.who, "Unexpected IP": f"{ip} ({first.location})", "Allowed IPs": allowed,
                    "Client app": clients},
            evidence=_evidence(items),
            recommendation=("If this is not a known new location of the device, the account's credentials are "
                            "being used elsewhere: reset the password, revoke sessions and check what was sent."),
            links=_user_links(first) + [("Look up IP (AbuseIPDB)", f"https://www.abuseipdb.com/check/{ip}")],
        ))
    return out


APPROVER_WINDOW = timedelta(minutes=30)  # the approving device in use elsewhere this close to a device-code sign-in
# The code was asked for somewhere else than where it was approved: what device-code phishing is (and also somebody
# signing a remote machine in) - with nothing else in its favour such a sign-in is High (base 55 + this + an unknown
# network), for an account without any role as well
APPROVED_ELSEWHERE_POINTS = 15


def _approver_elsewhere(rc: RuleContext, s: SignIn) -> SignIn | None:
    """A device-code sign-in names the device that APPROVED the code, and the address of the machine that asked for
    it. The approving device's own sign-ins or activity around that time from another network or country than that
    address: it was somewhere else - then its identity says nothing about the machine that asked. (One of them.)"""
    if not s.device_id:
        return None
    start, end = s.created - APPROVER_WINDOW, s.created + APPROVER_WINDOW
    seen = rc.history.query(start, end, user_id=s.user_id, device_id=s.device_id, success=True)
    seen += [o for o, _b, _e, _n in rc.history.activity(start, end, s.user_id) if o.device_id == s.device_id]
    for o in sorted(seen, key=lambda o: abs((o.created - s.created).total_seconds())):
        if o.auth_protocol.lower() == "devicecode" or o.transfer_method.lower() == "devicecodeflow":
            continue  # (another approval of the same device carries another machine's address)
        if (o.asn and s.asn and o.asn != s.asn) or (o.country and s.country and o.country != s.country):
            return o
    return None


def _as_asked(s: SignIn) -> SignIn:
    """The sign-in without what the approval brought - the approving device's identity and how the person signed in
    there (MFA, methods): what is known of the machine that asked."""
    return replace(s, device_id="", device_name="", trust_type="", compliant=False, managed=False,
                   incoming_token="" if s.prt else s.incoming_token, auth_methods=[], password_ok=False,
                   auth_requirement="", mfa_device_id="", mfa_device_os="")


def device_code(rc: RuleContext) -> list[Finding]:
    allowed = UserMatcher(rc.cfg("device_code").get("allowed_users", []))
    groups: dict[tuple, list[SignIn]] = defaultdict(list)
    for s in rc.new:
        # Only the authentication itself; token refreshes of a device-code session carry
        # originalTransferMethod=deviceCodeFlow too (e.g. Teams Rooms) and would be pure noise.
        protocol = s.auth_protocol.lower()
        if protocol == "ropc" and s.client_app.lower() in LEGACY_CLIENT_APPS:
            continue  # legacy auth is logged as ROPC; covered by legacy_auth / pinned_accounts
        if protocol in ("devicecode", "ropc") and s.success and s.upn not in allowed:
            groups[(s.user_id or s.who, protocol, _day(s.created))].append(s)
    out = []
    for (user, protocol, day), items in groups.items():
        what = "Device code" if protocol == "devicecode" else "ROPC (password-only)"
        # The flow is the finding: it is counted once, in the base (ROPC cannot ask for MFA at all, hence more).
        base, why, covers = ((55, "Device code sign-in (the code can be handed to someone else: token phishing)", ("flow",))
                             if protocol == "devicecode" else
                             (65, "ROPC sign-in: the password alone, MFA cannot be asked for in this flow",
                              ("flow", "password_only")))

        def office(x: SignIn) -> tuple[int, str] | None:
            # A password-only flow on an admin account that needs no MFA: whoever has the password has the role. Being
            # in the office takes little off that - the flow is there for scripts, and the password sits in one.
            acct = rc.accounts.get(x.user_id) if rc.accounts else None
            if protocol == "ropc" and acct and acct.mfa_excluded and acct.privileged_tier:
                return -10, "counts for little here: an admin account without MFA whose password sits in a script"
            return None

        def assess(x: SignIn) -> Assessment:
            floor_reason = ("with a phished code the sign-in is always completed in the victim's own browser, on their "
                            "own device and network - that cannot clear it" if protocol == "devicecode"
                            else "a sign-in with the password alone stays worth knowing")
            approver = _approver_elsewhere(rc, x) if protocol == "devicecode" else None
            if approver is None:
                return rc.assessor.assess(x, base, why, floor=30, covers=covers, office=office(x), floor_reason=floor_reason)
            net = (rc.trusted_label(approver) if rc.trusted(approver)
                   else rc.assessor.asn_label(approver.asn) if approver.asn else "")
            where = approver.location + (f" ({net})" if net else "")
            said = Factor(APPROVED_ELSEWHERE_POINTS,
                          f"Approved on {x.device_name or 'a registered device'}, in use from {where} at the same time: "
                          f"the code was asked for from somewhere else - the approving device and how the person signed "
                          f"in there (device, management, sign-in token, MFA) are not counted for the machine that asked")
            return rc.assessor.assess(_as_asked(x), base, why, [said], floor=30, covers=covers + ("device_identity",),
                                      office=office(x), floor_reason=floor_reason)

        s, a = _best([(x, assess(x)) for x in items])
        out.append(_scored(
            a, key=f"devicecode|{user}|{day}" if protocol == "devicecode" else f"ropc|{user}|{day}",
            rule_id="device_code",
            title=f"{what} sign-in: {s.who}",
            summary=(f"{s.who} completed {len(items)} {what.lower()} sign-in(s) to "
                     f"{', '.join(sorted({x.app for x in items}))} from {', '.join(sorted({x.location for x in items}))}. "
                     + ("Device code phishing is a common way to steal tokens." if protocol == "devicecode"
                        else "ROPC bypasses MFA and is used by password-spray tools.")),
            occurred_at=min(x.created for x in items),
            fields={"User": s.who, "IP addresses": ", ".join(sorted({x.ip for x in items}))},
            evidence=_evidence(items),
            recommendation=("Confirm the user started this sign-in themselves (e.g. az login --use-device-code). "
                            "Consider blocking device code flow with Conditional Access authentication flows."
                            if protocol == "devicecode" else
                            "Find the application using ROPC and move it to a modern flow; block it otherwise."),
            links=_user_links(s),
        ))
    return out


def _session_anchor(rc: RuleContext, s: SignIn) -> str:
    """What ties one side of a session to the account, in words ('' when nothing does) - what a replayed cookie
    cannot bring along: a device of the account's own, a company-managed device, a token bound to the device, an
    address of the account's own (_own_address). Not the browser string, not the network: both can be copied."""
    if rc.assessor.known_device(s) or s.corp_device:
        return f"its device {s.device_name or s.device_id[:8]}"
    if s.token_protection == "bound":
        return "a device-bound token"
    return _own_address(rc, s)


def session_theft(rc: RuleContext) -> list[Finding]:
    """The same sign-in session (ESTS cookie / token) used from another country on another device."""
    cfg = rc.cfg("session_theft")
    lookback = timedelta(hours=float(cfg.get("lookback_hours", 24)))
    max_kmh = float(rc.cfg("impossible_travel").get("max_speed_kmh", 900))
    # Per session and day keep the closest-in-time cross-country/cross-device pair: it decides "simultaneous" vs
    # "travel". A session can live for weeks: each day it is used from two places is a finding of that day.
    pairs: dict[tuple[str, str], tuple[float, SignIn, SignIn]] = {}
    # Microsoft back-end services (e.g. 'Olympus') use the session on the user's behalf: never a second device.
    # Nor are the tokens a device-code sign-in gave the machine that asked for it - that sign-in continuing,
    # judged by the device_code rule (the approving device's session often carries them).
    new = [s for s in rc.new if s.success and s.session_id and s.user_id and s.country and not rc.trusted(s)
           and not s.ms_backend and not rc.device_code_flow(s)]
    # A session's sign-ins are read once for all its new ones (a backlog of days brings thousands of one session),
    # and looked at closely only when the session was used from more than one country at all.
    span: dict[str, tuple[datetime, datetime]] = {}
    for s in new:
        lo, hi = span.get(s.session_id, (s.created, s.created))
        span[s.session_id] = (min(lo, s.created), max(hi, s.created))
    used: dict[str, list[SignIn]] = {}

    def elsewhere(s: SignIn) -> list[SignIn]:
        """The session's other uses that can be a second side for ``s`` (any time: the caller keeps to its hours)."""
        if s.session_id not in used:
            lo, hi = span[s.session_id]
            rows = [o for o in rc.session_signins(s.session_id, lo - lookback, hi + timedelta(minutes=5)) if o.country]
            if len({o.country for o in rows}) > 1:
                rows = [o for o in rows if not rc.trusted(o) and not o.ms_backend and not rc.device_code_flow(o)]
            else:
                rows = []
            used[s.session_id] = rows
        return used[s.session_id]

    for s in new:
        start, end = s.created - lookback, s.created + timedelta(minutes=5)
        # (one device: the same device id on both sides. Two sides without one are not "the same device" - a cookie
        # stolen from an unmanaged computer is replayed on another unmanaged one)
        others = [o for o in elsewhere(s)
                  if o.country != s.country and start <= o.created <= end and o.id != s.id
                  and not (o.device_id and o.device_id == s.device_id)]
        if not others:
            continue
        o = min(others, key=lambda x: abs((x.created - s.created).total_seconds()))
        gap = abs((o.created - s.created).total_seconds())
        # the day of the pair is the day of its first sign-in: the same pair seen from either side has one day
        key = (s.session_id, _day(min(s.created, o.created)))
        if key not in pairs or gap < pairs[key][0]:
            pairs[key] = (gap, s, o)
    out = []
    for (_session, day), (_gap, s, o) in pairs.items():
        # Judge the odd one out: the side without device identity (a replayed cookie/token has none) - of two sides
        # without one, the side nothing ties to the account (_session_anchor).
        suspect, peer = (o, s) if (s.device_id and not o.device_id) else (s, o)
        anchor = _session_anchor(rc, suspect)
        if not s.device_id and not o.device_id and anchor and not _session_anchor(rc, peer):
            suspect, peer = peer, suspect
            anchor = ""
        peer_dev = peer.device_name or ("a registered device" if peer.device_id else "no device identity")
        extra = [Factor(0, f"Same session also used from {peer.location} ({peer.ip}, {peer_dev})")]
        if suspect.token_protection == "bound":
            extra.append(Factor(-25, "Session token is device-bound (token protection): it cannot be replayed on "
                                     "another device"))
        minutes = abs((s.created - o.created).total_seconds()) / 60
        platform_a, platform_b = os_family(suspect.os), os_family(peer.os)
        same_platform = bool(platform_a) and platform_a == platform_b
        # One device on two network paths (an iPhone app without device info through a VPN, roaming, a split tunnel)
        # is only what the same platform says when something ties this side to the account: the platform is read from
        # the browser string, and a stolen cookie is replayed with the victim's own.
        one_device = same_platform and bool(anchor)
        if one_device:
            extra.append(Factor(-25, f"Same platform on both sides ({platform_a}) and this side is the account's own "
                                     f"({anchor}): likely one device on two network paths"))
            if minutes <= 10:
                extra.append(Factor(-20, f"Requests interleaved within {minutes:,.0f} min (VPN / split tunnel / roaming)"))
        elif same_platform:
            extra.append(Factor(0, f"Same platform on both sides ({platform_a}) - not counted: a stolen cookie is "
                                   "replayed with the person's own browser string, and nothing ties this side to the "
                                   "account (no device of its own, no address it used before)"))
        elif platform_a and platform_b:
            extra.append(Factor(10, f"Different platforms ({platform_a} vs {platform_b})"))
        if s.lat is not None and o.lat is not None:
            km = haversine_km(s.lat, s.lon, o.lat, o.lon)
            speed = km / max(minutes / 60, 1 / 60)
            journey = f"Travel between both places is plausible ({km:,.0f} km in {minutes / 60:,.1f} h)"
            if speed > max_kmh:
                if not one_device:
                    extra.append(Factor(15, f"Used {km:,.0f} km apart within {minutes:,.0f} min (simultaneous use)"))
            elif anchor:
                # no "two places at once": remaining risk comes from network/device (a VPS replay still scores high)
                extra.append(Factor(-30, journey))
            elif suspect.device_id or (suspect.asn and suspect.asn in rc.assessor.asns(suspect)):
                # a device id of its own, or a network the account uses: something, but no address or device of its own
                extra.append(Factor(-15, journey + " - but nothing ties this side to the account's own devices or "
                                                   "addresses"))
            else:
                extra.append(Factor(0, journey + " - not counted: this side has no device identity and comes from a "
                                                 "network the account never used; a stolen cookie needs no journey"))
        devices = "on different devices" if s.device_id or o.device_id else "neither side with a device identity"
        a = rc.assessor.assess(suspect, 45, f"Session reused from a different country, {devices}", extra)
        out.append(_scored(
            a, key=f"session|{s.user_id}|{s.session_id}|{day}", rule_id="session_theft",
            title=f"Possible session token theft: {s.who}",
            summary=(f"Session of {s.who} was used from {o.location} ({o.ip}) and {s.location} ({s.ip}), "
                     f"{minutes:,.0f} min apart, {devices}. Typical of stolen session cookies / tokens "
                     f"(AiTM phishing, infostealer). Assessment: {a.top_reasons()}."),
            occurred_at=min(s.created, o.created),
            fields={"User": s.who, "Session ID": s.session_id, "First": f"{o.location} ({o.ip})",
                    "Second": f"{s.location} ({s.ip})", "Judged side": f"{suspect.location} ({suspect.ip})"},
            evidence=_evidence([o, s]),
            recommendation="Revoke the user's sessions (Revoke-MgUserSignInSession), reset the password and check "
                           "mailbox rules, MFA methods and registered devices for persistence.",
            links=_user_links(s),
        ))
    return out


def password_proven(s: SignIn) -> bool:
    """The password was right although the sign-in did not complete. Either the result says so (the list of results
    that only come after the password), or the entry's own steps do: a "Password" step that succeeded - whatever the
    result is called (a device was required, an app was not allowed, a registration was asked for ...). Entra has
    hundreds of results and adds more; the steps are what it checked."""
    if s.error_code in PASSWORD_ACCEPTED_CODES:
        return not (s.auth_methods and not s.password_ok)  # steps are listed and the password is not among them
    return s.password_ok and s.error_code not in (0, MFA_DENIED_CODE) and s.error_code not in FAILED_PASSWORD_CODES


def password_not_completed(rc: RuleContext) -> list[Finding]:
    """Password accepted but MFA/Conditional Access stopped the sign-in, in an unfamiliar context."""
    cfg = rc.cfg("password_not_completed")
    settle = timedelta(minutes=float(cfg.get("settle_minutes", 15)))
    window = timedelta(hours=float(cfg.get("window_hours", 3)))
    # Re-evaluate a settled window every run (dedup by key): the user may still finish MFA a bit later. What was read
    # late (after a weekend off) is older than the window: from the oldest such sign-in on.
    start = rc.window_start(window, reach=timedelta(0), interactive_only=True)
    candidates = rc.keep(rc.history.query(start, rc.now - settle, success=False, interactive_only=True))
    groups: dict[tuple, list[tuple[SignIn, Assessment]]] = defaultdict(list)
    for s in candidates:
        rc.check_time()
        if not s.user_id or rc.trusted(s) or not password_proven(s):
            continue
        if rc.history.query(s.created - timedelta(minutes=5), s.created + timedelta(minutes=30),
                            user_id=s.user_id, ip=s.ip, success=True, limit=1):
            continue  # the user completed the sign-in from the same place: ordinary MFA prompt
        familiar_net = s.asn in rc.profile(s.user_id).asns(s.created) if s.asn else False
        # countries of ALL the user's successful sign-ins (the phone's background sign-ins on holiday count)
        familiar_cc = s.country in (set(rc.countries(s.user_id, s.created, True))
                                    | rc.profile_countries(s.user_id, s.created))
        if familiar_net and familiar_cc:
            continue
        extra = []
        # successful sign-ins of the user from the same IP - also AFTER the attempt (the phone keeps using the holiday
        # Wi-Fi): that IP is the user's location. An attacker would need successes from there, which other rules flag.
        known_ips = rc.profile(s.user_id).values("ip", rc.now)
        if s.ip and (s.ip in known_ips or _ip_net(s.ip) in {_ip_net(i) for i in known_ips}):
            extra.append(Factor(-30, "The user's own devices sign in successfully from this IP "
                                     "(the user's location, e.g. holiday Wi-Fi)"))
        if s.error_code == 53003:
            extra.append(Factor(10, "Blocked by Conditional Access after the password was accepted"))
        if s.untrusted_networks:
            extra.append(Factor(15, "Matched named location: " + ", ".join(s.untrusted_networks)))
        if not familiar_cc:
            extra.append(Factor(10, f"Country {s.country or '?'} not seen for this user"))
        a = rc.assessor.assess(s, 35, f"Correct password, sign-in stopped ({s.error_code}: {s.failure_reason[:60]})", extra)
        groups[(s.user_id, _day(s.created))].append((s, a))
    out = []
    for (user, day), items in groups.items():
        s, a = _best(items)
        signins = [x for x, _ in items]
        out.append(_scored(
            a, key=f"pwok|{user}|{day}", rule_id="password_not_completed",
            title=f"Correct password used, sign-in not completed: {s.who}",
            summary=(f"{len(signins)} sign-in attempt(s) for {s.who} from {', '.join(sorted({x.location for x in signins}))} "
                     f"passed the password check but were stopped by MFA / Conditional Access and never completed. "
                     f"Someone else may know the password. Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in signins),
            fields={"User": s.who, "IP addresses": ", ".join(sorted({x.ip for x in signins})),
                    "Errors": ", ".join(sorted({str(x.error_code) for x in signins}))},
            evidence=_evidence(signins),
            recommendation="Ask the user whether they tried to sign in. If not, reset the password (it is known to "
                           "someone else) and review recent MFA prompts.",
            links=_user_links(s),
        ))
    return out


def attack_tooling(rc: RuleContext) -> list[Finding]:
    """Interactive sign-ins sent by HTTP libraries / attack tools instead of a browser or Office app."""
    minimum = int(rc.cfg("attack_tooling").get("min_failures", 3))
    successes: dict[tuple, list[SignIn]] = defaultdict(list)
    failures: dict[tuple, list[SignIn]] = defaultdict(list)
    for s in rc.new:
        if not s.interactive or s.client_app.lower() in LEGACY_CLIENT_APPS:
            continue  # SaaS integrations refresh tokens with library agents; legacy auth shows up as BAV2ROPC
        agent = rc.assessor.suspicious_agent(s)
        if not agent:
            continue
        if s.success:
            successes[(s.user_id or s.who, _day(s.created))].append(s)
        elif s.ip:
            failures[(s.ip, _day(s.created))].append(s)
    out = []
    for (user, day), items in successes.items():
        s, a = _best([(x, rc.assessor.assess(x, 40, "Successful interactive sign-in by a script/tool")) for x in items])
        out.append(_scored(
            a, key=f"tool-ok|{user}|{day}", rule_id="attack_tooling",
            title=f"Sign-in by attack tool / script succeeded: {s.who}",
            summary=(f"{len(items)} interactive sign-in(s) for {s.who} succeeded with user agent "
                     f"'{s.user_agent[:80]}' from {s.location} ({s.ip}). Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in items),
            fields={"User": s.who, "User agent": s.user_agent[:200]},
            evidence=_evidence(items),
            recommendation="Unless this is a known automation account, treat as compromised: revoke sessions and "
                           "reset the password.",
            links=_user_links(s),
        ))
    for (ip, day), items in failures.items():
        if len(items) < minimum:
            continue
        users = {x.user_id or x.upn for x in items}
        s = items[0]
        a = rc.assessor.assess(s, 30, "Failed sign-ins sent by a script/tool",
                               [Factor(min(25, 5 * len(users)), f"{len(items)} attempts on {len(users)} account(s)")])
        out.append(_scored(
            a, key=f"tool-fail|{ip}|{day}", rule_id="attack_tooling",
            title=f"Attack tool sign-in attempts from {ip} ({len(users)} account(s))",
            summary=(f"{len(items)} failed interactive sign-ins from {ip} ({s.location}) with tool user agents "
                     f"({', '.join(sorted({rc.assessor.suspicious_agent(x) or '?' for x in items}))}) against "
                     f"{len(users)} account(s). Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in items),
            fields={"IP address": ip, "Accounts": linkify.cut_list(sorted({x.who for x in items}), 300)},
            evidence=_evidence(items),
            recommendation="Block the IP, make sure the targeted accounts use MFA and look for successful sign-ins "
                           "from the same IP.",
            links=[("Entra: sign-in logs", SIGNIN_LOGS_URL), ("Look up IP (AbuseIPDB)", f"https://www.abuseipdb.com/check/{ip}")],
        ))
    return out


def new_shared_ip(rc: RuleContext) -> list[Finding]:
    """A brand-new IP from which several accounts sign in (AiTM phishing proxy, mass compromise)."""
    cfg = rc.cfg("new_shared_ip")
    min_accounts = int(cfg.get("min_accounts", 2))
    new_for = timedelta(hours=float(cfg.get("new_ip_hours", 24)))
    by_ip: dict[str, list[SignIn]] = defaultdict(list)
    for s in rc.new:
        if s.success and s.interactive and s.ip and not rc.trusted(s):
            by_ip[s.ip].append(s)
    # An address is new for the sign-ins made within new_for of its first one - judged as of then, also when they are
    # read late (after a weekend off) and the address is older by now. A re-run of the rules keeps to addresses that
    # are new now (RuleContext.window_start).
    since = rc.window_start(new_for, reach=new_for)
    out = []
    for ip, items in by_ip.items():
        first_seen = rc.history.ip_first_seen(ip)
        until = rc.now if first_seen is None else min(rc.now, first_seen + new_for)
        items = [x for x in items if x.created <= until]
        if not items or (first_seen and first_seen < since):
            continue  # established IP (office, home router, ...) when these sign-ins were made
        rows = rc.keep(rc.history.query(until - new_for, until, ip=ip, success=True, interactive_only=True))
        users = {x.user_id for x in rows if x.user_id}
        if len(users) < min_accounts:
            continue
        s, a = _best([(x, rc.assessor.assess(x, 40, "New IP address shared by several accounts",
                                             [Factor(min(20, 5 * len(users)), f"{len(users)} accounts within "
                                                     f"{int(new_for.total_seconds() // 3600)} h")]))
                      for x in items])
        out.append(_scored(
            a, key=f"sharedip|{ip}|{_day(s.created)}", rule_id="new_shared_ip",
            title=f"New IP used by {len(users)} accounts: {ip}",
            summary=(f"{len(users)} accounts signed in from {ip} ({s.location}), an IP never seen before. "
                     f"Phishing proxies (AiTM) show up like this. Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in rows),
            fields={"IP address": ip, "Accounts": linkify.cut_list(sorted({x.who for x in rows}), 300)},
            subjects=sorted({x.upn.lower() for x in rows if x.upn and "@" in x.upn}),
            evidence=_evidence(rows),
            recommendation="If the users are not together (event, hotel, new office link), check each account for "
                           "session theft: revoke sessions and reset passwords.",
            links=[("Entra: sign-in logs", SIGNIN_LOGS_URL), ("Look up IP (AbuseIPDB)", f"https://www.abuseipdb.com/check/{ip}")],
        ))
    return out


def device_enrolment(rc: RuleContext) -> list[Finding]:
    """Corporate device enrolments, proven by the device they produced (worked out before the rules run)."""
    return list(rc.enrolments)


REGISTERED_DEVICE_WINDOW = timedelta(minutes=30)


def _registered_device(rc: RuleContext, s: SignIn) -> SignIn | None:
    """The device a registration sign-in produced: the first sign-in afterwards, in the same operation or session,
    of a device the account had never used. None when the device has not signed in (yet)."""
    before = rc.history.user_devices(s.user_id, s.created)
    for o in sorted(rc.history.query(s.created, s.created + REGISTERED_DEVICE_WINDOW, user_id=s.user_id, success=True),
                    key=lambda x: x.created):
        if o.device_id and o.device_id not in before and (
                (s.correlation_id and o.correlation_id == s.correlation_id)
                or (s.session_id and o.session_id == s.session_id)):
            return o
    return None


def registration_outcomes(rc: RuleContext) -> dict[str, "registrations.Match"]:
    """What is known of each sign-in to the registration service this run judges, to be kept for a re-run of the rules
    (plugin.reevaluate: it asks no audit log, and the background sign-ins are gone after a few hours): what the audit
    log said it was - or, where it named no device, the new device seen signing in right after it (_registered_device),
    as the alert names it. A sign-in nothing is known of is not listed."""
    out: dict[str, registrations.Match] = {}
    for s in rc.new:
        if not registrations.is_candidate(s):
            continue
        said = rc.registrations.get(s.id)
        if said is None or (said.kind == registrations.REGISTERED and not said.device_id):
            device = _registered_device(rc, s)
            if device is not None:
                said = registrations.Match(registrations.REGISTERED, (said.device if said else "") or device.device_name
                                           or device.device_id, device.device_id, said.proof if said else "")
        if said is not None:
            out[s.id] = said
    return out


def _registrations_of_day(rc: RuleContext, user_id: str, day: str, around: datetime) -> list[SignIn]:
    """The account's sign-ins to the registration service on that day (``_day``): those this run judges and those runs
    before it judged."""
    rows = rc.history.query(around - timedelta(days=1), around + timedelta(days=1), user_id=user_id, success=True,
                            interactive_only=True)
    return [x for x in rc.keep(rows) if registrations.is_candidate(x) and _day(x.created) == day]


def _registered_devices(rc: RuleContext, s: SignIn, items: list[SignIn], day: str) -> tuple[dict[str, str], str] | None:
    """What a day's registrations of an account registered, as its alert names it: (fields, words for the summary).
    None: a re-run of the rules that does not know what one of them was (rc.settled_registrations) - the alert stays as
    the scan left it.

    The alert's device - its id ties a "device removed" to the alert, its programme ("Enrolment") marks it as the
    organisation's own (chains.py) - is the one the best sign-in ``s`` registered, by the audit log or by the new device
    signing in right after it, else the one another of ``items`` registered. When none of them is known to have
    registered one, it is the device the latest registration of that day that a run before this one judged registered:
    a later registration whose device nobody knows does not make the alert forget it. Every device known of that day
    is named."""
    mine = {x.id: x for x in items}
    day_ones = {x.id: x for x in _registrations_of_day(rc, s.user_id, day, s.created)}
    day_ones.update(mine)
    if rc.settled_registrations is not None and not set(day_ones) <= rc.settled_registrations:
        return None
    device = _registered_device(rc, s)
    named, device_id = (device.device_name or device.device_id, device.device_id) if device else ("", "")
    # what the audit log says was registered (it always names the device; the sign-in log only shows it when the new
    # device signs in within the same scan)
    said = next((rc.registrations[x.id] for x in sorted(items, key=lambda x: x.id != s.id)
                 if x.id in rc.registrations and rc.registrations[x.id].kind == registrations.REGISTERED), None)
    if said is not None:
        named, device_id = said.device, said.device_id or device_id
    own = named
    known = [m for x in sorted(day_ones.values(), key=lambda x: x.created) for m in [rc.registrations.get(x.id)]
             if m is not None and m.kind == registrations.REGISTERED and m.device]
    if not named and known:
        said = known[-1]
        named, device_id = said.device, said.device_id
    names = list(dict.fromkeys(n for n in [named] + [m.device for m in known] if n))
    others = [n for n in names if n != own]
    words = ((f" - registered {own}" if own else "")
             + (f", which signed in {Assessor._span(device.created - s.created)} later" if device and own else "")
             + (f" (that day also {linkify.cut_list(others, 150)})" if own and others
                else f" - which device is not known; that day the account also registered {linkify.cut_list(others, 150)}"
                if others else ""))
    return ({**({"Device": linkify.cut_list(names, 200)} if names else {}),
             **({linkify.DEVICE_ID_FIELD: device_id} if device_id else {}),
             **({"Enrolment": said.proof} if said is not None and said.proof else {})}, words)


def sensitive_app(rc: RuleContext) -> list[Finding]:
    """First use of admin / recon tooling, and device registrations, in a risky context."""
    groups: dict[tuple, list[tuple[SignIn, Assessment]]] = defaultdict(list)
    for s in rc.new:
        if not (s.success and s.interactive and s.user_id):
            continue
        if s.app_id in netintel.SENSITIVE_APPS:
            if rc.history.user_used_app(s.user_id, s.app_id, s.created):
                continue
            what = netintel.SENSITIVE_APPS[s.app_id]
            a = rc.assessor.assess(s, 30, f"First use of {what} by this user (admin / recon tool)")
        elif s.resource_id == netintel.DEVICE_REGISTRATION_RESOURCE:
            said = rc.registrations.get(s.id)
            if said is not None and said.kind == registrations.HELLO:
                continue  # a Windows Hello key on a device that exists: no device was registered (see mfa_change)
            what = "Device registration"
            # a device the directory knows as the organisation's own (registered for Autopilot, enrolled through
            # Apple's programme, managed) is a company device being set up: nothing an attacker could bring
            own = [Factor(-35, f"The registered device is the organisation's own ({said.proof}): managed, and "
                               "enrolled through its own programme")] if said is not None and said.proof else None
            # (the device that is being registered has no identity yet: that it has none says nothing)
            a = rc.assessor.assess(s, 35, "Registered/joined a device to Entra ID (persistence after phishing)",
                                   own, covers=("device_identity",))
        else:
            continue
        groups[(s.user_id, what, _day(s.created))].append((s, a))
    out = []
    for (user, what, day), items in groups.items():
        s, a = _best(items)
        devices, words = {}, ""
        if s.resource_id == netintel.DEVICE_REGISTRATION_RESOURCE:
            named = _registered_devices(rc, s, [x for x, _ in items], day)
            if named is None:
                continue
            devices, words = named
        out.append(_scored(
            a, key=f"sensitive|{user}|{what}|{day}", rule_id="sensitive_app",
            title=f"{what}: {s.who}" + (f" ({a.label})" if a.label else ""),
            summary=f"{s.who}: {what.lower()} from {s.location} ({s.ip}){words}. Assessment: {a.top_reasons()}.",
            occurred_at=min(x.created for x, _ in items),
            fields={"User": s.who, "Application": s.app, "Resource": s.resource, **devices},
            evidence=_evidence([x for x, _ in items]),
            recommendation="Confirm with the user. Attackers use these tools for reconnaissance and register devices "
                           "to keep access after a phishing attack.",
            links=_user_links(s),
        ))
    return out


def mfa_exempt_watch(rc: RuleContext) -> list[Finding]:
    """Accounts excluded from MFA: the password alone gives access, so they must stick to their learned pattern."""
    if not rc.accounts:
        return []
    cfg = rc.cfg("mfa_exempt_watch")
    min_failures = int(cfg.get("min_failures", 3))
    window = timedelta(hours=float(cfg.get("window_hours", 24)))
    deviations: dict[tuple, list[tuple[SignIn, Assessment]]] = defaultdict(list)
    pw_ok: dict[tuple, list[tuple[SignIn, Assessment]]] = defaultdict(list)
    attacked: dict[str, list[datetime]] = defaultdict(list)  # account -> when the wrong passwords judged now were made
    h = rc.history
    for s in rc.new:
        acct = rc.accounts.get(s.user_id)
        if not acct or not acct.mfa_excluded:
            continue
        before = s.created
        known_asn = h.user_asns(s.user_id, before)
        if s.success:
            if s.user_id in rc.learning:
                continue  # pattern still being learned (seeding): deviations would be guesses
            extra = _pattern_deviations(rc, s, before)
            if not extra:
                continue  # behaves exactly like in the last 30 days
            a = rc.assessor.assess(s, 35, "Successful password-only sign-in to an account excluded from MFA", extra)
            deviations[(s.user_id, _day(s.created))].append((s, a))
        elif s.error_code in PAST_PASSWORD_CODES and not rc.trusted(s) and (not s.asn or s.asn not in known_asn):
            a = rc.assessor.assess(s, 60, f"Correct password for an MFA-excluded account, then stopped "
                                          f"({s.error_code}: {s.failure_reason[:50]})")
            pw_ok[(s.user_id, _day(s.created))].append((s, a))
        elif s.error_code in FAILED_PASSWORD_CODES:
            attacked[s.user_id].append(s.created)
    out = []
    for (user, day), items in deviations.items():
        s, a = _best(items)
        signins = [x for x, _ in items]
        out.append(_scored(
            a, key=f"nomfa|{user}|{day}", rule_id="mfa_exempt_watch",
            title=f"MFA-excluded account used outside its pattern: {s.who}",
            summary=(f"{s.who} can sign in with a password only and just did so in a way it never did in the last 30 days: "
                     f"{'; '.join(f.text for f in _deviation_marker(a))}. "
                     f"Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in signins),
            fields={"Account": s.who, "IP addresses": ", ".join(sorted({x.ip for x in signins})),
                    "Applications": ", ".join(sorted({x.app for x in signins})),
                    "Client apps": ", ".join(sorted({x.client_app or '-' for x in signins}))},
            evidence=_evidence(signins),
            recommendation=("If this was not a planned change of the device/integration using this account, treat the "
                            "password as compromised: reset it, revoke sessions and review what the account accessed. "
                            "Better: replace the MFA exclusion by a managed identity, certificate or app-specific restriction."),
            links=_user_links(s),
        ))
    for (user, day), items in pw_ok.items():
        s, a = _best(items)
        out.append(_scored(
            a, key=f"nomfa-pwok|{user}|{day}", rule_id="mfa_exempt_watch",
            title=f"Correct password for MFA-excluded account from unfamiliar network: {s.who}",
            summary=(f"Someone used the correct password of {s.who} from {s.location} ({s.ip}); only "
                     f"Conditional Access stopped it. Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x, _ in items), fields={"Account": s.who},
            evidence=_evidence([x for x, _ in items]),
            recommendation="The password is known to someone else: reset it immediately and check recent sign-ins.",
            links=_user_links(s),
        ))
    # Wrong passwords read late (after days off) are counted with the window before them, as on time - each episode
    # by itself: a few attempts on each of several days are not added up (_judged_windows)
    since = rc.window_start(window, reach=window)

    def unfamiliar(rows: list[SignIn], user_id: str, begin: datetime, end: datetime) -> list[SignIn]:
        """The wrong passwords from begin to end from networks the account had not used before."""
        known = h.user_asns(user_id, begin)
        return [x for x in rows if begin <= x.created <= end and not rc.trusted(x)
                and (not x.asn or x.asn not in known)]

    episodes = []
    for user_id, judged in attacked.items():
        rows = rc.keep(h.query(since, rc.now, user_id=user_id, codes=FAILED_PASSWORD_CODES))
        # (a network known at the start is known in every window: what can count at all)
        rows = unfamiliar(rows, user_id, since, rc.now)
        episodes += [(user_id, rows, span) for span in _judged_windows(
            rc, window, since, judged, lambda begin, end: unfamiliar(rows, user_id, begin, end), min_failures, pool=rows)]
    found = []
    for user_id, rows, span in episodes:
        foreign = unfamiliar(rows, user_id, *span)
        first = foreign[0]
        ips = {x.ip for x in foreign}
        a = rc.assessor.assess(first, 40, "Password attack on an account that has no MFA",
                               [Factor(min(25, 3 * len(foreign)), f"{len(foreign)} failed passwords from {len(ips)} "
                                                                  f"unfamiliar IP(s) in {int(window.total_seconds() // 3600)} h")])
        found.append((_scored(
            a, key=f"nomfa-attack|{user_id}|{_day(span[1])}", rule_id="mfa_exempt_watch",  # (the day of the attempts)
            title=f"Password attack on MFA-excluded account: {first.who}",
            summary=(f"{len(foreign)} failed password attempts against {first.who}, which can sign in without MFA, "
                     f"from {linkify.cut_list(sorted({x.location for x in foreign}), 150)}. One correct guess would be "
                     f"enough."),
            occurred_at=min(x.created for x in foreign), fields={"Account": first.who, "Distinct IPs": str(len(ips))},
            evidence=_evidence(foreign),
            recommendation="Make sure the password is long and unique; restrict the account to its known networks "
                           "with Conditional Access (named location) or remove the MFA exclusion.",
            links=_user_links(first),
        ), len(foreign), _episode(first.created, foreign[-1].created,
                                  f"{len(foreign)} failed passwords from {len(ips)} unfamiliar IP(s)")))
    out += _one_per_key(found)  # (several episodes of one day: one alert, the worst standing for them)
    return out


DEVIATION_PREFIXES = ("New IP", "New network", "New application", "New protocol", "New country", "No successful sign-in")


def _deviation_marker(a: Assessment) -> list[Factor]:
    return [f for f in a.factors if f.text.startswith(DEVIATION_PREFIXES)]


def _pattern_deviations(rc: RuleContext, s: SignIn, before: datetime) -> list[Factor]:
    """How a sign-in differs from the account's own 30-day pattern (empty list = matches the pattern)."""
    h = rc.history
    ips = h.user_profile(s.user_id, "ip", before)
    if not ips and not h.user_profile(s.user_id, "asn", before):
        return [Factor(20, "No successful sign-in in the last 30 days (dormant account or new use)")]
    out = []
    pin = rc.pin_for(s.upn)
    if s.ip and s.ip not in ips and not (pin and s.ip in pin[1]):
        if s.asn and str(s.asn) in h.user_profile(s.user_id, "asn", before):
            out.append(Factor(5, f"New IP {s.ip} in a network this account already uses"))
        else:
            out.append(Factor(20, f"New IP {s.ip} in a new network for this account ({rc.assessor.asn_label(s.asn)})"))
    if s.app and s.app not in h.user_profile(s.user_id, "app", before):
        out.append(Factor(10, f"New application for this account: {s.app}"))
    proto = (s.client_app or "").lower()
    if proto and proto not in h.user_profile(s.user_id, "proto", before):
        out.append(Factor(15, f"New protocol/client for this account: {s.client_app}"))
    if s.country and s.country not in rc.profile_countries(s.user_id, before):
        out.append(Factor(20, f"New country for this account: {s.country}"))
    return out


DISABLED_CODE = 50057  # "the user account is disabled"


def account_state(rc: RuleContext) -> list[Finding]:
    """Disabled accounts must not sign in; break-glass accounts should never be used (or even tried)."""
    out = []
    tried: dict[tuple, list[SignIn]] = defaultdict(list)
    used: dict[str, tuple[bool, list[SignIn]]] = {}
    refused: dict[str, list[datetime]] = defaultdict(list)  # disabled accounts with a refused sign-in in this run: when
    for s in rc.new:
        acct = rc.accounts.get(s.user_id) if rc.accounts else None
        breakglass = rc.assessor.is_breakglass(acct, s.upn)
        if not s.success:
            if breakglass and s.error_code:
                tried[(s.user_id or s.who, _day(s.created))].append(s)
            elif s.error_code == DISABLED_CODE and s.user_id:
                refused[s.user_id].append(s.created)
            continue
        # (the scan made sure first that an account the copy calls disabled still is: plugin._recheck_disabled)
        disabled = bool(rc.accounts and rc.accounts.disabled_at(acct, s.created))
        if not (disabled or breakglass):
            continue
        # break-glass: one reminder per week (a lingering session refreshes daily), disabled: per day
        key = (f"acctstate|bg|{s.user_id}|{_iso_week(s.created)}" if breakglass
               else f"acctstate|dis|{s.user_id}|{_day(s.created)}")
        used.setdefault(key, (breakglass, []))[1].append(s)
    for key, (breakglass, items) in used.items():
        rc.check_time()
        # an emergency account is never in normal use: the office, its managed device and strong MFA take nothing off
        # that - they are where and how an emergency account is meant to be used, and how a stolen one is used as well
        s, a = _best([(x, rc.assessor.assess(x, 80 if breakglass else 60,
                                             "Emergency access account signed in" if breakglass
                                             else "Successful sign-in after the account was disabled (token/session still valid?)",
                                             floor=70 if breakglass else 0,
                                             floor_reason="an emergency access account signing in is always worth a look"))
                      for x in items])
        background = all(not x.interactive for x in items)
        what = "Break-glass account used" if breakglass else "Disabled account signed in"
        out.append(_scored(
            a, key=key, rule_id="account_state",
            title=f"{what}: {s.who}",
            summary=(f"{s.who}: {len(items)} successful sign-in(s) from "
                     f"{linkify.cut_list(sorted({x.location for x in items}), 100)} "
                     f"to {linkify.cut_list(sorted({x.app for x in items}), 80)}"
                     + (" in the background (a session/refresh token of this account is alive on some device)"
                        if background else "") + ". "
                     + ("Emergency accounts should only be used in a documented emergency."
                        if breakglass else "The account is disabled; revoke its sessions and refresh tokens.")),
            occurred_at=min(x.created for x in items), fields={"Account": s.who}, evidence=_evidence(items),
            recommendation=(("Revoke the account's sessions and remove it from the device it is signed in on; a "
                             "break-glass account must not keep a session. " if background else "")
                            + "Confirm the emergency with the owner and rotate the break-glass credentials afterwards."
                            if breakglass else "Revoke sessions (Revoke-MgUserSignInSession) and check what was accessed."),
            links=_user_links(s),
        ))
    # A disabled account that something keeps signing in to: one refused attempt is a leaver's phone, a steady
    # stream is a script, a device or a stranger still holding a sign-in of the account. Nothing gets in while the
    # account stays disabled - but that sign-in works again the moment the account is re-enabled.
    cfg = rc.cfg("account_state")
    window = timedelta(hours=float(cfg.get("disabled_attempts_window_hours", 3)))
    minimum = int(cfg.get("disabled_attempts_min", 10))
    # (attempts read late - after days off - are counted with the window before them, as on time, each run of them
    # by itself; a few on each of several evenings are not added up into a stream: _judged_windows)
    since = rc.window_start(window, reach=window)
    episodes = []
    for user in sorted(refused):
        rc.check_time()
        attempts = rc.keep(rc.history.query(since, rc.now, user_id=user, codes=(DISABLED_CODE,)))
        episodes += [(user, span, [x for x in attempts if span[0] <= x.created <= span[1]]) for span in _judged_windows(
            rc, window, since, refused[user], lambda begin, end: [x for x in attempts if begin <= x.created <= end],
            minimum, pool=attempts)]
    found = []
    for user, span, items in episodes:
        s, a = _best([(x, rc.assessor.assess(x, 30, f"{len(items)} sign-in attempts on a disabled account in "
                                                    f"{int(window.total_seconds() // 3600)} h", floor=25)) for x in items])
        agents = sorted({x.user_agent[:40] for x in items if x.user_agent})
        by_code = any(x.transfer_method.lower() == "devicecodeflow" for x in items)
        hands = sum(1 for x in items if x.interactive)
        found.append((_scored(
            a, key=f"acctstate|dis-tried|{user}|{_iso_week(span[1])}", rule_id="account_state",  # (week they came in)
            title=f"Disabled account keeps being tried: {s.who}",
            summary=(f"{len(items)} sign-in attempts on the disabled account {s.who} within "
                     f"{int(window.total_seconds() // 3600)} h, all refused, from "
                     f"{linkify.cut_list(sorted({x.location for x in items}), 100)} "
                     f"to {linkify.cut_list(sorted({x.app for x in items}), 80)}. "
                     + ("They come in the background at a steady pace: a script or device still holds a sign-in of this account"
                        if not hands else f"{hands} of them by hand")
                     + (" (one that was once approved with a device code)" if by_code else "") + "."),
            occurred_at=min(x.created for x in items),
            fields={"Account": s.who, "Attempts": str(len(items)), "IP addresses": ", ".join(sorted({x.ip for x in items})[:6]),
                    "Client": ", ".join(agents[:3]) or "-", "Application": ", ".join(sorted({x.app for x in items})[:4])},
            evidence=_evidence(items),
            recommendation=("Find out what is still signing in as this account (the client and address are in the evidence) "
                            "and whether it belongs to the former owner. Nothing gets in while the account is disabled, "
                            "but revoke its sessions (Revoke-MgUserSignInSession) before the account is ever re-enabled."),
            links=_user_links(s),
        ), len(items), _episode(items[0].created, items[-1].created, f"{len(items)} attempts")))
    out += _one_per_key(found)  # (several runs of one week: one alert, the worst standing for them)
    for (user, day), items in tried.items():
        s, a = _best([(x, rc.assessor.assess(x, 40, "Failed sign-in on a break-glass account (nobody should be trying it)"))
                      for x in items])
        out.append(_scored(
            a, key=f"acctstate|bg-fail|{user}|{day}", rule_id="account_state",
            title=f"Sign-in attempts on break-glass account: {s.who}",
            summary=(f"{len(items)} failed sign-in(s) on emergency account {s.who} from "
                     f"{linkify.cut_list(sorted({x.location for x in items}), 120)} "
                     f"({', '.join(sorted({str(x.error_code) for x in items}))})."),
            occurred_at=min(x.created for x in items), fields={"Account": s.who}, evidence=_evidence(items),
            recommendation="Find out who tried to use the emergency account. If nobody in IT did, someone is targeting "
                           "your highest-privileged accounts: check the source IPs and the account's MFA/YubiKey state.",
            links=_user_links(s),
        ))
    return out


def _under_attack(rc: RuleContext, user_id: str, days: int = 7, minimum: int = 5) -> int:
    """Failed passwords of the last days from networks the account does not use (0 = not targeted)."""
    start = rc.now - timedelta(days=days)
    familiar = rc.history.user_asns(user_id, start)
    fails = [s for s in rc.history.query(start, rc.now, user_id=user_id, codes=FAILED_PASSWORD_CODES)
             if not rc.trusted(s) and (not s.asn or s.asn not in familiar)]
    return len(fails) if len(fails) >= minimum else 0


def mfa_exposure_report(rc: RuleContext) -> list[Finding]:
    """Overview of every account that can sign in without MFA (excluded) or has none registered (anyone with the
    password can register one), with clean-up candidates - weekly reminder and on demand."""
    if not rc.accounts:
        return []
    excluded = rc.accounts.mfa_excluded()
    gaps = sorted((a for a in rc.accounts.accounts.values() if a.mfa_gap), key=lambda a: a.upn.lower())
    if not excluded and not gaps:
        return []
    cfg = rc.cfg("mfa_exposure_report")
    unused_days = int(cfg.get("unused_days", 90))
    password_days = int(cfg.get("password_max_days", 365))
    rows, flagged = [], Counter()
    attacked = 0
    for acct in excluded + gaps:
        flags = []
        hits = _under_attack(rc, acct.user_id)
        if hits:
            flags.append(f"UNDER PASSWORD ATTACK ({hits} attempts in 7 d)")
            attacked += 1
        last = acct.age_days(acct.last_signin, rc.now)
        if not acct.enabled:
            flags.append("disabled: remove from exclusion")
        elif acct.last_signin is None:
            flags.append("never signed in")
        elif last > unused_days:
            flags.append(f"unused > {unused_days} d")
        pwd = acct.age_days(acct.pwd_changed, rc.now)
        if pwd is not None and pwd > password_days:
            flags.append(f"password {pwd // 365}+ y old")
        if acct.person_like:
            flags.append("looks like a person")
        if acct.privileged_tier:
            flags.append("has admin role")
        for f in flags:
            flagged["old password" if f.startswith("password ") else f.split(" (")[0].split(":")[0].lower()] += 1
        protos = sorted(rc.history.user_profile(acct.user_id, "proto", rc.now))
        apps = sorted(rc.history.user_profile(acct.user_id, "app", rc.now))
        ips = rc.history.user_profile(acct.user_id, "ip", rc.now)
        rows.append({
            "Account": acct.upn,
            "Exposure": "excluded from MFA" if acct.mfa_excluded else "NO MFA registered",
            "Flags": ", ".join(flags) or "-",
            "Last sign-in": (parse_time(acct.last_signin).astimezone().strftime("%Y-%m-%d") if acct.last_signin else "never"),
            "Password changed": (parse_time(acct.pwd_changed).astimezone().strftime("%Y-%m-%d") if acct.pwd_changed else "-"),
            "Used in last 30 d": (f"{', '.join(protos) or '-'} | {', '.join(apps[:3])}{' ...' if len(apps) > 3 else ''} "
                                  f"| {len(ips)} IP(s)") if ips else "not used",
            "Excluded via": "; ".join(acct.mfa_excluded) or "-",
            "Enabled": "yes" if acct.enabled else "no",
        })
    rows.sort(key=lambda r: (not r["Flags"].startswith("UNDER"), r["Flags"] == "-", r["Exposure"], r["Account"]))
    candidates = sum(1 for r in rows if r["Flags"] != "-")
    groups = ", ".join(g.get("name", gid) for gid, g in rc.accounts.exclusion_groups.items()) or "direct exclusions"
    score = (35 if candidates else 15) + (20 if attacked else 0)
    year, week, _ = rc.now.astimezone().isocalendar()
    factors = [(35 if candidates else 15, f"{len(excluded)} accounts excluded from MFA, {len(gaps)} without any MFA "
                                          f"method registered, {candidates} clean-up candidate(s)")]
    if attacked:
        factors.append((20, f"{attacked} of them are under a password attack right now"))
    return [Finding(
        key=f"mfaexposure|{year}-W{week:02d}", rule_id="mfa_exposure_report", severity=severity_for(score), score=score,
        factors=factors,
        title=(f"MFA exposure report: {len(excluded)} excluded from MFA, {len(gaps)} without MFA registered, "
               f"{candidates} to review" + (f", {attacked} UNDER ATTACK" if attacked else "")),
        summary=(f"{len(excluded)} accounts are excluded from MFA ({groups}) and {len(gaps)} enabled accounts have no "
                 f"MFA method registered - whoever knows their password can register their own. Clean-up candidates: "
                 f"{candidates} ({', '.join(f'{n} {k}' for k, n in flagged.most_common())}). RADAR > Reports "
                 f"lists them all (this weekly record keeps the first {MAX_EVIDENCE} rows)."),
        occurred_at=rc.now, signal=REPORT_SIGNAL,  # kept for RADAR > Reports, never a reminder
        fields={"Excluded via": groups, "Excluded from MFA": str(len(excluded)), "No MFA registered": str(len(gaps)),
                "To review": str(candidates), "Under password attack": str(attacked)},
        evidence=rows,
        recommendation=("Under attack without MFA: block sign-in (shared mailboxes, rooms) or set a new long password "
                        "and register MFA now. Disable accounts that never signed in. Remove unused or disabled accounts "
                        "from MFA exclusions, rotate old passwords; restrict technical accounts to their networks with "
                        "Conditional Access. Consider a Conditional Access policy that allows security-info "
                        "registration only from trusted networks / compliant devices."),
        links=[("Entra: Conditional Access", "https://portal.azure.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies")],
    )]


SECURITY_INFO_APPS = {
    "19db86c3-b2b9-44cc-b339-36da233a3be2",  # My Sign-ins (security info, password reset)
    "0000000c-0000-0000-c000-000000000000",  # Microsoft App Access Panel
    "8c59ead7-d703-4a27-9e55-c96a0054c8d2",  # My Profile
}
PROXY_CATEGORIES = ("hosting", "bulletproof")  # where AiTM kits run; "vpn"/"cloud" are scored, not anchors
MICROSOFT_ASN = 8075  # Microsoft's own network: its services and virtual desktops sign people in from there
CLOUD_PEERS = 3       # a big cloud this many colleagues sign in from is where people work (see _proxy_in_cloud)


def _proxy_in_cloud(rc: RuleContext, s: SignIn, net: tuple[str, str]) -> bool:
    """A phishing kit runs in a big cloud (Amazon, Google, Oracle ...) as easily as at a hoster - but people also work
    there (cloud desktops, browser isolation). A fresh MFA in a browser from such a cloud is taken for a proxy only when
    nothing explains it: not Microsoft's own network, no machine of the account's there (machines.py), not a network
    the account uses, and fewer than CLOUD_PEERS colleagues sign in from it. (No device id was asked for already.)"""
    return (net[1] == "cloud" and s.asn != MICROSOFT_ASN and s.client_app.lower() == "browser"
            and not rc.on_virtual_host(s) and s.asn not in rc.assessor.asns(s)
            and rc.assessor.colleagues(s, net) < CLOUD_PEERS)


def _context(rc: RuleContext, s: SignIn) -> tuple[int, Assessment]:
    """How unfamiliar a sign-in is for its user (network, device, client), without base and account factors."""
    a = rc.assessor.assess(s, 0, "")
    acct = rc.accounts.get(s.user_id) if rc.accounts else None
    skip = {f.text for f in Assessor.account_factors(acct, s, breakglass=rc.assessor.is_breakglass(acct, s.upn))}
    factors = [f for f in a.factors[1:] if f.text not in skip]
    return sum(f.points for f in factors), Assessment(score=0, factors=factors, label=a.label)


def _where(rc: RuleContext, s: SignIn) -> str:
    net = (rc.trusted_label(s) if rc.trusted(s) else rc.assessor.asn_label(s.asn) if s.asn else "unknown network")
    dev = s.device_name or ("registered device" if s.device_id else " ".join(p for p in (s.os, s.browser) if p)
                            or "unknown device")
    return f"{s.location} ({s.ip}, {net}, {dev})"


def _collapse_changes(changes: list[AccountChange]) -> list[str]:
    """One line per change of the same kind/actor within 5 min (Entra logs one passkey registration as up to
    three events: 'Passkey', 'Fido2 Authentication Method', 'security info')."""
    lines: list[tuple[AccountChange, list[str]]] = []
    for c in changes:
        last = lines[-1] if lines else None
        if last and last[0].kind == c.kind and last[0].actor == c.actor \
                and c.created - last[0].created <= timedelta(minutes=5):
            if c.detail not in last[1]:
                last[1].append(c.detail)
        else:
            lines.append((c, [c.detail]))
    out = []
    for c, details in lines:
        specific = [d for d in details if d.lower() != "user registered security info"] or details
        out.append(f"{timefmt.stamp(c.created)} {' / '.join(specific)}"
                   + (f" by {c.actor}" if c.by_admin else ""))
    return out


def _clamp(points: int, low: int, high: int) -> int:
    return max(low, min(high, points))


def _change_place(rc: RuleContext, c: AccountChange, reg: SignIn | None) -> str:
    """Where a change was made from, in words: the address the audit entry names - with the sign-in from it - or,
    without a sign-in from that address (or without an address), the account's nearest sign-in, said as such."""
    nearest = f"nearest sign-in: {_where(rc, reg)}" if reg is not None else ""
    if not c.actor_ip:
        return nearest
    if reg is not None and reg.ip == c.actor_ip:
        return _where(rc, reg)
    return f"{c.actor_ip} (by the audit log)" + (f"; {nearest}" if nearest else "")


def mfa_change(rc: RuleContext) -> list[Finding]:
    """MFA method added/reset, TAP issued or password reset - judged by WHERE it was done and WHAT signed in after.

    Covers the attacker who registers his own authenticator after an AiTM phish, and the cloned-voice help-desk
    call (admin resets MFA / issues a TAP, then a "clean" MFA sign-in from a new device). A user adding a passkey
    on his known laptop, or a new phone signing in after he registered it there, stays below the pop-up threshold.
    """
    cfg = rc.cfg("mfa_change")
    lookback = timedelta(hours=float(cfg.get("lookback_hours", 24)))
    groups: dict[str, list[AccountChange]] = defaultdict(list)
    # (what was read late - the change, or a sign-in in the 24 h after one - is judged as well)
    for c in rc.history.changes(rc.window_start(lookback, reach=timedelta(hours=24), changes=True, interactive_only=True),
                                rc.now):
        if (c.guest and not cfg.get("include_guests", False)) or c.upn in rc.ignore_users or c.kind in NOT_ACCOUNT_CHANGES:
            continue
        groups[c.user_id].append(c)
    # An account's changes are judged together for the look-back from the first of them, as when RADAR runs all the
    # time: changes days apart (read together after a weekend) are each judged by themselves.
    runs: list[tuple[str, list[AccountChange]]] = []
    for user_id, items in groups.items():
        for c in items:
            if runs and runs[-1][0] == user_id and c.created - runs[-1][1][0].created <= lookback:
                runs[-1][1].append(c)
            else:
                runs.append((user_id, [c]))
    out = []
    for user_id, changes in runs:
        t0 = changes[0].created
        acct = rc.accounts.get(user_id) if rc.accounts else None
        upn = (acct.upn if acct else "") or changes[0].upn or user_id
        top = max(changes, key=lambda c: c.points)
        factors = [Factor(top.points, f"{top.label}: {top.detail}" + (f" (by {top.actor})" if top.by_admin else ""))]
        kinds = {c.kind for c in changes} - {top.kind}
        if kinds:
            factors.append(Factor(5, "Also: " + ", ".join(sorted(CHANGE_KINDS[k][1] for k in kinds))))

        # 1) where the user made the change himself (an admin's change says nothing about the user's location). Every
        # change of his is judged, and the worst place counts: an attacker's authenticator added from his network hours
        # after the person's own passkey must not hide behind it.
        reg = None
        place = ""  # where the change was made from, as the alert says it (_change_place)
        own = [c for c in changes if not c.by_admin]
        made: list[tuple[int, SignIn, Assessment, AccountChange]] = []
        for c in own:
            rows = rc.keep(rc.history.query(c.created - timedelta(minutes=60), c.created + timedelta(minutes=5),
                                            user_id=user_id, success=True))
            pool = [s for s in rows if s.app_id in SECURITY_INFO_APPS or (c.app_id and s.app_id == c.app_id)] or rows
            # the audit entry names the address the change was made from: a sign-in from there is what made it - not
            # the account's nearest one (its laptop at home refreshing tokens says nothing about a change made
            # elsewhere). None from there (a client on IPv6: Entra names a Microsoft address): the nearest.
            there = [s for s in rows if c.actor_ip and s.ip == c.actor_ip]
            pool = [s for s in pool if s in there] or there or pool
            if pool:
                x = min(pool, key=lambda s: abs((s.created - c.created).total_seconds()))
                pts, ra = _context(rc, x)
                made.append((pts, x, ra, c))
        if made:
            pts, reg, ra, c = max(made, key=lambda m: m[0])
            place = _change_place(rc, c, reg)
            factors.append(Factor(_clamp(pts, -30, 40), f"Change made from {place}"
                                  + (f" ({c.detail}, {timefmt.clock(c.created)})" if len(own) > 1 else "")
                                  + (f": {ra.top_reasons(2)}" if ra.factors else "")))
        elif own:
            factors.append(Factor(0, "The user's sign-in at the time of the change is not in the local history"))
            place = next((_change_place(rc, c, None) for c in own if c.actor_ip), "")

        # 2) what signed in afterwards from a device / network the user had not used before. "Before" ends 12 h
        # ahead of the change: an attacker's own session (phished shortly before he registers his method) must
        # not make his network/browser look familiar.
        cut = t0 - timedelta(hours=float(cfg.get("baseline_gap_hours", rc.assessor.familiar_after.total_seconds() / 3600)))
        known_dev, known_asn = rc.history.user_devices(user_id, cut), rc.history.user_asns(user_id, cut)
        known_cli = rc.history.user_clients(user_id, cut)
        later = [s for s in rc.keep(rc.history.query(t0, min(rc.now, t0 + timedelta(hours=24)), user_id=user_id,
                                                     success=True)) if not rc.trusted(s)]
        fresh, continued = [], False
        for s in later:
            if reg and s.asn == reg.asn and (s.device_id or s.client) == (reg.device_id or reg.client):
                continued = True
                continue  # the device/session the change was made from: already judged above
            new_dev = bool(s.device_id and s.device_id not in known_dev) or bool(
                not s.device_id and s.client and s.client not in known_cli)
            new_net = bool(s.asn) and s.asn not in known_asn
            if new_dev or new_net:
                pts, sa = _context(rc, s)
                fresh.append((pts + (10 if new_dev and new_net else 0), s, new_dev, new_net, sa))
        if fresh:
            pts, s, new_dev, new_net, sa = max(fresh, key=lambda x: x[0])
            what = " and ".join(w for w, flag in (("device", new_dev), ("network", new_net)) if flag)
            factors.append(Factor(_clamp(pts, 0, 40), f"Afterwards: sign-in from a new {what} at "
                                                      f"{timefmt.clock(s.created)}: {_where(rc, s)}"
                                                      + (f" - {sa.top_reasons(2)}" if sa.factors else "")))
        elif continued and reg and _context(rc, reg)[0] > 0:
            factors.append(Factor(0, "Afterwards only the (unfamiliar) device the change was made from"))
        else:
            factors.append(Factor(-15, "No sign-in from a new device or network since the change"))

        if acct and acct.created:
            age = t0 - parse_time(acct.created)  # at the change, not when it is read (RADAR was off for days)
            if age < timedelta(days=float(cfg.get("new_account_days", 7))):
                factors.append(Factor(-20, f"New account ({age.days} day(s) old when the change was made): onboarding"))
        factors.extend(Assessor.account_factors(acct, reg or (later[0] if later else SignIn(id="", created=t0)),
                                                breakglass=rc.assessor.is_breakglass(acct, upn)))
        score = _clamp(sum(f.points for f in factors), 0, 100)
        a = Assessment(score=score, factors=factors, context=acct.context(rc.now) if acct else "")
        admins = sorted({c.actor for c in changes if c.by_admin})
        fields = {"User": upn, "Changes": "; ".join(_collapse_changes(changes))}
        if admins:
            fields["Changed by"] = ", ".join(admins)
        if place:
            fields["Change made from"] = place
        if fresh:
            seen_where: dict[tuple, str] = {}
            for x in sorted(fresh, key=lambda x: x[1].created):
                seen_where.setdefault((x[1].ip, x[1].device_id or x[1].client),
                                      f"{timefmt.stamp(x[1].created)} {_where(rc, x[1])}")
            fields["New devices/networks afterwards"] = "; ".join(list(seen_where.values())[:5])
        out.append(_scored(
            a, key=f"mfachg|{user_id}|{_day(t0)}", rule_id="mfa_change",
            title=f"{top.label} for {upn}" + (", then new device/network" if fresh else ""),
            summary=(f"{top.label} for {upn}" + (f" by {top.actor}" if top.by_admin else "") + ". "
                     + ("Afterwards the account signed in from a device or network it had never used. " if fresh else "")
                     + f"Assessment: {a.top_reasons()}."),
            occurred_at=t0, fields=fields,
            evidence=[c.evidence() for c in reversed(changes)] + _evidence(([reg] if reg else []) + [x[1] for x in fresh]),
            recommendation=("Confirm with the user over a channel you already trust (known phone number, in person - "
                            "not the method that was just registered) that they made this change. If not: delete the "
                            "new method, revoke sessions, reset the password. Help desk: verify callers before resetting "
                            "MFA or issuing a Temporary Access Pass."),
            links=[("Entra: user authentication methods",
                    f"https://portal.azure.com/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/UserAuthMethods/userId/{user_id}"),
                   ("Entra: audit logs", "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/Audit")],
        ))
    return out


def aitm_replay(rc: RuleContext) -> list[Finding]:
    """Adversary-in-the-middle phishing (Evilginx-style kits).

    1. The proxy itself: a FRESH MFA sign-in (the kit cannot reuse the victim's cookies) from a hosting network,
       without device identity, on a network the user has not habitually used.
    2. The replay: the session of a fresh MFA sign-in shows up on another network shortly afterwards. The
       session_theft rule takes every pair in two countries that is not one registered device (also when neither
       side has a device identity); a replay within the same country is caught here.
    """
    cfg = rc.cfg("aitm_replay")
    window = timedelta(minutes=float(cfg.get("window_minutes", 180)))
    out: list[Finding] = []
    proxied: dict[tuple[str, str], list[tuple[SignIn, Assessment]]] = defaultdict(list)
    for s in rc.new:
        if not (s.success and s.interactive and s.user_id and s.fresh_mfa) or s.device_id or rc.trusted(s):
            continue
        net = rc.assessor.network(s)
        if not net or not (net[1] in PROXY_CATEGORIES or _proxy_in_cloud(rc, s, net)):
            continue
        a = rc.assessor.assess(s, 35, f"MFA completed through a {net[1]} network ({net[0]}) without device identity "
                                      f"(AiTM proxy pattern)")
        if any("habitual network" in f.text.lower() and NOT_TIED not in f.text.lower() for f in a.factors):
            # the user's own long-standing VPN/hosting exit, not a fresh phishing server - only where something ties
            # the address to the account (scoring._label alike): a server can be rented with the person's provider
            continue
        proxied[(s.user_id, _day(s.created))].append((s, a))
    for (user_id, day), items in proxied.items():
        s, a = _best(items)
        out.append(_scored(
            a, key=f"aitm|{user_id}|{day}", rule_id="aitm_replay",
            title=f"Possible AiTM phishing: {s.who} completed MFA through a datacenter",
            summary=(f"{s.who} completed MFA from {s.location} ({s.ip}, {rc.assessor.asn_label(s.asn)}) without "
                     f"device identity. Phishing proxies (Evilginx, Tycoon 2FA ...) run in datacenters and complete "
                     f"the victim's MFA themselves to steal the session cookie. Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x, _ in items), fields={"User": s.who, "IP address": s.ip, "App": s.app},
            evidence=_evidence([x for x, _ in items]),
            recommendation="Ask the user whether they just signed in through a link (e-mail, Teams, QR code). If not "
                           "sure: revoke sessions, reset the password, check MFA methods and inbox rules. Long term: "
                           "phishing-resistant MFA (passkeys) and compliant-device Conditional Access stop AiTM.",
            links=_user_links(s),
        ))

    # 2) replay of a fresh-MFA session from another network
    pairs: dict[str, tuple[SignIn, SignIn]] = {}
    for r in rc.new:
        if not (r.success and r.session_id and r.user_id and r.asn) or rc.trusted(r) or r.ms_backend \
                or rc.device_code_flow(r):
            continue  # (a device-code sign-in and its tokens: one event, judged by the device_code rule)
        if r.session_id in pairs:
            continue  # (the session's first pair is the one that is judged)
        anchors = [o for o in rc.session_signins(r.session_id, r.created - window, r.created)
                   if o.id != r.id and o.interactive and o.fresh_mfa and o.asn and o.asn != r.asn
                   and o.ip != r.ip and not rc.trusted(o) and not rc.device_code_flow(o)]
        if not anchors:
            continue
        o = anchors[0]  # the MFA that created the session
        if r.device_id and (r.device_id == o.device_id or rc.assessor.known_device(r)):
            continue  # the user's own registered device on another network
        if o.country and r.country and o.country != r.country:
            continue  # session_theft reports pairs in two countries (the same device on both sides was passed above)
        if r.session_id not in pairs:
            pairs[r.session_id] = (o, r)
    for sid, (o, r) in pairs.items():
        minutes = (r.created - o.created).total_seconds() / 60
        extra = [Factor(0, f"MFA at {timefmt.clock(o.created)} from {_where(rc, o)}")]
        before = o.created
        familiar = rc.history.user_asns(r.user_id, before)
        mine = _own_place(rc, r)  # what ties the side that used the session afterwards to the account ('': nothing)
        untied_said = False       # the line on both networks said that nothing ties that side: not said twice
        if o.asn in familiar and r.asn in familiar:
            # a Wi-Fi / mobile data switch only when the side that used the session afterwards is the account's own: a
            # replay through a proxy rented with the person's own provider has both networks familiar too
            untied_said = not mine
            extra.append(Factor(-30, f"Both networks are the user's usual ones and this side is the account's own "
                                     f"({mine}): e.g. a Wi-Fi / mobile data switch") if mine else
                         Factor(0, "Both networks are ones the user uses - not counted: nothing ties the side that "
                                   "used the session afterwards to the account (no device of its own, no address it "
                                   "used before) - a provider can be rented"))
        net_o = rc.assessor.network(o)
        if net_o and net_o[1] in PROXY_CATEGORIES:
            extra.append(Factor(15, f"The MFA itself came from a {net_o[1]} network ({net_o[0]})"))
        if o.client and r.client and o.client != r.client:
            extra.append(Factor(10, f"Different client than at the MFA ({o.client.replace('|', ', ')} vs "
                                    f"{r.client.replace('|', ', ')})"))
        back = rc.session_signins(sid, r.created, r.created + timedelta(minutes=15))
        returns = [b for b in back if b.id != r.id and b.asn == o.asn]
        # in a replay the side that did the MFA (the proxy, the person) keeps using the session as well: going back
        # and forth is one device on two network paths only when the side that used the session elsewhere is the
        # account's own (a cookie an infostealer took is used by the thief while the person works on at home - that
        # return is the account's own as well), and the return is the account's own or a device's
        if returns and not mine:
            extra.append(Factor(0, "Both networks used alternately - not counted: the side that did the MFA carrying "
                                   "on with the session (the person at home, say) says nothing about who used it on "
                                   "the other network" + ("" if untied_said else
                                                      " - and nothing ties the other side to the account (no device "
                                                      "of its own, no address it used before)")))
        elif any(b.device_id or _own_place(rc, b) for b in returns):
            extra.append(Factor(-15, "Both networks used alternately (one device on two network paths)"))
        elif returns:
            extra.append(Factor(0, "Both networks used alternately - not counted: in a replay the side that did the "
                                   "MFA keeps using the session too, and nothing ties its return to the account"))
        if r.token_protection == "bound":
            extra.append(Factor(-25, "Session token is device-bound (token protection): it cannot be replayed on "
                                     "another device"))
        a = rc.assessor.assess(r, 40, f"Session of a fresh MFA sign-in used from another network {minutes:,.0f} min "
                                      f"later", extra)
        out.append(_scored(
            a, key=f"replay|{r.user_id}|{sid}", rule_id="aitm_replay",
            title=f"Session replayed from another network after MFA: {r.who}",
            summary=(f"{r.who} completed MFA from {o.location} ({o.ip}); {minutes:,.0f} min later the same session was "
                     f"used from {r.location} ({r.ip}, {rc.assessor.asn_label(r.asn)}). An AiTM phishing kit steals the "
                     f"session cookie at the MFA and replays it elsewhere. Assessment: {a.top_reasons()}."),
            occurred_at=o.created,
            fields={"User": r.who, "Session ID": sid, "MFA from": _where(rc, o), "Replayed from": _where(rc, r)},
            evidence=_evidence([o, r] + [b for b in back if b.id != r.id][:10]),
            recommendation="Revoke the user's sessions (Revoke-MgUserSignInSession), reset the password, check MFA "
                           "methods (attackers register their own), inbox rules and recent mail/file access.",
            links=_user_links(r),
        ))
    return out


def unfamiliar_signin(rc: RuleContext) -> list[Finding]:
    """A sign-in by hand, authenticated then and there, from an address and device the account never used - in a
    country the account is known in (a new country is new_country's alert). This is what a phishing proxy on a
    household address in the victim's own country looks like: no other rule has anything to hold on to. A network or
    kind of client the account knows passes nothing over: a residential proxy can be had with the person's own
    provider, and a proxy passes the person's own browser string on - they only weigh in the rating. It is also a
    person with a new private device somewhere new, which is why it is rated by the usual evidence and often stays
    low."""
    cfg = rc.cfg("unfamiliar_signin")
    min_days = timedelta(days=float(cfg.get("min_history_days", 7)))
    h = rc.history
    groups: dict[tuple, list[tuple[SignIn, Assessment]]] = defaultdict(list)
    for s in rc.new:
        if not (s.success and s.interactive and s.user_id) or s.device_id or rc.trusted(s) or rc.on_virtual_host(s):
            continue
        if s.resource_id == netintel.DEVICE_REGISTRATION_RESOURCE:
            continue  # a device being registered: the sensitive_app rule
        if not any(m.lower() != "previously satisfied" for m in s.auth_methods):
            continue  # carried by an earlier session: what session_theft / aitm_replay look at
        first = h.user_first_seen(s.user_id)
        if first is None or s.created - first < min_days:
            continue  # nothing to compare a new account with
        if not _foreign_to_user(rc, s, networks=False):
            continue
        if s.country and s.country not in (set(rc.countries(s.user_id, s.created, True))
                                           | rc.profile_countries(s.user_id, s.created)):
            continue
        # the kind of client counts for little here - what the assessor takes off for it where nothing ties the sign-in
        # to the account (nothing does here, or the rule would not look at it)
        clients = h.user_clients(s.user_id, rc.assessor.familiar_before(s))
        extra = []
        if s.client and s.client in clients:
            extra.append(Factor(UNANCHORED_KNOWN_CLIENT, f"Known kind of client of the user ({s.client.replace('|', ', ')})"
                                                         " - counts for little: a phishing proxy passes the person's "
                                                         "own browser string on"))
        elif s.client and clients:
            extra.append(Factor(5, f"Client never used by this user ({s.client.replace('|', ', ')})"))
        a = rc.assessor.assess(s, 30, "Signed in by hand from an address and device the account never used before",
                               extra, covers=("client",))
        groups[(s.user_id, _day(s.created))].append((s, a))
    out = []
    for (user, day), items in groups.items():
        s, a = _best(items)
        signins = [x for x, _ in items]
        out.append(_scored(
            a, key=f"unfamiliar|{user}|{day}", rule_id="unfamiliar_signin",
            title=f"Sign-in from unfamiliar surroundings: {s.who}" + (f" ({a.label})" if a.label else ""),
            summary=(f"{s.who} signed in from {s.location} ({s.ip}) with "
                     f"{', '.join(m for m in s.auth_methods if m.lower() != 'previously satisfied') or 'a password'} - "
                     f"the account never used that address or device (a provider or browser it knows can be a "
                     f"phishing proxy's as well). Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in signins),
            fields={"User": s.who, "IP address": ", ".join(sorted({x.ip for x in signins})), "Application": s.app,
                    "Client": s.client.replace("|", ", ") or "-"},
            evidence=_evidence(signins),
            recommendation="Ask the person whether that was them (a new private device, a place they do not usually "
                           "work from). If not: a phishing page passed their sign-in on - revoke the sessions, reset "
                           "the password and look at what the session did.",
            links=_user_links(s),
        ))
    return out


def role_activation(rc: RuleContext) -> list[Finding]:
    """An eligible admin role was switched on (PIM). Routine for an admin at their desk - and the first thing done
    with a stolen admin session. So it is judged by where it was made - the address the audit log names, or where the
    account signed in from at that moment: only from outside its surroundings (no office, no device or address of
    its own) is an alert; anything else is recorded quietly, a step that counts only inside a chain that other
    findings already make."""
    cfg = rc.cfg("role_activation")
    lookback = timedelta(hours=float(cfg.get("lookback_hours", 24)))
    before, after = timedelta(minutes=float(cfg.get("minutes_before", 90))), timedelta(minutes=10)
    wait = timedelta(minutes=float(cfg.get("wait_minutes", 60)))
    groups: dict[tuple, list[AccountChange]] = defaultdict(list)
    # (what was read late - the activation, or a sign-in around one - is judged as well)
    for c in rc.history.changes(rc.window_start(lookback, reach=after, changes=True, interactive_only=True), rc.now):
        if c.kind == ROLE_KIND and c.upn not in rc.ignore_users:
            groups[(c.user_id, _day(c.created))].append(c)
    out = []
    for (user_id, day), acts in groups.items():
        upn = acts[0].upn or user_id
        roles = sorted({c.detail for c in acts})
        foreign: list[SignIn] = []
        named: set[str] = set()  # the addresses the audit log names for the activations judged foreign
        judged, waiting = False, ""
        # Each activation is judged by itself: one made at the desk says nothing about another made elsewhere.
        for c in acts:
            rows = rc.keep(rc.history.query(c.created - before, c.created + after, user_id=user_id, success=True))
            rows += [x for x, _b, _e, _n in rc.history.activity(c.created - before, c.created + after, user_id)]
            # The audit entry names the address the activation was made from: that address is judged - by the
            # account's sign-ins from it, or by itself when none is on record - never by what else the account did
            # meanwhile (its laptop refreshing tokens at home says nothing about an activation from elsewhere). For a
            # client on IPv6 Entra names one of Microsoft's own IPv4 addresses: with no sign-in from it and the account
            # on IPv6 at the time, its IPv6 sign-ins are judged instead - and without any address, all of them.
            ip = c.actor_ip
            from_it = [s for s in rows if ip and s.ip == ip]
            gateway = bool(ip) and not from_it and _ip_version(ip) == 4 and any(_ip_version(s.ip) == 6 for s in rows)
            if from_it:
                pool = from_it
            elif ip and ip in rc.ignore_ips:
                judged = True
                continue
            elif ip and rc.now - c.created < wait:
                waiting = ip  # (the sign-in log comes later than the audit log: its sign-in may be on the way)
                continue
            elif ip and not gateway:
                pool = [SignIn(id="", created=c.created, user_id=user_id, upn=upn, ip=ip)]  # the address itself
            else:
                pool = [s for s in rows if _ip_version(s.ip) == 6] if gateway else rows
            if not pool:
                continue
            judged = True
            # its own surroundings: an office, a device or an address of the account's own - not its network alone
            # (an attacker can rent an address with the admin's own provider)
            if any(_own_place(rc, s) for s in pool):
                continue
            foreign += pool
            if ip and not gateway:
                named.add(ip)
        common = dict(occurred_at=min(c.created for c in acts), links=[("User in Entra", user_url(user_id))])
        if foreign:
            def assess(x: SignIn) -> Assessment:
                said = [] if x.id else [Factor(0, f"Made from {x.ip}, by the audit log: no sign-in of the account from "
                                                  "that address is on record, and it is no address of its own")]
                return rc.assessor.assess(x, 45, f"Admin role activated ({', '.join(roles)}) from outside the "
                                                 f"account's surroundings", said)

            s, a = _best([(x, assess(x)) for x in foreign])
            places = ", ".join(sorted({f"{x.location} ({x.ip})" if x.id else x.ip for x in foreign}))
            out.append(_scored(
                a, key=f"roleact-foreign|{user_id}|{day}", rule_id="role_activation",
                title=f"Admin role activated from unfamiliar surroundings: {upn} ({', '.join(roles[:3])})",
                summary=(f"{upn} activated {', '.join(roles)} "
                         + (f"from {places}" if named else f"while the account signed in only from {places}")
                         + " - on no device, office network or address of the account's own (a network it uses does "
                           f"not count by itself). Assessment: {a.top_reasons()}."),
                fields={"User": upn, "Roles": ", ".join(roles), "IP address": ", ".join(sorted({x.ip for x in foreign}))},
                evidence=[c.evidence() for c in acts] + _evidence([x for x in foreign if x.id][:20]), subjects=[upn],
                recommendation="Reach the admin on another channel now. If it was not them: revoke the sessions, "
                               "take the role away and go through the audit log from the activation on.",
                **common))
            continue
        why = ("from the account's own surroundings" if judged
               else f"from {waiting} - its sign-in is not in the log yet" if waiting
               else "no sign-in of the account is on record around it")
        out.append(Finding(
            key=f"roleact|{user_id}|{day}", rule_id="role_activation", severity=Severity.INFO, score=15,
            signal="role_activated", subjects=[upn], factors=[(15, f"Admin role activated, {why}")],
            title=f"Admin role activated: {upn} ({', '.join(roles[:3])})",
            summary=(f"{upn} activated {', '.join(roles)}, {why} (record only: no alert on its own; it comes up when it "
                     f"follows on from a suspicion)."),
            fields={"User": upn, "Roles": ", ".join(roles)}, evidence=[c.evidence() for c in acts], **common))
    return out


@dataclass(frozen=True)
class RuleDef:
    meta: Rule
    evaluate: Callable[[RuleContext], list[Finding]]


def mfa_report(rc: RuleContext) -> list[Finding]:
    """A user reported an MFA prompt as not theirs (Authenticator: "No, it's not me" > report; phone: the reporting
    code). The prompt only comes after the password was accepted, so a true report means someone else has it.

    The audit entry is the trigger; the sign-in that caused the prompt is a row of its own in the sign-in log -
    failed at the MFA step, same account, seconds before the report - and arrives up to 1-2 hours later. Until then
    the alert stands at Medium; with the row it is judged by where that sign-in came from: the account's own
    managed device and usual network (a prompt of their own, reported by mistake) ends low, an unfamiliar network
    or device high. No row after the waiting time: high.
    """
    cfg = rc.cfg("mfa_report")
    lookback = timedelta(hours=float(cfg.get("lookback_hours", 24)))
    wait = timedelta(minutes=float(cfg.get("wait_minutes", 120)))
    out = []
    # (what was read late - the report, or the sign-in that caused it - is judged as well)
    reach = max(timedelta(minutes=10), timedelta(seconds=float(cfg.get("match_seconds_after", 60))))
    for c in rc.history.changes(rc.window_start(lookback, reach=reach, changes=True, interactive_only=True), rc.now):
        if c.kind != REPORT_KIND or c.upn in rc.ignore_users:
            continue
        acct = rc.accounts.get(c.user_id) if rc.accounts else None
        upn = (acct.upn if acct else "") or c.upn or c.user_id
        when = f"{timefmt.stamp(c.created)}"
        near = rc.history.query(c.created - timedelta(minutes=10), c.created + timedelta(minutes=10),
                                user_id=c.user_id, interactive_only=True)
        s = _report_prompt(rc, c)
        fields = {"User": upn, "Reported": f"{when} - {c.detail}"}
        if s is not None:
            # The prompt's own device signing the account in around the report: a prompt of the person's own, reported
            # by mistake - when that device is the account's own (a session id is carried by whoever holds the
            # session). The prompt's session signing in from somewhere not the account's own is the opposite: a later
            # prompt was approved, and whoever caused them is in.
            taken = next((x for x in near if x.success and s.session_id and x.session_id == s.session_id
                          and not _own_place(rc, x)), None)
            same = [x for x in near if x.success and s.device_id and x.device_id == s.device_id
                    and rc.assessor.known_device(x)]
            extra = ([Factor(20, f"The reported prompt's session then signed in successfully from {taken.ip}, which is "
                                 "not the account's own: a later prompt was approved")] if taken
                     else [Factor(-25, "The same device signed the account in successfully within minutes of the report "
                                       f"- the account's own ({same[0].device_name or same[0].device_id[:8]})")] if same
                     else [])
            a = rc.assessor.assess(s, 60, "The user reported the MFA prompt of this sign-in as not theirs", extra)
            a.score = max(a.score, 25)  # a report is never dropped: at least a low reminder
            own = a.score < 45
            fields.update({"IP address": s.ip, "Location": s.location, "Application": s.app})
            out.append(_scored(
                a, key=f"mfa-report|{c.user_id}|{c.id}", rule_id="mfa_report",
                title=f"MFA prompt reported as not theirs: {upn}" + (" (probably their own sign-in)" if own else ""),
                summary=(f"{upn} reported an MFA prompt as not theirs at {when}. The prompt was caused by a sign-in to "
                         f"{s.app or 'an application'} from {s.location} ({s.ip}) that had the right password. "
                         + ("It came from the account's own device and usual surroundings: most likely the user's own "
                            "sign-in, reported by mistake." if own else
                            "It did not come from the account's usual surroundings: someone else knows the password.")
                         + f" Assessment: {a.top_reasons()}."),
                occurred_at=c.created, fields=fields,
                evidence=[c.evidence()] + _evidence([s] + [x for x in near if x.id != s.id]),
                recommendation=("Ask the user whether they were signing in themselves. If so, nothing is wrong - but the "
                                "report set the account to high risk in Entra ID Protection: dismiss that risk there."
                                if own else
                                "Treat the password as known to someone else: reset it and revoke the sessions, block "
                                "the address, and look for successful sign-ins from it. The report also set the account "
                                "to high risk in Entra ID Protection."),
                links=_user_links(s),
            ))
            continue
        pending = rc.now - c.created < wait
        score = 50 if pending else 75
        factors = [(50, "The user reported an MFA prompt as not theirs (a prompt is only sent after the right password)")]
        if not pending:
            factors.append((25, f"No sign-in that caused the prompt was recorded within {int(wait.total_seconds() // 60)} minutes"))
        fields["Risk score"] = f"{score}/100"
        out.append(Finding(
            key=f"mfa-report|{c.user_id}|{c.id}", rule_id="mfa_report", severity=severity_for(score), score=score,
            factors=factors, title=f"MFA prompt reported as not theirs: {upn}",
            summary=(f"{upn} reported an MFA prompt as not theirs at {when}. "
                     + ("The sign-in that caused the prompt is not in the sign-in log yet (Entra delivers it up to "
                        "1-2 hours later); this alert is judged again when it arrives."
                        if pending else
                        "No sign-in that caused the prompt has appeared in the sign-in log.")
                     + (f" {len(near)} other sign-in(s) of the account around that time are listed below." if near else "")),
            occurred_at=c.created, fields=fields, evidence=[c.evidence()] + _evidence(near),
            recommendation="Ask the user whether they were signing in themselves. If not, someone else knows the "
                           "password: reset it and revoke the sessions.",
            links=[("Entra: sign-in logs", SIGNIN_LOGS_URL)],
        ))
    return out


def signin_wave(rc: RuleContext) -> list[Finding]:
    """Several accounts, within hours, each with one sign-in that is odd for it - and all of them share where it
    came from: a network nobody in the tenant used before (or a hosting / VPN network), or a client nobody used
    before. One such sign-in is a new phone or a trip and stays below every rule; several at once are a phishing
    wave (the proxy's network, the kit's client) or one attacker working through a list of passwords.

    Counted are sign-ins that got at least past the password, from outside the account's own surroundings (no
    office, no device, network or address it used before) - so a team at a conference on their own laptops is no
    wave."""
    cfg = rc.cfg("signin_wave")
    window = timedelta(hours=float(cfg.get("window_hours", 6)))
    minimum = int(cfg.get("min_accounts", 4))
    # (sign-ins read late - after a weekend off - with what lies up to a window before them)
    start = rc.window_start(window, reach=window, interactive_only=True)
    rows = [s for s in rc.keep(rc.history.query(start, rc.now, interactive_only=True))
            if s.user_id and not rc.trusted(s) and not rc.on_virtual_host(s)
            and (s.success or s.error_code in PASSWORD_ACCEPTED_CODES or s.error_code == MFA_DENIED_CODE)]
    foreign: dict[str, bool] = {}
    clusters: dict[tuple[str, str], dict[str, list[SignIn]]] = defaultdict(lambda: defaultdict(list))
    for s in rows:
        rc.check_time()
        if s.id not in foreign:
            foreign[s.id] = _foreign_to_user(rc, s)
        if not foreign[s.id]:
            continue
        if s.asn:
            clusters[("network", str(s.asn))][s.user_id].append(s)
        if s.user_agent:
            clusters[("client", s.user_agent)][s.user_id].append(s)
    # A wave is what lies within the window. What was read late can reach further back, and a network or client may
    # come back on another day: each time is a wave of its own.
    waves: list[tuple[str, str, list[SignIn]]] = []
    for (kind, value), by_user in clusters.items():
        rest = sorted((s for items in by_user.values() for s in items), key=lambda s: s.created)
        while len({s.user_id for s in rest}) >= minimum:
            count, inside = _max_in_window(rest, window, key=lambda s: s.user_id)
            if count < minimum:
                break
            waves.append((kind, value, inside))
            taken = {id(s) for s in inside}
            rest = [s for s in rest if id(s) not in taken]
    out, reported_users = [], []
    for kind, value, signins in sorted(waves, key=lambda w: (w[0] != "network", -len({s.user_id for s in w[2]}))):
        by_user = {s.user_id for s in signins}
        if any(by_user <= users for users in reported_users):
            continue  # the same accounts already reported for their network: not again for their client
        first = signins[0]
        # "before": before the window (a wave read late: before it began)
        before = min(rc.now - window, first.created)
        if kind == "network":
            net = rc.assessor.network(first)
            new_to_tenant = rc.history.asn_user_count(int(value), before) == 0
            if not new_to_tenant and not (net and net[1] != "cloud"):
                continue  # an ordinary provider people already use: several new customers a day are normal
            what = f"the network {rc.assessor.asn_label(int(value))}"
            factors = [Factor(45, f"{len(by_user)} accounts signed in from {what} within "
                                  f"{int(window.total_seconds() // 3600)} h, each from outside its usual surroundings")]
            if net and net[1] != "cloud":
                factors.append(Factor(15, f"{net[1].capitalize()} network: {net[0]}"))
            if new_to_tenant:
                factors.append(Factor(10, "Nobody in the tenant used this network before"))
        else:
            if rc.history.user_agent_seen(value, before):
                continue
            what = f"the client '{value[:70]}'"
            factors = [Factor(45, f"{len(by_user)} accounts signed in with a client nobody used before, within "
                                  f"{int(window.total_seconds() // 3600)} h, each from outside its usual surroundings")]
            tool = rc.assessor.suspicious_agent(first)
            if tool:
                factors.append(Factor(15, f"Attack-tool fingerprint: {tool}"))
        if len(by_user) > minimum:
            factors.append(Factor(min(20, 5 * (len(by_user) - minimum)), f"{len(by_user)} accounts (from {minimum} it counts as a wave)"))
        successes = [s for s in signins if s.success]
        if successes:
            factors.append(Factor(15, f"{len({s.user_id for s in successes})} of them completed the sign-in"))
        known = [s for s in signins if rc.hostile(s)]
        if known:
            factors.append(Factor(15, f"Known attacker address among them: {known[0].ip}"))
        score = max(0, min(100, sum(f.points for f in factors)))
        accounts = sorted({s.who for s in signins})
        reported_users.append(set(by_user))
        out.append(Finding(
            key=f"wave|{kind}|{value[:60]}|{_day(first.created)}", rule_id="signin_wave", severity=severity_for(score),
            score=score, factors=[(f.points, f.text) for f in factors],
            title=f"Wave of unusual sign-ins: {len(accounts)} accounts from {what}"[:160],
            subjects=sorted({s.upn for s in signins if s.upn}),
            summary=(f"Within {int(window.total_seconds() // 3600)} hours {len(accounts)} accounts each had a sign-in that "
                     f"got past the password from outside their usual surroundings, all from {what}. Each one alone looks "
                     f"like a new phone or a trip; together they look like a phishing wave or one attacker using several "
                     f"stolen passwords."),
            occurred_at=first.created,
            fields={"Accounts": linkify.cut_list(accounts, 300), "Shared": what,
                    "Completed sign-ins": str(len(successes)), "Risk score": f"{score}/100"},
            evidence=_evidence(signins),
            recommendation="Ask two or three of these people what they did at that time (a phishing mail? a new app "
                           "rollout?). If it was not their own doing: revoke the sessions and reset the passwords of all "
                           "of them, and block the network or address.",
            links=[("Entra: sign-in logs", SIGNIN_LOGS_URL)],
        ))
    return out


def hostile_reuse(rc: RuleContext) -> list[Finding]:
    """What else came from an address another finding proved to be an attacker's (indicators.py): other accounts
    tried from it, and anybody who got in from it afterwards. Only addresses with proven access count (a stolen
    session, a phishing proxy, a password that worked, a reported MFA prompt) - not mere attack traffic. Sign-ins
    from a device the account already used are left out (a colleague on the same hotel or mobile network)."""
    days = indicators.settings(rc)[1]
    out = []
    for ip, marks in rc.hostile_index().items():
        proven = [m for m in marks if m.points >= indicators.HIGH]
        if not proven:
            continue
        first = min(proven, key=lambda m: m.when)
        victims = {m.user_id: m for m in proven}
        rows = rc.keep(rc.history.query(first.when - timedelta(days=days), rc.now, ip=ip))
        hits = []
        for s in rows:
            if not s.user_id or rc.trusted(s):
                continue
            mark = victims.get(s.user_id)
            if mark is not None and (not s.success or s.created <= mark.when):
                continue  # the sign-ins the address was marked for, and further attempts on that account
            if rc.assessor.known_device(s):
                continue
            hits.append(s)
        if not hits:
            continue
        others = sorted({s.who for s in hits if s.user_id not in victims})
        successes = [s for s in hits if s.success]
        accepted = [s for s in hits if s.error_code in PASSWORD_ACCEPTED_CODES or s.error_code == MFA_DENIED_CODE]
        factors = [(45, f"Sign-ins from {ip}, an address used in {first.describe()}")]
        if len(others) > 1:
            factors.append((min(15, 5 * (len(others) - 1)), f"{len(others)} other accounts were tried from it"))
        if accepted:
            factors.append((20, f"The password was right for {', '.join(sorted({s.who for s in accepted}))} "
                                f"(stopped at MFA / Conditional Access)"))
        if successes:
            factors.append((35, f"{len(successes)} successful sign-in(s) from it: {', '.join(sorted({s.who for s in successes}))}"))
        score = min(100, sum(p for p, _ in factors))
        got_in = sorted({s.who for s in successes})
        # who must be secured - the accounts it got the password of: radar.correlation.SECURE_FIELD (parsed back, so
        # never shortened). For them it is "password known" or further, for the accounts only tried it is not (ties).
        # By the account's UPN, as its subjects - from its other sign-ins when one was logged without it
        upn = {s.user_id: s.upn.lower() for s in hits if "@" in s.upn}
        secure = sorted({upn[s.user_id] for s in accepted + successes if s.user_id in upn})
        title = (f"Signed in from a known attacker address: {linkify.cut_list(got_in, 120)}" if got_in else
                 f"Known attacker address also used on {len(others)} other account(s): {ip}")
        s0 = hits[-1]
        out.append(Finding(
            key=f"hostile-ip|{ip}|{_day(first.when)}", rule_id="hostile_reuse", severity=severity_for(score), score=score,
            factors=factors, title=title, subjects=sorted({s.upn for s in hits if s.upn}),
            summary=(f"{ip} ({s0.location}) was used in {first.describe()}. From the same address there were "
                     f"{len(hits)} more sign-in(s)"
                     + (f" to {len(others)} other account(s)" if others else "")
                     + (f", {len(successes)} of them successful" if successes else ", none of them successful")
                     + ". Whoever is behind that address is working on more than one account."),
            occurred_at=min(s.created for s in hits),
            fields={"IP address": ip, "Accounts": linkify.cut_list(sorted({s.who for s in hits}), 300),
                    "Known from": first.describe(), "Risk score": f"{score}/100",
                    **({SECURE_FIELD: ", ".join(secure)} if secure else {})},
            evidence=_evidence(hits),
            recommendation=("Treat every account that signed in successfully from this address as taken over: revoke its "
                            "sessions and reset its password. " if successes else "")
                           + "Block the address, reset the passwords the attacker got right, and make sure the other "
                             "accounts use MFA.",
            links=[("Entra: sign-in logs", SIGNIN_LOGS_URL), ("Look up IP (AbuseIPDB)", f"https://www.abuseipdb.com/check/{ip}")],
        ))
    return out


RULES: list[RuleDef] = [
    RuleDef(Rule("risky_signin", "Risky sign-ins (ID Protection)",
                 "Sign-ins Entra ID Protection rates medium/high risk"), risky_signin),
    RuleDef(Rule("password_spray", "Password spray", "One IP failing against many accounts"), password_spray),
    RuleDef(Rule("brute_force", "Brute force", "Many failed passwords for one account (+ success)"), brute_force),
    RuleDef(Rule("distributed_attack", "Password attack from rotating IPs",
                 "Low-and-slow guessing against one account from many proxy IPs"), distributed_attack),
    RuleDef(Rule("slow_spray", "Slow password spray across the tenant",
                 "One or two wrong passwords per account, from addresses foreign to it, on many accounts within a day"),
            slow_spray),
    RuleDef(Rule("mfa_fatigue", "MFA fatigue", "Repeated MFA denials"), mfa_fatigue),
    RuleDef(Rule("mfa_report", "MFA prompt reported by the user",
                 "A user reported an MFA prompt as not theirs (needs 'Report suspicious activity' in Entra)"), mfa_report),
    RuleDef(Rule("signin_wave", "Wave of unusual sign-ins",
                 "Several accounts with an odd sign-in at the same time from the same new network or client"), signin_wave),
    RuleDef(Rule("hostile_reuse", "Known attacker address reused",
                 "An address proven to be an attacker's by another finding is used on other accounts"), hostile_reuse),
    RuleDef(Rule("password_not_completed", "Correct password, MFA not completed",
                 "Password accepted from an unfamiliar place but MFA/CA stopped it"), password_not_completed),
    RuleDef(Rule("unfamiliar_signin", "Sign-in from unfamiliar surroundings",
                 "Signed in by hand from an address and device the account never used"),
            unfamiliar_signin),
    RuleDef(Rule("role_activation", "Admin role activations (PIM)",
                 "An admin role switched on while the account signs in only from unfamiliar surroundings"),
            role_activation),
    RuleDef(Rule("session_theft", "Session token theft",
                 "Same session used from another country on another device"), session_theft),
    RuleDef(Rule("aitm_replay", "AiTM phishing / session replay",
                 "MFA completed through a datacenter, or a fresh-MFA session reused from another network"),
            aitm_replay),
    RuleDef(Rule("mfa_change", "MFA changes + new device",
                 "MFA method added/reset, TAP or password reset - judged by where it was done and what signed in "
                 "afterwards"), mfa_change),
    RuleDef(Rule("impossible_travel", "Impossible travel", "Consecutive sign-ins too far apart"), impossible_travel),
    RuleDef(Rule("new_country", "Sign-in from new country", "Country not seen for the user before"), new_country),
    RuleDef(Rule("new_shared_ip", "New IP shared by several accounts",
                 "Never-seen IP used by multiple accounts (AiTM proxy)"), new_shared_ip),
    RuleDef(Rule("attack_tooling", "Attack tools / scripted sign-ins",
                 "Interactive sign-ins from HTTP libraries and attack tools"), attack_tooling),
    RuleDef(Rule("new_country_background", "New country, background activity only",
                 "A device of the account active from a new country without a sign-in by hand (low)"), new_country_background),
    RuleDef(Rule("legacy_auth", "Legacy authentication", "Successful IMAP/POP/SMTP/EAS/... sign-ins"), legacy_auth),
    RuleDef(Rule("mfa_exempt_watch", "MFA-excluded accounts (strict)",
                 "Accounts that can sign in without MFA: any deviation from their 30-day pattern"), mfa_exempt_watch),
    RuleDef(Rule("mfa_exposure_report", "MFA exposure report: weekly reminder",
                 "Overview of accounts without MFA with clean-up candidates (on demand: RADAR > Reports)"),
            mfa_exposure_report),
    RuleDef(Rule("account_state", "Disabled / break-glass account sign-ins",
                 "Sign-ins of disabled accounts and of emergency access accounts"), account_state),
    RuleDef(Rule("pinned_accounts", "Pinned accounts (IP restricted)",
                 "Accounts in pinned_accounts signing in from any other IP"), pinned_accounts),
    RuleDef(Rule("device_code", "Device code / ROPC sign-ins", "Successful device code or ROPC flow sign-ins"),
            device_code),
    RuleDef(Rule("sensitive_app", "Admin tools & device registration",
                 "First use of admin/recon tools or new device registration in a risky context"), sensitive_app),
    RuleDef(Rule("device_enrolment", "Corporate device enrolments (record only)",
                 "Sign-ins of the enrolment service are not judged as the user's own when the device they "
                 "produced is a managed one from the organisation's automated enrolment"), device_enrolment),
]
