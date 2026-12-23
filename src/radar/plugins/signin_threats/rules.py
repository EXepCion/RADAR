"""Detection rules. Each rule looks at the newly ingested sign-ins plus the local history.

Context-dependent rules (geo, sessions, risky sign-ins, ...) are scored by :mod:`.scoring`, which
explains its verdict; pure volume patterns (spray, brute force, MFA fatigue) use fixed scores.
"""
from __future__ import annotations

from ... import linkify, timefmt
import bisect
import contextlib
import dataclasses
import fnmatch
import functools
import ipaddress
import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Iterator

from ...correlation import REPORT_SIGNAL, SECURE_FIELD
from ...plugin_api import Finding, Rule, Severity
from . import indicators, netintel, presence, registrations
from .history import FAILED_PASSWORD_CODES, SECURITY_INFO_APPS, AccountProfile, CountryTimes, SignInHistory
from .models import (CHANGE_KINDS, NEW_MFA, NOT_ACCOUNT_CHANGES, REPORT_KIND, ROLE_KIND, AccountChange,  # noqa: F401
                     SignIn, numbered, os_family, parse_time)  # (os_family re-exported)
from .accounts import AccountDirectory  # noqa: F401  (type of RuleContext.accounts)
from .machines import Machines
from .scoring import (LABEL_HABITUAL_VPN, NOT_TIED, OWN_DEVICE_NEARBY, UNANCHORED_KNOWN_CLIENT, Assessment, Assessor,
                      Factor, severity_for, subnet)
from .setting import duration, listing, number, section, text, text_of, texts, unfit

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

    def activity_from(self, *args: Any, **kw: Any) -> list:
        return [run for run in self._history.activity_from(*args, **kw) if run[0].id not in self._ids]

    def page_signins(self, *args: Any, **kw: Any) -> list[SignIn]:
        return [s for s in self._history.page_signins(*args, **kw) if s.id not in self._ids]

    def signins_at(self, *args: Any, **kw: Any) -> list[SignIn]:
        return [s for s in self._history.signins_at(*args, **kw) if s.id not in self._ids]


class HistoryView:
    """The sign-in history for a view that is no scan (the attack overview of the last hours): without the lines up to
    where the scans judged what a check waits to settle (SignInHistory.settled_line) - a check run for the view keeps to
    its own window; what the scans owe is theirs (RuleContext.settled_line). Everything else is the history's own."""

    def __init__(self, history: Any):
        self._history = history

    def __getattr__(self, name: str) -> Any:
        return getattr(self._history, name)

    def settled_line(self, rule_id: str) -> None:
        return None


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
    _read: dict = field(default_factory=dict)  # what the checks read of their settings once for this run (see once)
    _judged_for: str = ""  # the alert (finding key) a check is judging a sign-in for (see judged_for)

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
        ``history.query(start, end, session_id=..., success=True)`` gives without what ignore_users / ignore_ips
        exclude (keep: they are no side of a session either), but read once for a run of the rules: a session has
        thousands of background sign-ins a day, and after days off thousands of them are new at once. The first read
        takes the day before the session's first new sign-in up to a quarter of an hour after its last one; a call
        that reaches beyond what was read reads again, wider."""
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
            rows = self.keep(self.history.query(lo, hi, session_id=session_id, success=True))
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
        if not isinstance(settings, dict):   # (the plug-in's settings are a dict: PluginManager.build_context)
            settings = {}
        pinned = section(section(settings, "pinned_accounts"), "accounts", within="pinned_accounts")
        from . import hosts, offices  # office addresses + other trusted addresses, each with its label

        trusted = offices.trusted_map(settings)

        def expand(user: str, ips: Any) -> dict[str, str]:
            """'trusted_ips' in a pin list stands for every office IP in trusted_ips. A pin list of another shape (an
            address alone, a number) allows no address - said once; one that is empty (null, "") neither, as always.
            {address: note} lists its addresses, as it always did."""
            if not isinstance(ips, (list, tuple, dict)):
                if ips:
                    unfit(f"pinned_accounts.accounts.{text_of(user)}", ips, "a list of addresses",
                          "no address is allowed")
                ips = []
            out: dict[str, str] = {}
            for ip in ips:
                out.update(trusted if text_of(ip).strip().lower() in PIN_TO_TRUSTED else {text_of(ip): ""})
            return out

        rc = cls(new=[], history=history, settings=settings, now=now,
                 ignore_users=UserMatcher(texts(settings, "ignore_users", [])),
                 ignore_ips=IpMatcher(listing(settings, "ignore_ips", [], mapping=True)),
                 trusted_ips=IpMatcher(trusted),
                 virtual_hosts=hosts.matcher(settings),
                 use_named_locations=bool(settings.get("trust_named_locations", True)),
                 pins=[(text_of(user).strip().lower(),
                        [f"{ip} ({label})" if label else ip for ip, label in allowed.items()],
                        IpMatcher(allowed))
                       for user, allowed in ((user, expand(user, ips)) for user, ips in pinned.items())
                       if text_of(user).strip()],
                 enabled_rules=frozenset(enabled_rules) if enabled_rules is not None else None,
                 asn_resolver=asn_resolver, accounts=accounts,
                 breakglass=UserMatcher(texts(settings, "breakglass_accounts", [])))
        rc.new = rc.keep(new)
        return rc

    @property
    def assessor(self) -> Assessor:
        if self._assessor is None:
            self._assessor = Assessor(self)
        return self._assessor

    def cfg(self, rule_id: str) -> dict:
        """The section of the settings of a check - {} when it has none, or what it has is no section (said once:
        setting.section)."""
        return section(self.settings, rule_id)

    def once(self, what: str, read: Callable[[], Any]) -> Any:
        """``read()``, done once for this run of the rules: what a check reads of its settings for every sign-in it
        judges."""
        if what not in self._read:
            self._read[what] = read()
        return self._read[what]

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
        that of the latest of them, and none of the alert's own - a scan that judges one of its sign-ins after the alert
        proved the mark on what came before judges it without it: judged_for; never the person's own completion of the
        attempt that proved it: own_completion)."""
        if not s.ip or self.trusted(s):
            return None
        hits = [i for i in self.hostile_index().get(s.ip, ())
                if s.created > i.when and not (i.proof and i.proof == self._judged_for) and not self.own_completion(i, s)]
        return max(hits, key=lambda i: (i.points, i.when), default=None)

    @contextlib.contextmanager
    def judged_for(self, key: str) -> Iterator[None]:
        """Within the block the check judges sign-ins for the alert ``key``: a mark that alert proved counts against
        none of them (hostile) - as when one scan reads them all and the mark is proved with the latest of them. A
        check that judges a sign-in a scan after it was read (password_not_completed waits until an attempt settled)
        would otherwise judge it with what the alert proved on its earlier sign-ins."""
        before, self._judged_for = self._judged_for, key
        try:
            yield
        finally:
            self._judged_for = before

    def own_completion(self, mark: "indicators.Indicator", s: SignIn) -> bool:
        """Is ``s`` the account's own completion of a sign-in whose stopped attempt proved this mark? A mark of
        password_not_completed (the right password, stopped by MFA) does not count against a successful sign-in of the
        same account from the same address that the rule takes for the person completing it: up to COMPLETED_AFTER
        after an attempt there that got past the password (from 5 minutes before it). One scan reading both raises no
        alert and proves no mark; a scan that judged the attempt before the completion came must not judge the
        completion by it. Another account, a later sign-in or a failure from there still meets the mark. (The attempts
        are looked up: the mark's time is that of the latest sign-in of the alert that proved it - not necessarily of
        that attempt.) Asked wherever a mark is counted or named against a sign-in.

        Not when the alert proved the mark with an attempt from there that stands on its own: one before what ``s``
        completes (of the alert's sign-ins, from when they began) that the person never completed either. One scan
        reading it all proves the mark with that attempt alone - and it counts against ``s``, whatever scan judged
        which."""
        if (mark.source != "password_not_completed" or not s.success or not s.user_id or s.user_id != mark.user_id
                or s.ip != mark.value):
            return False
        attempts = self.history.query(s.created - COMPLETED_AFTER, min(mark.when, s.created + timedelta(minutes=5)),
                                      user_id=s.user_id, ip=s.ip, success=False, interactive_only=True)
        if not any(password_proven(a) for a in self.keep(attempts)):
            return False
        began = mark.begun or mark.when
        if began >= s.created - COMPLETED_AFTER:
            return True
        earlier = [a for a in self.keep(self.history.query(began, s.created - COMPLETED_AFTER, user_id=s.user_id,
                                                           ip=s.ip, success=False, interactive_only=True))
                   if a.created < s.created - COMPLETED_AFTER and password_proven(a)]
        # (an earlier attempt the person completed from there is no proof: password_not_completed passes it over)
        return all(_completed(self, a) for a in earlier)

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
        """Human name of the trusted network, e.g. 'NZ office' or the Entra named location."""
        label = self.trusted_ips.label(s.ip)
        if label:
            return label
        if self.use_named_locations and s.trusted_network and s.network_names:
            return ", ".join(s.network_names)
        return "trusted IP" if label is not None else "trusted location"

    def span(self, items: list[SignIn], before: timedelta) -> tuple[datetime, datetime]:
        """What a rule that counts by the day judges ``items`` (what is new) in: from the beginning of each one's day -
        and from ``before`` ahead of it, as far back as what it bears on reaches - up to now. So the day's alert is
        built from the whole day as the history holds it, whichever scan read which of its sign-ins - as one scan
        reading them all builds it (_reaching)."""
        return _reaching(self, [(s.created, before) for s in items]), self.now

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

    def settled_line(self, rule_id: str) -> datetime | None:
        """Up to where the scans before judged what the check ``rule_id`` waits to settle before it judges it
        (SETTLING), in a scan whose findings are in the alert store (SignInHistory.settled_line): what settled after it
        is owed a judgement - however long ago that scan was: the PC asleep, RADAR closed, a long scan interval. None:
        no such scan yet (the first scan after an update from a build that kept no line judges as that build did), a
        re-run of the rules (rerun: its own windows), or a view of the history that is no scan (HistoryView)."""
        return None if self.rerun else self.history.settled_line(rule_id)

    def owed_from(self, rule_id: str, start: datetime) -> datetime:
        """Where a check that waits for what it judges to settle looks back from: ``start`` (its own window), or the
        line of the scans before (settled_line) when that lies further back."""
        line = self.settled_line(rule_id)
        return start if line is None else min(start, line)


# ------------------------------------------------------------- helpers
def _report_prompt(rc: RuleContext, c: AccountChange) -> SignIn | None:
    """The sign-in that caused a reported MFA prompt: the account's sign-in that failed at the MFA step closest to
    the report (the two logs share no id; the audit entry is written seconds after the sign-in)."""
    cfg = rc.cfg("mfa_report")
    before = duration(cfg, "match_seconds_before", 180, "seconds", within="mfa_report", was=float)
    after = duration(cfg, "match_seconds_after", 60, "seconds", within="mfa_report", was=float)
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


def _period_range(period: str) -> tuple[datetime, datetime]:
    """A local day as _day names it, or a week as _iso_week does: from its midnight to just before the next period's
    (23 or 25 hours in a day where the clock changes)."""
    if "-W" in period:
        year, week = period.split("-W")
        begin, days = datetime.fromisocalendar(int(year), int(week), 1), 7
    else:
        begin, days = datetime.strptime(period, "%Y-%m-%d"), 1
    return begin.astimezone(), (begin + timedelta(days=days)).astimezone() - timedelta(microseconds=1)


def _day_start(dt: datetime) -> datetime:
    """The local midnight that begins the day of ``dt`` (_day)."""
    return _period_range(_day(dt))[0]


def _week_start(dt: datetime) -> datetime:
    """The local Monday midnight that begins the ISO week of ``dt`` (_iso_week)."""
    return _period_range(_iso_week(dt))[0]


def _reaching(rc: "RuleContext", events: Iterable[tuple[datetime, timedelta]],
              period: Callable[[datetime], datetime] = _day_start) -> datetime:
    """Where a rule that keys its alerts by a period (the day: _day_start, the week: _week_start) looks back from: the
    beginning of the period of each event that can change one of them (when it happened, and how far back what it
    bears on reaches), and that reach before the event. So an alert is built from its whole period as the history
    holds it - whichever scan read which of its events -, as one scan reading them all builds it. A re-run of the rules
    (rc.rerun: everything of the last hours is "new" there) keeps to the reach."""
    return min((t - reach if rc.rerun else min(period(t), t - reach) for t, reach in events), default=rc.now)


def _whole_days(rc: "RuleContext", entry: Callable[[SignIn], "tuple[tuple, Any] | None"],
                **query: Any) -> dict[tuple, list]:
    """What is new grouped by ``entry`` (sign-in -> (its group, what the group holds of it); None: not counted) - a
    group's key begins with the account and ends with the day (_day) or week (_iso_week) of its alert -, each group
    with the other sign-ins of the account in that day or week as the history holds them (``query``: history.query's
    filters) that ``entry`` puts into it: what scans before this one read of it. So a day's alert says what the whole
    day says, whichever scan read which of its sign-ins - as one scan reading them all says it. Each group oldest first;
    a group with nothing new is not made (as an earlier scan judged it). One read of the history per account and day
    (week) with something new."""
    groups: dict[tuple, dict[str, tuple[SignIn, Any]]] = defaultdict(dict)
    for s in rc.new:
        if (e := entry(s)) is not None:
            groups[e[0]][s.id] = (s, e[1])
    for user_id, period in {(key[0], key[-1]) for key in groups}:
        begin, end = _period_range(period)
        for s in rc.keep(rc.history.query(begin, end, user_id=user_id, **query)):
            if (e := entry(s)) is not None and e[0] in groups and s.id not in groups[e[0]]:
                groups[e[0]][s.id] = (s, e[1])
    return {key: [v for _s, v in sorted(held.values(), key=lambda x: (x[0].created, x[0].id))]
            for key, held in groups.items()}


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
    if window < timedelta(0):
        return 0, []   # (a window below 0 holds nothing - it used to end the check with an error)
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


@dataclass
class _Attack:
    """One attack _attacks found: how many it counted in its busiest window, that window's sign-ins, and the attack
    itself (``part``: all its sign-ins, oldest first - of one that goes on past midnight, those from its day's busiest
    window on up to the next day that has one), and where its next part begins (None: it has none)."""
    count: int
    window: list[SignIn]
    part: list[SignIn]
    next_part: datetime | None = None

    def until(self, reach: timedelta) -> datetime:
        """Up to where what came of the attack is looked for: ``reach`` after its last sign-in - before its next part
        begins (what comes then is that part's)."""
        end = self.part[-1].created + reach
        return end if self.next_part is None else min(end, self.next_part - timedelta(microseconds=1))


def _attacks(items: list[SignIn], window: timedelta, minimum: int,
             key: Callable[[SignIn], str] | None = None) -> list[_Attack]:
    """Each attack among ``items`` that reaches ``minimum`` within ``window`` (counted as _max_in_window counts): the
    count and the sign-ins of its busiest window, and the attack itself (_Attack). The items are split where nothing
    came for longer than the window - what lies further apart is two attacks, never added up - and of each the busiest
    window counts, as it always did: an attack that goes on for hours is one. What came of it is looked for after its
    LAST sign-in (_Attack.until), not after its busiest window's: an attack that goes on for hours and then gets in got
    in. Only one that goes on past midnight has the busiest window of each further day as well (of that day's own
    sign-ins): its alerts go by the day, and on time it would have had one each day - its parts go from day to day
    (each from the beginning of the day of its window, the first from the attack's beginning). Read on time - minutes
    of sign-ins, one attack - the first it finds is the window _max_in_window finds, and as a rule the only one; read
    late, after days with the PC off, Tuesday's attack is found as well as Friday's. Cost: one sort, and one sweep per
    attack and day."""
    rows = sorted(items, key=lambda s: s.created)
    found: list[_Attack] = []
    begin = 0
    for stop in range(1, len(rows) + 1):
        if stop < len(rows) and rows[stop].created - rows[stop - 1].created <= window:
            continue
        rest = attack = rows[begin:stop]
        begin = stop
        days: dict[int, str] = {}
        hits: list[tuple[int, list[SignIn], str]] = []
        while rest:
            n, inside = _max_in_window(rest, window, key)
            if n < max(minimum, 1):
                break
            if not days:
                if _day(rest[0].created) == _day(rest[-1].created):
                    hits.append((n, inside, ""))
                    break  # (all of one day)
                days = {id(s): _day(s.created) for s in rest}
            that_day = days[id(inside[0])]
            hits.append((n, inside, that_day))
            taken = {id(s) for s in inside}
            rest = [s for s in rest if id(s) not in taken and days[id(s)] != that_day]
        # the attack in parts, one for each day with a window found (all of it when there is one)
        starts = sorted({_period_range(day)[0] for _n, _inside, day in hits if day})
        for n, inside, day in hits:
            if not day or len(starts) < 2:
                found.append(_Attack(n, inside, attack))
                continue
            at = starts.index(_period_range(day)[0])
            lo = starts[at] if at else None
            hi = starts[at + 1] if at + 1 < len(starts) else None
            part = [s for s in attack if (lo is None or s.created >= lo) and (hi is None or s.created < hi)]
            later = [s.created for s in attack if hi is not None and s.created >= hi]
            found.append(_Attack(n, inside, part, min(later) if later else None))
    return found


# ---------------------------------------------------------------- rules
def risky_signin(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("risky_signin")
    minimum = RISK_LEVELS.get(text(cfg, "min_risk_level", "medium", within="risky_signin", was=str).lower(), 2)
    include_remediated = bool(cfg.get("include_remediated", True))
    include_failed = bool(cfg.get("include_failed", False))

    def entry(s: SignIn) -> tuple[tuple, tuple[SignIn, Assessment]] | None:
        if not s.success and not include_failed:
            return None  # blocked attempts are attack evidence (distributed_attack / spray), not a risky sign-in
        if s.risk_state in ("dismissed", "confirmedSafe"):
            return None
        if s.risk_state == "remediated" and not include_remediated:
            return None
        level = max(RISK_LEVELS.get(s.risk_during, 0), RISK_LEVELS.get(s.risk_aggregated, 0))
        if s.risk_state == "confirmedCompromised":
            base, reason = 90, "Entra ID Protection: user confirmed compromised"
        elif level >= minimum:
            base = {1: 30, 2: 50, 3: 70}[level]
            reason = f"Entra ID Protection rated the sign-in {s.risk_during or s.risk_aggregated} risk"
        else:
            return None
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
        return (s.user_id or s.who, _day(s.created)), (s, rc.assessor.assess(
            s, base, reason, extra, floor=30, covers=("risk_rating",),
            floor_reason="Entra ID Protection flagged it - confirm it safe or compromised there"))

    # (the day's alert from the whole day)
    groups = _whole_days(rc, entry, **({} if include_failed else {"success": True}))
    out = []
    for (user, day), items in groups.items():
        signins = [s for s, _ in items]
        s, a = _best(items)
        detections = sorted({e for x in signins for e in x.risk_events})
        out.append(_scored(
            a, key=f"risky|{user}|{day}", rule_id="risky_signin",
            title=f"Risky sign-in: {s.who}" + (f" ({a.label})" if a.label else ""),
            summary=(f"{numbered(len(signins), 'sign-in')} flagged by Entra ID Protection"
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
        # (and what the new-country finding takes the place of: the background alert about that country)
        host.supersedes = list(host.supersedes) + [k for k in [f.key, *f.supersedes] if k not in host.supersedes]
    return out


def _present(rc: RuleContext, ip: str, start: datetime, end: datetime, goes_on: bool = False
             ) -> list[tuple[str, datetime, datetime, SignIn]]:
    """Who signed in successfully from this address between ``start`` and ``end``: (the account, from, to, a sign-in
    of it) - each sign-in by hand as it is (from = to = its time), the background ones by the runs of activity that
    overlap the time (from its first to its last sign-in there; the run's first sign-in - a run that one of those
    sign-ins by hand began is that one). Both are kept as long as the sign-ins by hand, the background sign-ins
    themselves go after hours (SignInHistory.purge): the same answer whenever a scan asks - a day judged again later
    never misses what made the scan on time hold back. (A run holds no pause longer than ACTIVITY_GAP: one that
    overlaps two hours or more has a sign-in in them.) ``goes_on``: a sign-in by hand that began a run which went on in
    the background lasts to the end of that run (else what came after it is not in the answer)."""
    out = [(x.user_id or x.upn, x.created, x.created, x)
           for x in rc.keep(rc.history.query(start, end, ip=ip, success=True)) if x.interactive]
    by_hand = {x.id for *_, x in out}
    runs = rc.history.activity_from(start, end, [ip])
    if goes_on:
        # (a run whose last sign-in is one by hand did not go on after it: that one is in the answer itself)
        ends = {(who, e) for who, _b, e, _x in out}
        last = {x.id: e for x, _b, e, _n in runs if (x.user_id or x.upn, e) not in ends}
        out = [(who, b, max(e, last.get(x.id, e)), x) for who, b, e, x in out]
    out += [(x.user_id or x.upn, b, e, x) for x, b, e, _n in runs if x.id not in by_hand and rc.keep([x])]
    return out


def _account_signins(rc: RuleContext, user_id: str, start: datetime, end: datetime
                     ) -> list[tuple[SignIn, datetime, datetime]]:
    """The account's successful sign-ins between ``start`` and ``end``, as _present gives an address's: (a sign-in,
    from, to) - each sign-in by hand as it is (from = to = its time; one that began a run of activity: to the end of
    that run), the background ones by its runs of activity that overlap the time (RuleContext.runs: from the run's first
    to its last sign-in; its first sign-in stands for it - a run that one of those sign-ins by hand began is that one).
    Both are kept as long as the sign-ins by hand, the background sign-ins themselves go after hours
    (SignInHistory.purge): the same answer for the scan on time, one that reads it late and one that judges it again
    hours later. Oldest first."""
    out = [(x, x.created, x.created) for x in rc.keep(rc.history.query(start, end, user_id=user_id, success=True,
                                                                      interactive_only=True))]
    by_hand = {x.id for x, _b, _e in out}
    last = {x.id: e for x, _b, e, _n in rc.runs(user_id) if x.id in by_hand}
    out = [(x, b, max(e, last.get(x.id, e))) for x, b, e in out]
    out += [(x, b, e) for x, b, e, _n in rc.runs(user_id)
            if b <= end and e >= start and x.id not in by_hand and rc.keep([x])]
    return sorted(out, key=lambda run: (run[1], run[0].id))


def _as_of(s: SignIn, when: datetime) -> SignIn:
    """``s`` as a sign-in at ``when``, for judging what its run of activity did then: the run's first sign-in stands
    for the run (the same account, device and address - the background sign-ins themselves go after hours), judged at
    the moment of the run that counts (what was known about the account then, a mark proved before it). Its
    evidence is the first sign-in itself."""
    return s if when == s.created else replace(s, created=when)


def _own_there(rc: RuleContext, user_id: str, ip: str, when: datetime, came: datetime | None,
               runs: Iterable[tuple[SignIn, datetime, datetime]]) -> bool:
    """Was an attacker's address the account's own all the same at ``when``: a hotel's, a flat share's, a VPN's? It is
    when the account used it (of an IPv6 address: its /64) before the attacker ``came`` there - longer before than a
    device needs to count as its own (Assessor.familiar_after): what the attacker did there hours before he was noticed
    vouches for nothing (``came`` None: not known, and nothing is said by it) -, or when a device of the account's own
    signs in from it around ``when`` (OWN_DEVICE_NEARBY; of ``runs``, its runs of activity). One registered or joined
    just now is not its own yet: the attacker can do that with the session he holds."""
    net = _ip_net(ip)
    if came is not None:
        profile, cut = rc.profile(user_id), min(when, came) - rc.assessor.familiar_after
        if any(_ip_net(i) == net for i in profile.values("ip", cut)):
            return True
    near = [x for x, b, e in runs if x.device_id and b <= when + OWN_DEVICE_NEARBY and e >= when - OWN_DEVICE_NEARBY
            and _ip_net(x.ip) == net]
    return any(rc.assessor.known_device(_as_of(x, when)) for x in near)


def _own_device_runs(rc: RuleContext, user_id: str, begin: datetime, end: datetime) -> list[SignIn]:
    """The first sign-ins of the account's runs of activity on a device of its own (one with a device id) that overlap
    [begin, end] - where its own devices signed in meanwhile, background sign-ins included, as long as the sign-ins
    by hand are kept (RuleContext.runs: 31 days)."""
    return [x for x, b, e, _n in rc.runs(user_id) if x.device_id and b <= end and e >= begin]


def password_spray(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("password_spray")
    window = duration(cfg, "window_minutes", 60, "minutes", within="password_spray", was=float)
    min_users = number(cfg, "min_distinct_users", 5, within="password_spray", was=int)
    relevant = [s for s in rc.new if s.ip and (s.error_code in SPRAY_CODES or s.success)]
    if not relevant:
        return []
    # An address with something new is judged on its whole day as the history holds it (RuleContext.span) - its sprays
    # of the day, and what came of them, read by this scan or before: as one scan reading it all would judge it
    start, end = min(rc.span(group, reach) for group, reach in (
        ([s for s in relevant if not s.success], window), ([s for s in relevant if s.success], 2 * window)) if group)
    addresses = {s.ip for s in relevant}
    found = []
    for ip in rc.history.candidates(start, end, SPRAY_CODES, "ip", min_users, distinct_users=True):
        if ip in rc.ignore_ips or ip not in addresses:
            continue  # (nothing new from it: as an earlier scan judged it)
        rows = rc.keep(rc.history.query(start, end, ip=ip, codes=SPRAY_CODES))
        targeted = {s.user_id or s.upn for s in rows}
        # each spray by itself - read late (days with the PC off), Tuesday's as well as Friday's (_attacks)
        for attack in _attacks(rows, window, min_users, key=lambda s: s.user_id or s.upn):
            users, window_rows = attack.count, attack.window
            # what came of it: from its first attempt up to two windows after its last (a spray that goes on for hours
            # and then gets somebody in got them in: _Attack.until) - also what a later scan reads (a sign-in from the
            # address read then judges the spray again) -, not what the address carried days later. The successful
            # sign-ins as the history keeps them as long as the attempts (_present): the scan on time, one that reads it
            # late and one that judges the day again later find the same
            first, until = window_rows[0].created, window_rows[-1].created + 2 * window
            began, came = attack.part[0].created, max(until, attack.until(2 * window))
            present = _present(rc, ip, min(first, began) - window, came)
            successes = [x for _who, b, e, x in present if e >= began and b <= came]
            # Mostly successful traffic is a shared egress (a hotel, a campus, a carrier's gateway), not a spray -
            # counted by the accounts the spray did not target, or by what signed in from there before it began: the
            # accounts it broke into and their token refreshes are what a spray is after, not proof of a busy address.
            # (On an office network every success counts, as always: people mistyping after a password change.) Each
            # sign-in by hand counts, and each run of background sign-ins (an app's session there: _present) - not each
            # of its token refreshes, which go after hours. (Around its busiest window, as always.)
            around = [(who, b, e, x) for who, b, e, x in present if b <= until and e >= first - window]
            busy = [x for _who, b, e, x in around if e >= first] if any(rc.trusted(s) for s in window_rows) else [
                x for who, b, _e, x in around if who not in targeted or b < first]
            if len(busy) > len(window_rows):
                continue
            successes.sort(key=lambda x: (x.created, x.id))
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
    window = duration(cfg, "window_minutes", 60, "minutes", within="brute_force", was=float)
    minimum = number(cfg, "min_failures", 10, within="brute_force", was=int)
    relevant = [s for s in rc.new if s.user_id and (s.error_code in BRUTE_CODES or s.success)]
    if not relevant:
        return []
    # An account with something new is judged on its whole day as the history holds it (RuleContext.span) - its attacks
    # of the day, and a success read after them (it may follow the attack's last failure by a window: _Attack.until):
    # whichever scan read what, as one scan reading it all would judge it
    start, end = min(rc.span(group, reach) for group, reach in (
        ([s for s in relevant if not s.success], window), ([s for s in relevant if s.success], 2 * window)) if group)
    accounts = {s.user_id for s in relevant}
    found = []
    for user_id in rc.history.candidates(start, end, BRUTE_CODES, "user_id", minimum):
        if user_id not in accounts:
            continue  # (nothing new: as an earlier scan judged it)
        rows = rc.keep(rc.history.query(start, end, user_id=user_id, codes=BRUTE_CODES))
        # each attack by itself - read late (days with the PC off), Tuesday's as well as Friday's (_attacks)
        for attack in _attacks(rows, window, minimum):
            count, window_rows = attack.count, attack.window
            first, last = window_rows[0], window_rows[-1]
            bad_ips = {s.ip for s in attack.part + window_rows}
            # A success where the failures came from is a guess that worked - unless it is the person: on the office
            # network (where a phone or a mapped drive with an old password keeps failing) or on their own known device.
            # From the attack's first failure up to a window after its last (_Attack.until): an attack that goes on for
            # hours and then gets in is followed by that success, whatever its busiest hour was
            followed = [s for s in rc.keep(rc.history.query(
                            min(first.created, attack.part[0].created), max(last.created + window, attack.until(window)),
                            user_id=user_id, success=True))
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


# FAILED_PASSWORD_CODES (50126, 50053, 50056: a guessed password) comes from history - the purge keeps background
# sign-ins that failed with one as long as the sign-ins by hand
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
        factors.append(Factor(10, f"Entra ID Protection flagged {numbered(flagged, 'attempt')} as risky"))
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
                 + (f" {numbered(len(disabled), 'disabled account')} "
                    f"{'is' if len(disabled) == 1 else 'are'} tried as well: nothing can come of that."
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
    # (where its own devices signed in meanwhile: by their runs of activity, which hold the background sign-ins as long
    # as the wrong passwords are kept - the sign-ins themselves go after hours, and a window judged again later would
    # count what the scan on time saw put right: _own_device_runs)
    familiar = rc.profile(user_id).asns(begin) | {x.asn for x in _own_device_runs(rc, user_id, begin, end) if x.asn}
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
    window = duration(cfg, "window_hours", 72, "hours", within="distributed_attack", was=float)
    min_failures = number(cfg, "min_failures", 8, within="distributed_attack", was=int)
    min_ips = number(cfg, "min_distinct_ips", 6, within="distributed_attack", was=int)
    users: dict[str, list[datetime]] = defaultdict(list)  # account -> when the wrong passwords this run judges were made
    # accounts with anything new that can change the verdict about an attack on them: a wrong password, and what
    # escalates it - a sign-in that succeeded or got past the password, the person locked out (50053), a prompt they
    # reported (read by this scan's audit-log read) - whichever scan reads it
    later: dict[str, datetime] = {}
    for s in rc.new:
        if not s.user_id:
            continue
        if s.error_code in FAILED_PASSWORD_CODES:
            users[s.user_id].append(s.created)
        if s.error_code in FAILED_PASSWORD_CODES or s.success or s.error_code in PAST_PASSWORD_CODES:
            later[s.user_id] = min(later.get(s.user_id, s.created), s.created)
    if rc.changes_read_from is not None:
        for c in rc.history.changes(rc.changes_read_from, rc.now):
            if c.kind == REPORT_KIND and c.user_id:
                later[c.user_id] = min(later.get(c.user_id, c.created), c.created)
    if not later:
        return []
    # Wrong passwords read late (after days off) are judged with the window before them, as on time: the rule looks
    # back from there too - each episode by itself, so attempts days apart are not added up (_judged_windows)
    recent = rc.window_start(window, reach=window)
    # cheap pre-filter: no episode without min_failures wrong passwords from min_ips addresses in that time
    targeted = rc.history.candidates(recent, rc.now, FAILED_PASSWORD_CODES, "user_id", min_failures, min_ips=min_ips)
    # An account with something new is judged on the whole week of its alert as the history holds it: every wrong
    # password of the week ends a window (each episode of the week is found, whichever scan read it), and they reach a
    # window back - as one scan reading the week would judge it
    week = _reaching(rc, [(t, window) for t in later.values()], _week_start)
    if week < recent:
        known_ones = set(targeted)
        targeted += [u for u in rc.history.candidates(week, rc.now, FAILED_PASSWORD_CODES, "user_id", min_failures,
                                                      min_ips=min_ips) if u in later and u not in known_ones]
    scope: dict[str, dict[str, str]] = defaultdict(dict)  # week -> account -> name: what that week's attack targets
    targets: list[_Target] = []

    def episodes_of(user_id: str, since: datetime, weeks_from: datetime | None) -> list[tuple]:
        """The account's episodes from ``since`` (_judged_windows): the window up to now, those that end at its wrong
        passwords this run reads, and - ``weeks_from`` - those that end at its wrong passwords the history holds from
        then on. None for an account mfa_exempt_watch judges (stricter thresholds for password-only accounts)."""
        rc.check_time()
        acct = rc.accounts.get(user_id) if rc.accounts else None
        if acct and acct.mfa_excluded and rc.rule_on("mfa_exempt_watch"):
            return []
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
        judged = users.get(user_id, []) + ([s.created for s in pool if s.created >= weeks_from]
                                           if weeks_from is not None and not rc.rerun else [])
        return [(user_id, acct, everything(), *span) for span in _judged_windows(
            rc, window, since, judged, lambda begin, end: _guessed(rc, user_id, everything(), begin, end)[2],
            min_failures, min_ips, pool=pool)]

    # (the wrong passwords of the week of what is new: never one of a week before - its alert is judged from its own
    # week, by the scan that read it)
    episodes = [e for user_id in targeted for e in episodes_of(
        user_id, min(recent, week) if user_id in later else recent,
        _week_start(later[user_id]) if user_id in later else None)]

    def all_episodes() -> Iterator[tuple]:
        """The episodes above, then - once their targets are worked out (below) - those of the week's other accounts
        where an alert of a week that began before the window is due: the campaign of a week is every account it
        guessed at that week, whichever scan read which. Their attack may lie further back than the window (Tuesday's,
        judged again on Saturday for a new wrong password of one of them): judged from the week's beginning, nothing new
        for them. Not for what changes nothing (an ordinary sign-in of an account only tried: nothing is said)."""
        yield from episodes
        due = {_week_start(t.end) for t in targets
               if t.user_id in (users if t.plain else later)} if merge and not rc.rerun else set()
        if any(begin < recent for begin in due):
            begin = min(b for b in due if b < recent)
            others = {u for u in rc.history.candidates(begin, rc.now, FAILED_PASSWORD_CODES, "user_id", min_failures,
                                                       min_ips=min_ips) if u not in later}
            targets[:] = [t for t in targets if t.user_id not in others]  # (judged again, from further back)
            for user_id in sorted(others):
                yield from episodes_of(user_id, min(recent, week), begin)

    for user_id, acct, rows, start, end in all_episodes():
        rc.check_time()
        # (familiar: the networks the account used before, + those its own devices sign in from meanwhile)
        attempts, familiar, failures = _guessed(rc, user_id, rows, start, end)
        ips = {s.ip for s in failures}
        scope[_iso_week(end)][user_id] = failures[0].who
        if user_id not in later and not merge:
            continue  # nothing new for this account in this run; only counted for campaign scope
        # A correct password from the user's own IP/network (or followed by his completed sign-in from the same
        # IP) is the user answering an MFA prompt, not the attacker - e.g. after a password reset. An unknown
        # ASN alone proves nothing: Entra logs some MFA interrupts first without network details.
        known_ips = rc.profile(user_id).values("ip", start) | {x.ip for x in _own_device_runs(rc, user_id, start, end)}
        known_nets = {_ip_net(ip) for ip in known_ips}

        def own(s: SignIn) -> bool:
            if (s.asn and s.asn in familiar) or (s.ip and (s.ip in known_ips or _ip_net(s.ip) in known_nets)):
                return True
            # (the sign-in completed from there: by hand, or in the background - by the account's runs of activity,
            # kept as long as the attempts; the background sign-ins themselves go after hours: _signed_in_from)
            return _signed_in_from(rc, user_id, s.ip, s.created - timedelta(minutes=5), s.created + COMPLETED_AFTER)

        accepted = [s for s in attempts if s.error_code in PAST_PASSWORD_CODES and not rc.trusted(s)]
        own_prompts = [s for s in accepted if own(s)]
        past_password = [s for s in accepted if s not in own_prompts]
        # A break-in has no company-registered device behind it and comes from a network the user never used
        # (his own phone/laptop on a new network carries its device id, e.g. a phone on mobile data). Each sign-in by
        # hand, and each run of background sign-ins of the account in the time (as _present counts them: the runs are
        # kept as long as the wrong passwords, the background sign-ins themselves go after hours)
        by_hand = [s for s in attempts if s.success and s.interactive]
        seen = {s.id for s in by_hand}
        runs = [x for x, b, e, _n in rc.runs(user_id) if b <= end and e >= start and x.id not in seen and rc.keep([x])]
        break_ins = [s for s in by_hand + runs if not rc.trusted(s) and not s.device_id and s.asn not in familiar]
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
            factors.append(Factor(10, f"Entra ID Protection flagged {numbered(flagged, 'attempt')} as risky"))
        if tools:
            factors.append(Factor(10, "Attack-tool fingerprints: " + ", ".join(f"{t} x{n}" for t, n in tools.most_common(4))))
        if past_password:
            factors.append(Factor(30, f"Attacker got past the password {numbered(len(past_password), 'time')} "
                                      f"(error {', '.join(sorted({str(s.error_code) for s in past_password}))})"))
        if break_ins:
            factors.append(Factor(30, f"{len(break_ins)} successful sign-in(s) from unfamiliar networks without a known "
                                      f"device during the attack"))
        if not past_password and not break_ins:
            factors.append(Factor(-10, "Every attempt failed at the password (Smart Lockout is blocking)"))
        if locked_out:
            factors.append(Factor(30, f"The person is locked out too: {numbered(len(locked_out), 'sign-in')} from their own "
                                      f"network or device {'was' if len(locked_out) == 1 else 'were'} refused as locked "
                                      f"(50053)"))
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
            fields["Not counted"] = (f"{numbered(len(own_prompts), 'MFA prompt')} from the user's own IP/network "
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
                     + (f" The person was refused {numbered(len(locked_out), 'time')} from their own network or device: the "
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
        out += [t.finding for t in group if not t.plain and t.user_id in later]
        # something new in this run that can change what is said about accounts that were only tried: a wrong password
        # (one of them that signs in as always, or got past the password from its own network, changes nothing - their
        # campaign is said as it was, by the scan that read the attempts)
        if any(t.user_id in users for t in quiet):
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
    one that lies days before the latest, when a backlog is read late.

    Counted are wrong passwords - by hand, and in the background (an app signing in for the person; the history keeps
    those as long as the ones by hand: SignInHistory.purge) - from an address foreign to the account - no office
    network, no device, network or address it used up to a window and an hour before the wrong password (as the scan
    that read it on time knew the account, whichever scan looks at it: never what it began to use closer to it, the
    attacker's own sign-in with a guessed password among that) - that the person did not put right from the same
    address minutes later (a typo on the road). A device with an old password fails from the person's own network or
    device and is not counted. One wrong password Entra lists in both feeds (the same id) is one attempt. What the
    person did meanwhile - put it right, a device of its own on that network - is read from its runs of activity
    (SignInHistory.activity), which hold its background sign-ins as long as the wrong passwords are kept: the verdict
    on a wrong password is the same for the scan on time, one that reads it late and one that looks at it again days
    later, when the background sign-ins themselves are gone.
    A campaign is ``min_accounts`` such accounts within ``window_hours``, or ``network_min_accounts`` from
    one network nobody in the tenant signs in from (a mobile carrier or home provider that colleagues use is never
    that). One alert per campaign and day; High only when an account got past the password from the campaign's
    addresses or networks - one another account was tried from that is no person there itself, or with an attack tool
    (_tied_to_campaign). Where only the account's own wrong password came from, a sign-in is the person whose typo that
    was, or a guess that worked: named, and weighed unless its MFA proves the person (_mfa_not_theirs).

    The campaigns are found in the order of the attempts (_campaigns): one across the tenant begins at the first attempt
    by which a window holds ``min_accounts`` accounts - of the attempts no campaign across the tenant took before, those
    a network's campaign took among them: that campaign is part of it then, taken in whole (its alert merged into this
    one, which says all it said - a break-in from its addresses as well). What follows is its own: on the day it became
    one all of it, whichever attempt the window that made it one began with; past midnight up to a window after its
    first own attempt, while its attempts keep coming at the pace that still makes one (``min_accounts`` within the
    window: one every 2.4 hours by default); after a pause of a window none of it. One of a network begins the same way
    among the attempts in no campaign, and goes on at its own pace (``network_min_accounts``). Its alert is of the day
    it became a campaign. So every attempt is in one alert only; a campaign over
    midnight is one alert, of the day it became one; yesterday's campaign is never counted into today's (nor today's
    into yesterday's), and a few typos the night after a campaign make no second alert of it. A campaign once found
    stays what it was as more is read - more can only follow on to it: what a day's alert says does not depend on how
    the scans read the attempts, nor on when a later scan looks at it again; only something new that bears on it changes
    it. A scan judges again the days whose campaigns what it read can change (a wrong password that came to count -
    also one that settled after the last scan that judged them, however long ago that was -, a success or a proof of
    the person, up to a window and an hour after an attempt), worked out from a pause of a window without an attempt
    that counts before them - a week at most: where wrong passwords that count come without such a pause for longer,
    how that stretch falls into campaigns may shift by hours from one day to the next."""
    cfg = rc.cfg("slow_spray")
    window = duration(cfg, "window_hours", 24, "hours", within="slow_spray", was=float)
    minimum = number(cfg, "min_accounts", 10, within="slow_spray", was=int)
    per_network = number(cfg, "network_min_accounts", 5, within="slow_spray", was=int)
    lowest = min((n for n in (minimum, per_network) if n > 0), default=0)
    if not lowest or window < timedelta(0):
        return []  # (a window below 0 holds nothing - _max_in_window)
    h = rc.history
    # (the oldest sign-in the history keeps, of either kind: there is no day of a campaign before it - a background
    # backlog can reach further back than the sign-ins by hand of a history made just now)
    kept = h.oldest(interactive_only=False)
    if kept is None:
        return []
    # A wrong password counts once it can no longer be put right (TYPO_PUT_RIGHT after it): till then it waits - one
    # scan reading it together with the person's sign-in minutes later never counts it, and an alert raised before
    # that sign-in is read would stay
    settled = rc.now - TYPO_PUT_RIGHT[1]
    # What is owed a judgement: the wrong passwords that settled after the last scan that judged them settled and got
    # its findings into the alert store (RuleContext.settled_line) - however long ago that was: the PC asleep, a long
    # scan interval -, and those of the last hour at least. None: no scan did yet (or this is a run of the rules by
    # itself) - every one is
    mark = rc.settled_line("slow_spray")
    owed = min(settled - SCAN_LAG, mark) if mark is not None else None
    # The days this scan judges: from the day of two windows and an hour before the oldest sign-in by hand or wrong
    # password in the background it read (or before the wrong passwords owed a judgement) - what such a sign-in bears on
    # reaches that far back: the wrong passwords of a window and an hour before it (foreign), and a campaign that went
    # on up to a window after its day - up to the day of the newest wrong password that counts. A re-run of the rules
    # keeps to the windows up to now. (The other background sign-ins a backlog brings do not move it, as everywhere: a
    # wrong password among them is an attempt of its day, judged as one by hand is.)
    oldest = rc.now if rc.rerun else min([settled - SCAN_LAG if owed is None else owed] + [
        s.created for s in rc.new if s.interactive or s.error_code in FAILED_PASSWORD_CODES])
    days = [_day_start(min(max(oldest - 2 * window - SCAN_LAG, kept), settled))]
    # (the days before them a week back at most: where wrong passwords that count come without a pause of a window for
    # longer than that, the days before are not looked at)
    first_day = max(_day_start(min(kept, settled)), _day_start(days[0] - timedelta(days=7)))
    while _period_range(_day(days[-1]))[1] < settled:
        days.append(_period_range(_day(days[-1]))[1] + timedelta(microseconds=1))

    def wrong_passwords(begin: datetime, end: datetime) -> list[SignIn]:
        """Of both kinds, oldest first - one Entra lists in both feeds (the same id) once: the one by hand."""
        one: dict[str, SignIn] = {}
        for s in rc.keep(h.query(begin, end, codes=FAILED_PASSWORD_CODES)):
            if s.user_id and not rc.trusted(s) and (s.id not in one or s.interactive):
                one[s.id] = s
        return sorted(one.values(), key=lambda s: (s.created, s.id))

    read_from = max(days[0] - window, first_day)
    rows = wrong_passwords(read_from, settled)  # (oldest first; read further back below where a campaign needs it)
    if len({s.user_id for s in rows}) < lowest:
        return []
    # Looked at again whenever what it judges changed: a wrong password that came to count since (it settled, or was
    # read late), and anything new of an account it tried or from an address or network it came from (put right, got
    # past the password, proves the person) - whichever scan reads it
    fresh = {s.id for s in rc.new}
    tried, addresses, networks = {s.user_id for s in rows}, {s.ip for s in rows if s.ip}, {s.asn for s in rows if s.asn}
    if not any(s.id in fresh or owed is None or s.created > owed for s in rows) and not any(
            s.user_id in tried or s.ip in addresses or s.asn in networks for s in rc.new):
        return []
    times = [s.created for s in rows]

    def read_back(begin: datetime) -> None:
        """Read the wrong passwords from ``begin`` on as well (the pass begins further back)."""
        nonlocal read_from, rows, times
        if begin < read_from:
            # (the two records of one wrong password can lie on both sides of the line: the one by hand, as in one read)
            one = {s.id: s for s in rows}
            for s in wrong_passwords(begin, read_from):
                if s.created < read_from and (s.id not in one or s.interactive):
                    one[s.id] = s
            rows = sorted(one.values(), key=lambda s: (s.created, s.id))
            times, read_from = [s.created for s in rows], begin

    profiles: dict[str, tuple[AccountProfile, dict[str, datetime]]] = {}
    places: dict[str, dict[str, list[tuple[datetime, datetime]]]] = {}

    def first_use(user_id: str, kind: str, value: Any) -> datetime | None:
        """When the account first signed in with a device, from a network or an address (an IPv6 address by its /64:
        any address in it) - its 30-day profile, which knows that whichever scan asks. None: never."""
        if user_id not in profiles:
            profile, nets = rc.profile(user_id), {}
            for ip in profile.values("ip", rc.now + timedelta(days=3650)):
                if ":" in ip:
                    when, net = profile.first_use("ip", ip), _ip_net(ip)
                    if when is not None and (net not in nets or when < nets[net]):
                        nets[net] = when
            profiles[user_id] = (profile, nets)
        profile, nets = profiles[user_id]
        if not value:
            return None
        return nets.get(value) if kind == "ip" and ":" in value else profile.first_use(kind, value)

    def there(user_id: str) -> dict[str, list[tuple[datetime, datetime]]]:
        """When the account signed in successfully from which address (/64): its runs of activity (begin, end) - every
        successful sign-in of it, the background ones too, as long as its wrong passwords are kept (RuleContext.runs).
        Asked only for an account with a wrong password foreign to it."""
        if user_id not in places:
            by_net: dict[str, list[tuple[datetime, datetime]]] = defaultdict(list)
            for x, b, e, _n in rc.runs(user_id):
                by_net[_ip_net(x.ip)].append((b, e))
            places[user_id] = by_net
        return places[user_id]

    def foreign(s: SignIn) -> bool:
        """No office network, and nothing the account used up to a window and an hour before the sign-in - as the scan
        that read it on time knew the account, whichever scan asks: no device, network or address of it (read late,
        days after it: also what it began to use in the days of the backlog before it - never what came closer to it,
        the attacker's own sign-in with a guessed password among that) -, and no device of its own on that network
        within a window of it."""
        if rc.trusted(s):
            return False
        cut, net = s.created - window - SCAN_LAG, _ip_net(s.ip)

        def used(kind: str, value: Any) -> bool:
            when = first_use(s.user_id, kind, value)
            return when is not None and when < cut

        if used("ip", net) or used("asn", s.asn) or used("device", s.device_id):
            return False
        # (where the account's own devices are within the window is its own as well: the laptop in a hotel - not where
        # one turns up days later, in what a backlog brings along. Before ``cut`` that place is the account's already.
        # Looked for only where the account signed in from that address or network by then at all, with a device it
        # had before ``cut`` - in its runs of activity: a window and an hour either side is longer than any pause in one)
        until = s.created + window + SCAN_LAG
        where = [first_use(s.user_id, "ip", net), first_use(s.user_id, "asn", s.asn)]
        if not any(when is not None and when <= until for when in where) or not profiles[s.user_id][0].devices(cut):
            return True
        return not any(used("device", x.device_id) and (_ip_net(x.ip) == net or (s.asn and x.asn == s.asn))
                       for x in _own_device_runs(rc, s.user_id, cut, until))

    def put_right(s: SignIn) -> bool:
        """A successful sign-in of the account from the same address (/64) within TYPO_PUT_RIGHT of the wrong password:
        a run of activity of it there that reaches into that time (the person's sign-ins there, by hand or in the
        background - kept as long as the wrong password) - looked up by the address and the time (and only where
        the account signed in from that address by then at all)."""
        before, after = TYPO_PUT_RIGHT
        when = first_use(s.user_id, "ip", _ip_net(s.ip))
        if when is None or when > s.created + after:
            return False
        lo, hi = s.created - before, s.created + after
        return any(b <= hi and e >= lo for b, e in there(s.user_id).get(_ip_net(s.ip), ()))

    verdicts: dict[str, bool] = {}

    def counted(begin: datetime, end: datetime) -> list[SignIn]:
        """The wrong passwords that count from ``begin`` to ``end``, oldest first."""
        read_back(max(begin, first_day))
        out = []
        for s in rows[bisect.bisect_left(times, begin):bisect.bisect_right(times, end)]:
            if s.id not in verdicts:
                rc.check_time()
                verdicts[s.id] = foreign(s) and not put_right(s)
            if verdicts[s.id]:
                out.append(s)
        return out

    def busy(pool: list[SignIn], begin: datetime) -> bool:
        """Does a window that ends from ``begin`` on hold ``lowest`` accounts of ``pool`` (oldest first)?"""
        held: Counter = Counter()
        first = 0
        for s in pool:
            held[s.user_id] += 1
            while s.created - pool[first].created > window:
                held[pool[first].user_id] -= 1
                if held[pool[first].user_id] <= 0:
                    del held[pool[first].user_id]
                first += 1
            if s.created >= begin and len(held) >= lowest:
                return True
        return False

    if not busy(counted(days[0] - window, settled), days[0]):
        return []  # (no campaign of a day this scan judges becomes one: none of them is told otherwise)
    # Where the pass begins: after a pause of a window without an attempt that counts - nothing before it can be part
    # of a campaign after it (a campaign ends at a pause of a window - past midnight at one longer than its pace -, and
    # a window holds nothing from before it) -, at the first day judged or before; a week before that at most. But a
    # network's campaigns of one day are one alert, taken in together however long the pause between them (a window
    # shorter than a day): what came earlier on the day the pass begins is read as well
    begin = days[0]
    while begin > first_day:
        before = ([s for s in counted(max(begin - window, first_day), begin) if s.created < begin]
                  or [s for s in counted(max(_day_start(begin), first_day), begin) if s.created < begin])
        if not before:
            break
        begin = max(before[0].created, first_day)
    unused: dict[int, datetime] = {}  # network -> since when somebody here signs in from it (it stays used)

    def hostile(asn: int, since: datetime) -> bool:
        """A network nobody here signed in from before ``since`` (asked when its campaign begins)."""
        if asn in unused and since >= unused[asn]:
            return False
        if h.asn_user_count(asn, since):
            unused[asn] = min(since, unused.get(asn, since))
            return False
        return True

    judged = {_day(day) for day in days}
    found = []
    for c in _campaigns(counted(begin, settled), window, minimum, per_network, hostile):
        day = _day(c.formed)
        if day not in judged or c.part_of is not None:
            continue  # (of a day this scan does not judge; or part of a campaign across the tenant)
        if c.network is None:
            f = _spray_campaign(rc, c.attempts, window, minimum, foreign, day=day,
                                supersedes=sorted({n.key for n in c.taken_in}))
        else:
            f = _spray_campaign(rc, c.attempts, window, per_network, foreign, network=c.network, day=day,
                                key=c.key)
        found.append((f, c.attempts))
    # (two campaigns of one day: one alert, the worst standing for them - the networks both took in are merged into it)
    covers: dict[str, set[str]] = defaultdict(set)
    for f, _ in found:
        covers[f.key].update(f.supersedes)
    out = _one_per_key([(f, len({s.user_id for s in inside}), _episode(
        inside[0].created, inside[-1].created, f"{len({s.user_id for s in inside})} accounts, {len(inside)} wrong "
                                               f"passwords")) for f, inside in found])
    for f in out:
        f.supersedes = list(f.supersedes) + sorted(covers[f.key] - set(f.supersedes))
    return out


@dataclass
class _Campaign:
    """A slow spray's campaign as _campaigns finds it: across the tenant (``network`` None) or of one network."""
    network: int | None
    attempts: list[SignIn]
    formed: datetime         # the attempt by which it became one: its alert is of that day
    first: datetime          # its own first attempt: past midnight it goes on up to a window after it
    taken_in: list["_Campaign"] = field(default_factory=list)  # (across the tenant) the network campaigns part of it
    part_of: "_Campaign | None" = None  # (of a network) the campaign across the tenant that took it in
    key: str = ""            # (of a network) its alert's key
    plain: str = ""          # (of a network) the key of its network and day, before any was taken in

    def goes_on(self, s: SignIn, window: timedelta, least: int) -> bool:
        """Is ``s`` its own: on the day it became a campaign, whatever comes then (the day's campaign) - whichever
        attempt the window that made it one began with, also one a whole window before; past midnight up to a window
        after its first own attempt, while its attempts keep coming at the pace that still makes one (``least``
        accounts within the window) - after a longer pause, what comes is the next day's. After a pause of a window
        nothing is its own, on its day either (a window shorter than a day): nothing before such a pause is part of
        what follows it - slow_spray begins its pass there."""
        pause = s.created - self.attempts[-1].created
        if _day(s.created) == _day(self.formed):
            return pause <= window
        return s.created <= self.first + window and pause <= window / least


def _campaigns(attempts: list[SignIn], window: timedelta, minimum: int, per_network: int,
               hostile: Callable[[int, datetime], bool]) -> list[_Campaign]:
    """The slow spray's campaigns among ``attempts`` (the wrong passwords that count, oldest first), found in their order
    - each is decided by the attempts up to the one that makes it a campaign, and what follows only adds to it: what
    more is read later never changes a campaign found before, nor takes it apart (see slow_spray).

    Across the tenant: the first attempt by which a window holds ``minimum`` accounts among the attempts no campaign
    across the tenant took - where a network's campaign holds some of them, the alert of that campaign is part of this
    one: every network campaign with that alert's key is taken in, whole. Then each attempt that follows on
    (_Campaign.goes_on, at the pace of ``minimum``) is its own. Of one network: the same among the attempts in no
    campaign from that network, ``per_network`` accounts, where nobody here signed in from it up to a window before
    (``hostile``) - while no campaign across the tenant goes on (what comes then is part of that one). The network
    campaigns of one network and day share a key (one alert); one that begins after a campaign across the tenant took in
    the alert of that key has a key of its own: it is not part of that one."""
    out: list[_Campaign] = []
    tenant: _Campaign | None = None
    nets: dict[int, _Campaign] = {}            # network -> its campaign that may go on
    pool: deque[SignIn] = deque()              # the attempts within a window no campaign across the tenant took
    accounts: Counter = Counter()              # ... their accounts
    free: dict[int, deque[SignIn]] = defaultdict(deque)   # network -> its attempts within a window in no campaign
    free_accounts: dict[int, Counter] = defaultdict(Counter)  # ... their accounts
    holder: dict[str, _Campaign] = {}          # attempt id -> the network campaign that holds it
    by_key: dict[str, list[_Campaign]] = defaultdict(list)  # a network alert's key -> its campaigns
    taken_keys: dict[str, int] = defaultdict(int)  # a network and day -> how many of its keys were taken in

    for s in attempts:
        t = s.created
        if tenant is not None:
            if tenant.goes_on(s, window, minimum):
                tenant.attempts.append(s)
                continue
            tenant = None
        while pool and pool[0].created < t - window:
            x = pool.popleft()
            accounts[x.user_id] -= 1
            if accounts[x.user_id] <= 0:
                del accounts[x.user_id]
        pool.append(s)
        accounts[s.user_id] += 1
        if minimum > 0 and len(accounts) >= minimum:
            inside = list(pool)
            keys = list(dict.fromkeys(holder[x.id].key for x in inside if x.id in holder))
            taken_in = [n for key in keys for n in by_key[key]]
            whole = {x.id: x for n in taken_in for x in n.attempts}
            whole.update((x.id, x) for x in inside)
            tenant = _Campaign(None, sorted(whole.values(), key=lambda x: (x.created, x.id)), formed=t,
                               first=inside[0].created, taken_in=taken_in)
            for n in taken_in:
                n.part_of = tenant
                if nets.get(n.network) is n:
                    del nets[n.network]
            for key in keys:
                taken_keys[by_key[key][0].plain] += 1
            out.append(tenant)
            pool.clear()
            accounts.clear()
            for asn in {x.asn for x in inside if x.asn}:
                free[asn] = deque(x for x in free[asn] if x.id not in whole)
                free_accounts[asn] = Counter(x.user_id for x in free[asn])
            continue
        n = nets.get(s.asn) if s.asn else None
        if n is not None:
            if n.goes_on(s, window, per_network):
                n.attempts.append(s)
                holder[s.id] = n
                continue
            del nets[s.asn]
        if not s.asn or per_network <= 0:
            continue
        q, held = free[s.asn], free_accounts[s.asn]
        while q and q[0].created < t - window:
            x = q.popleft()
            held[x.user_id] -= 1
            if held[x.user_id] <= 0:
                del held[x.user_id]
        q.append(s)
        held[s.user_id] += 1
        if len(held) >= per_network and hostile(s.asn, q[0].created - window):
            plain = f"slowspray|AS{s.asn}|{_day(t)}"
            taken = taken_keys[plain]
            # (the day stays last in the key, as in every alert's)
            n = _Campaign(s.asn, list(q), formed=t, first=q[0].created, plain=plain,
                          key=plain if not taken else f"slowspray|AS{s.asn}-{taken + 1}|{_day(t)}")
            by_key[n.key].append(n)
            nets[s.asn] = n
            holder.update((x.id, n) for x in q)
            q.clear()
            held.clear()
            out.append(n)
    return out


def _spray_campaign(rc: RuleContext, fails: list[SignIn], window: timedelta, threshold: int,
                    foreign: Callable[[SignIn], bool], network: int | None = None, day: str = "",
                    supersedes: Iterable[str] = (), key: str = "") -> Finding:
    """The alert about a slow spray (see slow_spray): the whole tenant, or one network nobody here signs in from - of
    ``day``, the day it became a campaign (that of its last attempt where none is given). ``supersedes``: the alerts of
    the network campaigns it took in (their attempts are among ``fails``); ``key``: a network campaign's own key."""
    h = rc.history
    users = sorted({s.user_id for s in fails})
    ips, nets = {s.ip for s in fails}, {s.asn for s in fails if s.asn}
    countries = Counter(s.country for s in fails if s.country)
    began = fails[0].created
    # (within a window - or, where it went on after that window on its day or took in a network's campaign that began
    # before its own window, as long as all of it took)
    hours = max(int(window.total_seconds() // 3600),
                math.ceil((max(s.created for s in fails) - began).total_seconds() / 3600))
    # Past the password (signed in, or stopped only after it) from one of the campaign's addresses, or from one of its
    # networks nobody here signs in from (nobody had up to a window before its first attempt - whichever scan asks) -
    # on no device and no network the account knows. Up to a window after its last attempt: read late, what its
    # addresses did days later belongs to that day's campaign, if any
    hostile_nets = {asn for asn in nets if not h.asn_user_count(asn, began - window)}
    until = min(rc.now, max(s.created for s in fails) + window)
    # (from a window before the campaign: what proves a person at one of its addresses - see below)
    since = began - window
    # The successful sign-ins in the background by their runs of activity - each run by its first sign-in, its device,
    # network and MFA -, never as rows: the runs are kept as long as the attempts, the sign-ins themselves go after
    # hours, and what proves a person (or puts a sign-in right) is what the scan on time, one that reads it late and
    # one that looks at it again days later all find. (A run that overlaps the time holds a sign-in in it: it lasts
    # longer than any pause in a run.) The rest as rows: what went after hours of it can only make less of a campaign
    reach = {x.id: x for x in rc.keep(h.signins_from(since, until, ips, hostile_nets))
             if x.user_id and not rc.trusted(x) and (x.interactive or not x.success)}
    for x, _b, _e, _n in h.activity_from(since, until, ips, hostile_nets):
        if x.id not in reach and x.user_id and not rc.trusted(x) and rc.keep([x]):
            reach[x.id] = x
    reach = sorted(reach.values(), key=lambda x: (x.created, x.id))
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
    # (rotating proxies: once so, always so - an attacker who uses his addresses again later must not make the campaign
    # worth less: the older, higher verdict would stay, without the accounts and break-ins that came since)
    held, addresses, rotating = set(), set(), False
    for n, s in enumerate(fails, 1):
        held.add(s.user_id)
        addresses.add(s.ip)
        rotating = rotating or (len(held) >= threshold and len(addresses) >= 5 and len(addresses) >= 0.8 * n)
    if rotating:
        still = len(ips) >= 0.8 * len(fails)
        factors.append(Factor(5, f"About one attempt per address{'' if still else ' at first'}: rotating proxies"))
    flagged = sum(1 for s in fails if s.risk_during in ("medium", "high"))
    if flagged:
        factors.append(Factor(10, f"Entra ID Protection flagged {numbered(flagged, 'attempt')} as risky"))
    tools = Counter(rc.assessor.suspicious_agent(s) for s in fails if rc.assessor.suspicious_agent(s))
    if tools:
        factors.append(Factor(10, "Attack-tool fingerprints: " + ", ".join(f"{t} x{n}" for t, n in tools.most_common(4))))
    if taken:
        factors.append(Factor(30, f"{numbered(len(winners), 'account')} got past the password from the campaign's addresses or "
                                  f"networks: {linkify.cut_list(winners, 200)}"))
    if with_mfa:
        factors.append(Factor(0, f"Signed in with MFA from where only their own wrong password came from: "
                                 f"{linkify.cut_list(with_mfa, 200)} - most likely the person, whose typo that was; not "
                                 f"counted as a break-in: who only guessed the password cannot complete MFA"))
    # (weighed only where nobody got in from the campaign: a break-in makes the alert High already - and where one of
    # them turns out tied to the campaign later, a break-in itself, the alert must not come out lower than before: what
    # says it would be dropped for the older verdict - radar.alerts keeps the higher one)
    own_retry = 0 if taken else SPRAY_OWN_RETRY
    above = " (a break-in makes it High already)" if taken else ""
    if without and not any(retried[who][1] for who in without):
        factors.append(Factor(own_retry, f"The right password, with no MFA done, from where only their own wrong "
                                         f"password came from: {linkify.cut_list(without, 200)} - the person whose "
                                         f"typo that was, or a guess that worked on another try; the address "
                                         f"alone cannot tell them apart{above}"))
    elif without:
        # (an MFA that may be the guesser's own proves no more than none: said why, once - the date is in it)
        named = "; ".join(f"{who} {retried[who][1]}" if retried[who][1] else f"{who} ({retried[who][0]})"
                          for who in without[:5])
        factors.append(Factor(own_retry, f"The right password from where only their own wrong password came "
                                         f"from, and nothing that proves the person: {named} - the person whose "
                                         f"typo that was, or a guess that worked on another try (whoever has the "
                                         f"password can set up an MFA method of his own); neither the address "
                                         f"nor that MFA can tell them apart{above}"))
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
    day = day or _day(max(s.created for s in fails))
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
        key=key or f"slowspray|{f'AS{network}' if network else 'tenant'}|{day}", rule_id="slow_spray",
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
        supersedes=list(supersedes),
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


COMPLETED_AFTER = timedelta(minutes=30)  # a sign-in completed this soon after a round of MFA prompts came of them


def mfa_fatigue(rc: RuleContext) -> list[Finding]:
    cfg = rc.cfg("mfa_fatigue")
    window = duration(cfg, "window_minutes", 60, "minutes", within="mfa_fatigue", was=float)
    minimum = number(cfg, "min_denials", 3, within="mfa_fatigue", was=int)
    denials = [s for s in rc.new if s.error_code == MFA_DENIED_CODE and s.user_id]
    completed = [s for s in rc.new if s.user_id and s.success and s.ip]  # (what may complete a round of prompts)
    if not denials and not completed:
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
    # An account with something new is judged on its whole day as the history holds it (RuleContext.span) - its rounds
    # of prompts of the day, and the sign-in completed after one (up to COMPLETED_AFTER after its last prompt),
    # whichever scan read it
    start, end = min(rc.span(group, reach) for group, reach in (
        (denials, window), (completed, window + COMPLETED_AFTER)) if group)
    accounts = {s.user_id for s in denials + completed}
    found = []
    for user_id in rc.history.candidates(start, end, (MFA_DENIED_CODE,), "user_id", minimum):
        if user_id not in accounts:
            continue  # (nothing new: as an earlier scan judged it)
        rc.check_time()
        rows = rc.keep(rc.history.query(start, end, user_id=user_id, codes=(MFA_DENIED_CODE,)))
        # each round of prompts by itself - read late (days with the PC off), Tuesday's as well as Friday's (_attacks)
        for attack in _attacks(rows, window, minimum):
            count, window_rows = attack.count, attack.window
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
            # prompts). From anywhere else it is whoever kept asking, let in by a tap on "Approve". Up to
            # COMPLETED_AFTER after the round's LAST prompt, from where that came (_Attack.until): a round that goes on
            # for hours and then gets in got in, whatever its busiest hour was
            final = max(last, attack.part[-1], key=lambda x: x.created)
            done = rc.history.query(min(first.created, attack.part[0].created),
                                    max(last.created + COMPLETED_AFTER, attack.until(COMPLETED_AFTER)),
                                    user_id=user_id, ip=final.ip, success=True)
            mine = next((w for w in (_own_place(rc, x, rc.assessor.familiar_before(first)) for x in done) if w), "")
            got_in = bool(done) and not mine
            if mine:
                extra.append(Factor(-15, f"The sign-in was completed from the same address afterwards - the account's "
                                         f"own ({mine})"))
            elif got_in:
                extra.append(Factor(15, f"The sign-in was completed from the same address afterwards ({final.ip}), which "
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
                         + (f"The sign-in was then completed from {final.ip}: somebody got in. " if got_in else "")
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
    min_km = number(cfg, "min_distance_km", 500, within="impossible_travel", was=float)
    max_kmh = number(cfg, "max_speed_kmh", 900, within="impossible_travel", was=float)
    lookback = duration(cfg, "lookback_hours", 24, "hours", within="impossible_travel", was=float)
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
        # VPN or hosting network stays one: ignoring those would drop real alerts.)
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
    allowed = rc.once("new_country.allowed_countries", lambda: {c.strip().upper() for c in texts(
        cfg, "allowed_countries", [], within="new_country", empty=False)})
    if allowed and s.country not in allowed:
        return 55, f"{s.country} is not on the list of allowed countries"
    baseline = rc.countries(s.user_id, s.created, interactive_only)
    if sum(baseline.values()) < number(cfg, "min_baseline_signins", 5, within="new_country", was=int) or s.country in baseline:
        return None
    return 35, f"First sign-in from {s.country} (usually {', '.join(c for c, _ in baseline.most_common(5))})"


def _first_of_the_day(rc: RuleContext) -> list[SignIn]:
    """The first sign-ins from a country new to their account on a day an account has a new sign-in Entra rated on: its
    risky_signin alert of the day is judged again from the whole day, and the country's first sign-in in it is that
    alert's (fold_same_signin) - found again with it, as one scan reading both finds it."""
    interactive_only = not bool(rc.cfg("new_country").get("include_non_interactive", False))
    days = {(s.user_id, _day(s.created)) for s in rc.new if s.user_id and s.success
            and (RISK_LEVELS.get(s.risk_during, 0) or RISK_LEVELS.get(s.risk_aggregated, 0) or s.risk_state == "confirmedCompromised")}
    found = []
    for user_id, day in sorted(days):
        begin, end = _period_range(day)
        end = min(end, rc.now)
        before = rc.countries(user_id, begin, interactive_only)
        if not set(rc.countries(user_id, end, interactive_only)) - set(before):
            continue  # (no country new that day: nothing read)
        rows = rc.keep(rc.history.query(begin, end, user_id=user_id, success=True, interactive_only=interactive_only))
        firsts: dict[str, SignIn] = {}
        for s in sorted(rows, key=lambda x: (x.created, x.id)):
            if s.country and s.country not in before and s.country not in firsts and _new_country_verdict(rc, s):
                firsts[s.country] = s
        found += firsts.values()
    return found


def new_country(rc: RuleContext) -> list[Finding]:
    out, seen = [], set()
    for s in sorted(rc.new + ([] if rc.rerun else _first_of_the_day(rc)), key=lambda x: x.created):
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
            supersedes=_background_handed_over(rc, s),
        ))
    return out


def _background_handed_over(rc: RuleContext, s: SignIn) -> list[str]:
    """The background rule's alert that new_country's alert for ``s`` takes the place of (Finding.supersedes): the one
    about the account and the country, when the background rule hands that country over to new_country for ``s`` - the
    person signed in by hand there within the hour of the first background sign-in from there (_handed_over, asked
    as the background rule asks it). A scan that read the background sign-ins before ``s`` raised their alert at once;
    the store merges it into new_country's: one reminder, as when one scan reads both (and the background rule raises
    none). Outside that hour, nothing: both alerts stand. (Only a country new to the account gets here - seldom.)"""
    counted = _background_counter(rc)
    rows = sorted((x for x in rc.keep(rc.history.query(s.created - 2 * SCAN_LAG, s.created + SCAN_LAG,
                                                        user_id=s.user_id, success=True))
                   if x.country == s.country and counted(x)), key=lambda x: (x.created, x.id))
    # the first background sign-in from there: one more than an hour before ``s`` leaves ``s`` outside its hour
    if not rows or rows[0].created < s.created - SCAN_LAG:
        return []
    first = rows[0].created
    min_baseline = number(rc.cfg("new_country_background"), "min_baseline_signins", 5, within="new_country_background",
                          was=int)
    if not _background_country_new(rc, s.user_id, s.country, first, min_baseline, {}) or not _handed_over(
            rc, s.user_id, s.country, first - SCAN_LAG, min(rc.now, first + SCAN_LAG), rows):
        return []
    return [f"country-bg|{s.user_id}|{s.country}"]


OWN_DEVICE = "Known device of the user"
APP_SERVER_NETWORKS = ("cloud", "hosting")  # where applications run that act for the people who use them
OWN_NETWORKS = ("User's usual network", "Habitual network of the user")


def _device_elsewhere(rc: RuleContext, s: SignIn, first: datetime, last: datetime) -> tuple[SignIn, datetime] | None:
    """The same device active in another country at a time it cannot have been in both: at or after its first
    sign-in here, or so shortly before that no journey covers the distance. (Its activity there, and when.)"""
    max_kmh = number(rc.cfg("impossible_travel"), "max_speed_kmh", 900, within="impossible_travel", was=float)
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
        minimum = number(rc.cfg("new_country_background"), "app_server_min_accounts", 3, within="new_country_background", was=int)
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


def _background_counter(rc: RuleContext) -> Callable[[SignIn], bool]:
    """Which sign-ins the background rule counts: successful background sign-ins of an account, located - not on an
    office network, not on a machine whose place is not the person's, not a service's own."""
    from . import presence

    def counted(s: SignIn) -> bool:
        return bool(s.success and not s.interactive and s.user_id and s.country and not rc.trusted(s)
                    and not rc.on_virtual_host(s) and presence.device_class(s) != presence.SERVICE)
    return counted


def _background_country_new(rc: RuleContext, user_id: str, country: str, first: datetime, min_baseline: int,
                            known: dict[str, list]) -> bool:
    """Whether the country is new to the account at ``first`` - the first background sign-in from there - and the
    account known well enough to tell. ``known``: account -> (the first sign-in it was worked out for, its countries
    before, where its runs were - worked out only when the country is not among the first -, the hour before and the
    30 days before that), kept for the next country of the account within the hour."""
    # What the account did before the first of these sign-ins - also when they are read late. Countries that begin
    # within the hour share it; read late, Friday's country is judged with the days up to Friday, not with what was
    # known before Tuesday's.
    if user_id not in known or abs(first - known[user_id][0]) > timedelta(hours=1):
        before, since = first - timedelta(hours=1), first - timedelta(days=30)
        known[user_id] = [first, rc.countries(user_id, before, False), None, before, since]
    _first, baseline, active_in, before, since = known[user_id]
    if sum(baseline.values()) < min_baseline or country in baseline:
        return False
    if active_in is None:  # (the activity record: only for a country the sign-ins do not know - seldom)
        runs = rc.runs(user_id) if since >= rc.now - timedelta(days=31) else rc.history.activity(since, before, user_id)
        active_in = known[user_id][2] = {x.country for x, b, e, _n in runs  # (the runs overlapping the 30 days before)
                                         if b <= before and e >= since and x.country and not rc.on_virtual_host(x, b)}
    return country not in active_in


# how far back the background rule looks for the first sign-ins of the activity a scan reads more of (the background
# sign-ins themselves are kept only non_interactive_retention_hours: what is gone is not found anyway)
BACKGROUND_EPISODE = timedelta(hours=24)


def _background_episode(rc: RuleContext, user_id: str, country: str, first: datetime) -> bool:
    """Is the country in the account's baseline at ``first`` (the first background sign-in from there this scan
    judges) only through what it did there within BACKGROUND_EPISODE before - its own activity there, read by a scan
    before this one? Then that activity may be what this belongs to: new_country_background judges it from its first
    sign-in (a cheap look first: a country the account knew before that is passed over without reading anything)."""
    hour = first - timedelta(hours=1)
    return country in rc.countries(user_id, hour, False) and country not in rc.countries(
        user_id, hour - BACKGROUND_EPISODE, False)


def new_country_background(rc: RuleContext) -> list[Finding]:
    """Background activity (no sign-in by hand) from a country the account was not seen in: a phone or laptop
    travelling - or a sign-in token of the account in use somewhere else. new_country only sees sign-ins by hand
    (unless it is set to include background sign-ins). Raised by the scan that reads it; a sign-in by hand there
    within the hour after the first of them that a later scan reads gets new_country's alert, which takes the place of
    this one (_background_handed_over). The alert is about the activity from its first background sign-in there on -
    what scans before this one read of it as well, as long as the history keeps it (_background_episode): scans every
    10 minutes and one scan reading it all make the same alert of it."""
    cfg = rc.cfg("new_country_background")
    min_baseline = number(cfg, "min_baseline_signins", 5, within="new_country_background", was=int)
    counted = _background_counter(rc)
    groups: dict[tuple[str, str], list[SignIn]] = defaultdict(list)
    for s in rc.new:
        if counted(s):
            groups[(s.user_id, s.country)].append(s)
    out = []
    known: dict[str, list] = {}  # (see _background_country_new)
    for (user_id, country), items in groups.items():
        rc.check_time()
        first_new = min(x.created for x in items)
        if _background_country_new(rc, user_id, country, first_new, min_baseline, known):
            # A country new to the account (seldom): its background sign-ins from there as the history holds them -
            # what scans before this one read as well (the first of them lies at most an hour before what is judged:
            # the country is no baseline of the hour before) -, as one scan reading them all judges them
            reach = first_new - SCAN_LAG
        elif _background_episode(rc, user_id, country, first_new):
            # ... or in the account's baseline through the very activity this is part of: its first background sign-ins
            # from there an hour or more before (a scan every 10 minutes reads the activity of 10:00 to 11:30 in
            # portions) - judged from the first of them, as one scan reading them all judges them (below)
            reach = first_new - BACKGROUND_EPISODE
        else:
            continue
        held = {x.id: x for x in rc.keep(rc.history.query(reach, rc.now, user_id=user_id, success=True))
                if counted(x) and x.country == country}
        items = sorted({**held, **{x.id: x for x in items}}.values(), key=lambda x: (x.created, x.id))
        if not _background_country_new(rc, user_id, country, items[0].created, min_baseline, known):
            continue
        first, _first, baseline = items[0], known[user_id][0], known[user_id][1]
        # signed in by hand from there as well about then - by the time a scan saw this on time, not days later in
        # what a backlog brings along -, and new_country reports that: its alert (which takes the place of this one
        # where a scan raised it before that sign-in was read - _background_handed_over)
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
            summary=(f"{numbered(len(items), 'background sign-in')} of {s.who} from {s.location} on {linkify.cut_list(devices, 80)}, "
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

    watch = duration(rc.cfg("new_country_background"), "watch_hours", 48, "hours", within="new_country_background", was=float)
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
    allowed = UserMatcher(texts(rc.cfg("legacy_auth"), "allowed_users", [], within="legacy_auth"))

    def entry(s: SignIn) -> tuple[tuple, SignIn] | None:
        if not s.success or s.client_app.lower() not in LEGACY_CLIENT_APPS or s.upn in allowed:
            return None
        pin = rc.pin_for(s.upn)
        if pin is not None and (s.ip in pin[1] or rc.rule_on("pinned_accounts")):
            return None  # expected from its pinned IP; from anywhere else the pinned_accounts rule reports it
        return (s.user_id or s.who, s.client_app, _day(s.created)), s

    groups = _whole_days(rc, entry, success=True)  # (the day's alert from the whole day)
    out = []
    for (user, client, day), items in groups.items():
        s, a = _best([(x, rc.assessor.assess(x, 45, f"Legacy protocol {client} (cannot enforce MFA)", floor=35,
                                             floor_reason="a protocol without MFA stays worth knowing wherever it is used"))
                      for x in items])
        out.append(_scored(
            a, key=f"legacy|{user}|{client}|{day}", rule_id="legacy_auth",
            title=f"Legacy authentication ({client}): {s.who}",
            summary=(f"{numbered(len(items), 'successful sign-in')} for {s.who} using {client}, which cannot enforce MFA, "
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
    def entry(s: SignIn) -> tuple[tuple, SignIn] | None:
        pin = rc.pin_for(s.upn)
        if not s.success or pin is None or s.ip in pin[1]:
            return None
        return (s.user_id or s.who, s.ip, _day(s.created)), s

    groups = _whole_days(rc, entry, success=True)  # (the day's alert from the whole day)
    out = []
    for (user, ip, day), items in groups.items():
        first = items[0]
        allowed = ", ".join(rc.pin_for(first.upn)[0]) or "(none)"
        clients = ", ".join(sorted({s.client_app or "-" for s in items}))
        out.append(Finding(
            key=f"pinned|{user}|{ip}|{day}", rule_id="pinned_accounts", severity=Severity.HIGH, score=85,
            title=f"Pinned account used from unexpected IP: {first.who}",
            summary=(f"{first.who} signed in {numbered(len(items), 'time')} from {ip} ({first.location}) via {clients} "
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
    allowed = UserMatcher(texts(rc.cfg("device_code"), "allowed_users", [], within="device_code"))

    def entry(s: SignIn) -> tuple[tuple, SignIn] | None:
        # Only the authentication itself; token refreshes of a device-code session carry
        # originalTransferMethod=deviceCodeFlow too (e.g. Teams Rooms) and would be pure noise.
        protocol = s.auth_protocol.lower()
        if protocol == "ropc" and s.client_app.lower() in LEGACY_CLIENT_APPS:
            return None  # legacy auth is logged as ROPC; covered by legacy_auth / pinned_accounts
        if protocol in ("devicecode", "ropc") and s.success and s.upn not in allowed:
            return (s.user_id or s.who, protocol, _day(s.created)), s
        return None

    groups = _whole_days(rc, entry, success=True)  # (the day's alert from the whole day)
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
            summary=(f"{s.who} completed {numbered(len(items), what.lower() + ' sign-in')} to "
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
    lookback = duration(cfg, "lookback_hours", 24, "hours", within="session_theft", was=float)
    max_kmh = number(rc.cfg("impossible_travel"), "max_speed_kmh", 900, within="impossible_travel", was=float)
    # Per session and day keep the closest-in-time cross-country/cross-device pair: it decides "simultaneous" vs
    # "travel". A session can live for weeks: each day it is used from two places is a finding of that day.
    pairs: dict[tuple[str, str], tuple[float, SignIn, SignIn]] = {}
    # Microsoft back-end services (e.g. 'Olympus') use the session on the user's behalf: never a second device.
    # Nor are the tokens a device-code sign-in gave the machine that asked for it - that sign-in continuing,
    # judged by the device_code rule (the approving device's session often carries them).
    new = [s for s in rc.new if s.success and s.session_id and s.user_id and s.country and not rc.trusted(s)
           and not s.ms_backend and not rc.device_code_flow(s)]
    # A session with something new is judged on the days of its pairs as the history holds them - each day's closest
    # pair among all its uses, whichever scan read which side -: from the beginning of the day of the earliest first
    # side a new sign-in can have (the lookback before it). Its sign-ins are read once (a backlog of days brings
    # thousands of one session), and looked at closely only when the session was used from more than one country at all.
    begin: dict[str, datetime] = {}
    for s in new:
        b = _day_start(s.created - lookback)
        begin[s.session_id] = min(begin.get(s.session_id, b), b)
    until = max([rc.now] + [s.created for s in new]) + timedelta(minutes=5)
    for session_id, since in begin.items():
        rc.check_time()
        rows = [o for o in rc.session_signins(session_id, since - lookback, until) if o.country]
        if len({o.country for o in rows}) < 2:
            continue
        rows = [o for o in rows if not rc.trusted(o) and not o.ms_backend and not rc.device_code_flow(o)]
        by_country: dict[str, tuple[list[datetime], list[SignIn]]] = {}
        for o in rows:
            times, signins = by_country.setdefault(o.country, ([], []))
            times.append(o.created)
            signins.append(o)
        judged = {s.id for s in rc.keep(rows)}
        for s in rows:
            if s.created < since or not s.user_id or s.id not in judged:
                continue
            # the closest other side within the hours before it (or minutes after): in each other country the nearest
            # use before and after it (one device: the same device id on both sides. Two sides without one are not
            # "the same device" - a cookie stolen from an unmanaged computer is replayed on another unmanaged one)
            start, end = s.created - lookback, s.created + timedelta(minutes=5)
            best: tuple[float, datetime, SignIn] | None = None
            for country, (times, signins) in by_country.items():
                if country == s.country:
                    continue
                at = bisect.bisect_left(times, s.created)
                for side in (range(at - 1, bisect.bisect_left(times, start) - 1, -1),
                             range(at, bisect.bisect_right(times, end))):
                    o = next((signins[j] for j in side if not (signins[j].device_id
                                                               and signins[j].device_id == s.device_id)), None)
                    if o is None:
                        continue
                    gap = abs((o.created - s.created).total_seconds())
                    if best is None or (gap, o.created) < best[:2]:
                        best = (gap, o.created, o)
            if best is None:
                continue
            gap, _when, o = best
            # the day of the pair is the day of its first sign-in: the same pair seen from either side has one day
            day = _day(min(s.created, o.created))
            if _period_range(day)[0] < since:
                continue  # (a day whose pairs are not all in view: as the scan that read them judged it)
            key = (session_id, day)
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


def _signed_in_from(rc: RuleContext, user_id: str, ip: str, start: datetime, end: datetime) -> bool:
    """Did the account sign in successfully from this address between ``start`` and ``end``? Its sign-ins by hand as
    they are, its background ones by its runs of activity there (RuleContext.runs: a run that overlaps the time - as
    _present reads them). Both are kept as long as the sign-ins by hand; the background sign-ins themselves go after
    hours (SignInHistory.purge): the same answer for the scan on time, one that reads it late and one that judges it
    again days later."""
    if not (user_id and ip):
        return False
    if rc.history.query(start, end, user_id=user_id, ip=ip, success=True, interactive_only=True, limit=1):
        return True
    return any(x.ip == ip and b <= end and e >= start for x, b, e, _n in rc.runs(user_id))


def _completed(rc: RuleContext, s: SignIn) -> bool:
    """The person completed the stopped sign-in ``s``: the account signed in successfully from the same address from 5
    minutes before it up to COMPLETED_AFTER after it (_signed_in_from) - an ordinary MFA prompt, not somebody else."""
    return _signed_in_from(rc, s.user_id, s.ip, s.created - timedelta(minutes=5), s.created + COMPLETED_AFTER)


def _settle_minutes(rc: RuleContext) -> timedelta:
    """How long after an attempt password_not_completed judges it (settle_minutes): till then it may be completed."""
    return duration(rc.cfg("password_not_completed"), "settle_minutes", 15, "minutes", within="password_not_completed",
                    was=float)


def password_not_completed(rc: RuleContext) -> list[Finding]:
    """Password accepted but MFA/Conditional Access stopped the sign-in, in an unfamiliar context."""
    cfg = rc.cfg("password_not_completed")
    settle = _settle_minutes(rc)
    window = duration(cfg, "window_hours", 3, "hours", within="password_not_completed", was=float)
    # Re-evaluate a settled window every run (dedup by key): an attempt is judged once settle_minutes are over. A
    # completion from the same place up to COMPLETED_AFTER after it clears it - one that comes after a scan raised the
    # alert leaves that alert standing (RADAR never takes one back), and no later scan counts the attempt again. What
    # was read late (after a weekend off) is older than the window: from the oldest such sign-in on. And what a scan
    # read before it settled is owed to the next scan, however late that comes - the PC asleep overnight, RADAR closed
    # over the weekend: from the line up to where the scans before judged the attempts settled (RuleContext.owed_from;
    # as far back as the history keeps them, retention_days)
    settled = rc.now - settle
    start = rc.owed_from("password_not_completed", rc.window_start(window, reach=timedelta(0), interactive_only=True))
    candidates = rc.keep(rc.history.query(start, settled, success=False, interactive_only=True))

    def judged(s: SignIn) -> tuple[SignIn, Assessment] | None:
        rc.check_time()
        if not s.user_id or rc.trusted(s) or not password_proven(s):
            return None
        if _completed(rc, s):
            return None  # the user completed the sign-in from the same place: ordinary MFA prompt
        familiar_net = s.asn in rc.profile(s.user_id).asns(s.created) if s.asn else False
        # countries of ALL the user's successful sign-ins (the phone's background sign-ins on holiday count)
        familiar_cc = s.country in (set(rc.countries(s.user_id, s.created, True))
                                    | rc.profile_countries(s.user_id, s.created))
        if familiar_net and familiar_cc:
            return None
        extra = []
        # successful sign-ins of the user from the same IP - also AFTER the attempt (the phone keeps using the holiday
        # Wi-Fi): that IP is the user's location. An attacker would need successes from there, which other rules flag.
        # Anybody's up to when the attempt is judged on time (settle_minutes after it, at least the attempt's own time:
        # a settle below 0 judges it at once); later ones only of the user's
        # own devices (one with a device id: its runs of activity, background sign-ins included) - a success from there
        # without one hours later may be the attacker who got in at last, no proof of the person's location: a scan
        # that reads it late, or judges the day again, does not take the attacker's success for the person's
        known_ips = rc.profile(s.user_id).values("ip", s.created + max(settle, timedelta(0))) | {
            x.ip for x in _own_device_runs(rc, s.user_id, s.created, rc.now)}
        if s.ip and (s.ip in known_ips or _ip_net(s.ip) in {_ip_net(i) for i in known_ips}):
            extra.append(Factor(-30, "The user's own devices sign in successfully from this IP "
                                     "(the user's location, e.g. holiday Wi-Fi)"))
        if s.error_code == 53003:
            extra.append(Factor(10, "Blocked by Conditional Access after the password was accepted"))
        if s.untrusted_networks:
            extra.append(Factor(15, "Matched named location: " + ", ".join(s.untrusted_networks)))
        if not familiar_cc:
            extra.append(Factor(10, f"Country {s.country or '?'} not seen for this user"))
        # (the day's alert: what it proved on its earlier attempts does not count against this one - rc.judged_for)
        with rc.judged_for(f"pwok|{s.user_id}|{_day(s.created)}"):
            return s, rc.assessor.assess(s, 35, f"Correct password, sign-in stopped ({s.error_code}: "
                                                f"{s.failure_reason[:60]})", extra)

    groups: dict[tuple, list[tuple[SignIn, Assessment]]] = defaultdict(list)
    for s in candidates:
        item = judged(s)
        if item is not None:
            groups[(s.user_id, _day(s.created))].append(item)
    if not rc.rerun:
        # the day's alert from the whole day: its settled attempts before the window, read by this scan or before
        for (user, day), items in groups.items():
            begin, end = _period_range(day)
            seen = {s.id for s, _ in items}
            for s in rc.keep(rc.history.query(begin, min(end, settled, start), user_id=user, success=False,
                                              interactive_only=True)):
                item = None if s.id in seen else judged(s)
                if item is not None:
                    items.append(item)
            items.sort(key=lambda x: (x[0].created, x[0].id))
    out = []
    for (user, day), items in groups.items():
        s, a = _best(items)
        signins = [x for x, _ in items]
        out.append(_scored(
            a, key=f"pwok|{user}|{day}", rule_id="password_not_completed",
            title=f"Correct password used, sign-in not completed: {s.who}",
            summary=(f"{numbered(len(signins), 'sign-in attempt')} for {s.who} from {', '.join(sorted({x.location for x in signins}))} "
                     f"passed the password check but {'was' if len(signins) == 1 else 'were'} stopped by MFA / "
                     f"Conditional Access and never completed. "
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


def _tool_failures_of_the_day(rc: RuleContext, ip: str, day: str, new: list[SignIn]) -> list[SignIn]:
    """The failed sign-ins by a tool from ``ip`` on ``day`` - those this run judges (``new``) and those the history
    holds from the scans before: they are counted for the address and day, whichever scan read them (two read now and
    two read before are four). Oldest first."""
    seen = {s.id for s in new}
    stored = rc.history.query(min(s.created for s in new) - timedelta(days=1),
                              max(s.created for s in new) + timedelta(days=1), ip=ip, success=False,
                              interactive_only=True)
    earlier = [s for s in rc.keep(stored) if s.id not in seen and _day(s.created) == day
               and s.client_app.lower() not in LEGACY_CLIENT_APPS and rc.assessor.suspicious_agent(s)]
    return sorted(new + earlier, key=lambda s: s.created)


def attack_tooling(rc: RuleContext) -> list[Finding]:
    """Interactive sign-ins sent by HTTP libraries / attack tools instead of a browser or Office app. Failures count for
    the address and day, whichever scan read them."""
    minimum = number(rc.cfg("attack_tooling"), "min_failures", 3, within="attack_tooling", was=int)
    failures: dict[tuple, list[SignIn]] = defaultdict(list)

    def tool(s: SignIn) -> bool:
        # SaaS integrations refresh tokens with library agents; legacy auth shows up as BAV2ROPC
        return s.interactive and s.client_app.lower() not in LEGACY_CLIENT_APPS and bool(rc.assessor.suspicious_agent(s))

    for s in rc.new:
        if tool(s) and not s.success and s.ip:
            failures[(s.ip, _day(s.created))].append(s)
    # (a success: the day's alert of the account from the whole day)
    successes = _whole_days(rc, lambda s: ((s.user_id or s.who, _day(s.created)), s) if s.success and tool(s) else None,
                            success=True, interactive_only=True)
    out = []
    for (user, day), items in successes.items():
        s, a = _best([(x, rc.assessor.assess(x, 40, "Successful interactive sign-in by a script/tool")) for x in items])
        out.append(_scored(
            a, key=f"tool-ok|{user}|{day}", rule_id="attack_tooling",
            title=f"Sign-in by attack tool / script succeeded: {s.who}",
            summary=(f"{numbered(len(items), 'interactive sign-in')} for {s.who} succeeded with user agent "
                     f"'{s.user_agent[:80]}' from {s.location} ({s.ip}). Assessment: {a.top_reasons()}."),
            occurred_at=min(x.created for x in items),
            fields={"User": s.who, "User agent": s.user_agent[:200]},
            evidence=_evidence(items),
            recommendation="Unless this is a known automation account, treat as compromised: revoke sessions and "
                           "reset the password.",
            links=_user_links(s),
        ))
    for (ip, day), items in failures.items():
        items = _tool_failures_of_the_day(rc, ip, day, items)
        if len(items) < minimum:
            continue
        users = {x.user_id or x.upn for x in items}
        s = items[0]
        a = rc.assessor.assess(s, 30, "Failed sign-ins sent by a script/tool",
                               [Factor(min(25, 5 * len(users)), f"{numbered(len(items), 'attempt')} on {numbered(len(users), 'account')}")])
        out.append(_scored(
            a, key=f"tool-fail|{ip}|{day}", rule_id="attack_tooling",
            title=f"Attack tool sign-in attempts from {ip} ({numbered(len(users), 'account')})",
            summary=(f"{len(items)} failed interactive sign-ins from {ip} ({s.location}) with tool user agents "
                     f"({', '.join(sorted({rc.assessor.suspicious_agent(x) or '?' for x in items}))}) against "
                     f"{numbered(len(users), 'account')}. Assessment: {a.top_reasons()}."),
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
    min_accounts = number(cfg, "min_accounts", 2, within="new_shared_ip", was=int)
    new_for = duration(cfg, "new_ip_hours", 24, "hours", within="new_shared_ip", was=float)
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
        # rated by every sign-in of its time as a new address, whichever scan read it - as one scan reading them all
        # rates it (oldest first: of two alike, the first)
        s, a = _best([(x, rc.assessor.assess(x, 40, "New IP address shared by several accounts",
                                             [Factor(min(20, 5 * len(users)), f"{len(users)} accounts within "
                                                     f"{int(new_for.total_seconds() // 3600)} h")]))
                      for x in sorted({x.id: x for x in rows + items if not rc.trusted(x)}.values(),
                                      key=lambda x: (x.created, x.id))])
        # one alert for the address while it is new: keyed by the day of its first sign-in of that time (rows: all of
        # them, from before the first), whichever sign-in rates it worst and whichever scan read which
        out.append(_scored(
            a, key=f"sharedip|{ip}|{_day(min(x.created for x in rows))}", rule_id="new_shared_ip",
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
    min_failures = number(cfg, "min_failures", 3, within="mfa_exempt_watch", was=int)
    window = duration(cfg, "window_hours", 24, "hours", within="mfa_exempt_watch", was=float)
    attacked: dict[str, list[datetime]] = defaultdict(list)  # account -> when the wrong passwords judged now were made
    h = rc.history

    def excluded(s: SignIn) -> bool:
        acct = rc.accounts.get(s.user_id)
        return bool(acct and acct.mfa_excluded)

    def entry(s: SignIn) -> tuple[tuple, tuple[SignIn, Assessment]] | None:
        if not excluded(s):
            return None
        before = s.created
        if s.success:
            if s.user_id in rc.learning:
                return None  # pattern still being learned (seeding): deviations would be guesses
            extra = _pattern_deviations(rc, s, before)
            if not extra:
                return None  # behaves exactly like in the last 30 days
            a = rc.assessor.assess(s, 35, "Successful password-only sign-in to an account excluded from MFA", extra)
            return (s.user_id, "nomfa", _day(s.created)), (s, a)
        if s.error_code in PAST_PASSWORD_CODES and not rc.trusted(s) and (not s.asn or s.asn not in h.user_asns(s.user_id, before)):
            a = rc.assessor.assess(s, 60, f"Correct password for an MFA-excluded account, then stopped "
                                          f"({s.error_code}: {s.failure_reason[:50]})")
            return (s.user_id, "nomfa-pwok", _day(s.created)), (s, a)
        return None

    for s in rc.new:
        if s.error_code in FAILED_PASSWORD_CODES and excluded(s):
            attacked[s.user_id].append(s.created)
    groups = _whole_days(rc, entry)  # (the day's alert from the whole day)
    deviations = {(user, day): items for (user, kind, day), items in groups.items() if kind == "nomfa"}
    pw_ok = {(user, day): items for (user, kind, day), items in groups.items() if kind == "nomfa-pwok"}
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
        # the whole day of its alert as the history holds it: every wrong password of the day ends a window (each
        # episode of the day is found, whichever scan read it)
        start = min(since, _reaching(rc, [(t, window) for t in judged]))
        rows = rc.keep(h.query(start, rc.now, user_id=user_id, codes=FAILED_PASSWORD_CODES))
        # (a network known at the start is known in every window: what can count at all)
        rows = unfamiliar(rows, user_id, start, rc.now)
        days = {_day(t) for t in judged}
        judged = judged + ([x.created for x in rows if _day(x.created) in days] if not rc.rerun else [])
        episodes += [(user_id, rows, span) for span in _judged_windows(
            rc, window, start, judged, lambda begin, end: unfamiliar(rows, user_id, begin, end), min_failures, pool=rows)]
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
    refused: dict[str, list[datetime]] = defaultdict(list)  # disabled accounts with a refused sign-in in this run: when
    for s in rc.new:
        if not s.success and s.error_code == DISABLED_CODE and s.user_id:
            refused[s.user_id].append(s.created)

    def entry(s: SignIn) -> tuple[tuple, SignIn] | None:
        acct = rc.accounts.get(s.user_id) if rc.accounts else None
        breakglass = rc.assessor.is_breakglass(acct, s.upn)
        if not s.success:
            return ((s.user_id or s.who, "bg-fail", _day(s.created)), s) if breakglass and s.error_code else None
        # (the scan made sure first that an account the copy calls disabled still is: plugin._recheck_disabled)
        disabled = bool(rc.accounts and rc.accounts.disabled_at(acct, s.created))
        if not (disabled or breakglass):
            return None
        # break-glass: one reminder per week (a lingering session refreshes daily), disabled: per day
        return ((s.user_id, "bg", _iso_week(s.created)) if breakglass else (s.user_id, "dis", _day(s.created))), s

    # (an alert of the day - of the week - from the whole of it)
    groups = _whole_days(rc, entry)
    tried = {(user, day): items for (user, kind, day), items in groups.items() if kind == "bg-fail"}
    used = {f"acctstate|{kind}|{user}|{period}": (kind == "bg", items) for (user, kind, period), items in groups.items()
            if kind != "bg-fail"}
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
            summary=(f"{s.who}: {numbered(len(items), 'successful sign-in')} from "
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
    window = duration(cfg, "disabled_attempts_window_hours", 3, "hours", within="account_state", was=float)
    minimum = number(cfg, "disabled_attempts_min", 10, within="account_state", was=int)
    # (attempts read late - after days off - are counted with the window before them, as on time, each run of them
    # by itself; a few on each of several evenings are not added up into a stream: _judged_windows)
    since = rc.window_start(window, reach=window)
    episodes = []
    for user in sorted(refused):
        rc.check_time()
        # the whole week of its alert as the history holds it: every attempt of the week ends a window (each run of
        # the week is found, whichever scan read it)
        start = min(since, _reaching(rc, [(t, window) for t in refused[user]], _week_start))
        attempts = rc.keep(rc.history.query(start, rc.now, user_id=user, codes=(DISABLED_CODE,)))
        weeks = {_iso_week(t) for t in refused[user]}
        judged = refused[user] + ([x.created for x in attempts if _iso_week(x.created) in weeks] if not rc.rerun else [])
        episodes += [(user, span, [x for x in attempts if span[0] <= x.created <= span[1]]) for span in _judged_windows(
            rc, window, start, judged, lambda begin, end: [x for x in attempts if begin <= x.created <= end],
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
            summary=(f"{numbered(len(items), 'failed sign-in')} on emergency account {s.who} from "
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
    unused_days = number(cfg, "unused_days", 90, within="mfa_exposure_report", was=int)
    password_days = number(cfg, "password_max_days", 365, within="mfa_exposure_report", was=int)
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
                                          f"method registered, {numbered(candidates, 'clean-up candidate')}")]
    if attacked:
        factors.append((20, f"{attacked} of them {'is' if attacked == 1 else 'are'} under a password attack right now"))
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


# How close to a change a sign-in (or a run of activity) of the account may be to have made it as well as the nearest one:
# a run says that there was activity in it every two hours, not that it was at work at that very moment (see _made_by)
AS_NEAR = timedelta(minutes=15)
PROXY_CATEGORIES = ("hosting", "bulletproof")  # where AiTM kits run; "vpn"/"cloud" are scored, not anchors
ATTACKER_METHOD = 75  # the least an MFA method registered from a proven attacker address scores (mfa_change): High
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


def _made_by(rc: RuleContext, c: AccountChange) -> tuple[SignIn, SignIn, bool] | None:
    """The sign-in of the account a change of its own was made from; the same as judged, at its moment nearest the
    change (_as_of); and whether it is one to the page such changes are made on. None: none in the hour before the
    change up to 5 minutes after it.

    The audit entry names the address the change was made from: a sign-in from there is what made it - not the account's
    nearest one (its laptop at home refreshing tokens says nothing about a change made elsewhere). None from there (a
    client on IPv6: Entra names a Microsoft address): a sign-in to a security-info page or to the change's own
    application, by hand or in the background, each at its own time - never a run of activity because it happened to
    begin with one. None of those either: whatever else signed in.

    Where several could have made it - more than one signed in within AS_NEAR of the change - nothing tells the person's
    from an attacker's but what they are: the worst of those strange to the account counts (_strange), and when none
    is, the nearest. The person's laptop at home does not hide a stranger's session, and their phone on mobile data is
    no stranger."""
    start, end = c.created - timedelta(minutes=60), c.created + timedelta(minutes=5)
    signins = _account_signins(rc, c.user_id, start, end)

    def to_page(x: SignIn) -> bool:
        return x.app_id in SECURITY_INFO_APPS or bool(c.app_id and x.app_id == c.app_id)

    # each with the moment it stands for: a sign-in to the page its own, else the moment of it nearest the change
    pages = {x.id: (x, x.created) for x in rc.keep(rc.history.page_signins(c.user_id, start, end))}
    pages.update({x.id: (x, x.created) for x, b, _e in signins if to_page(x) and start <= b <= end})
    rows = [(x, min(max(c.created, b), e)) for x, b, e in signins]

    def away(r: tuple[SignIn, datetime]) -> timedelta:
        return abs(r[1] - c.created)

    def likeliest(some: list[tuple[SignIn, datetime]], within: timedelta, page: bool) -> tuple[SignIn, SignIn, bool]:
        strange = [r for r in some if away(r) <= within and _strange(rc, _as_of(*r))]
        x, when = (max(strange, key=lambda r: (_context(rc, _as_of(*r))[0], -away(r))) if strange
                   else min(some, key=away))
        return x, _as_of(x, when), page

    opened = sorted(pages.values(), key=lambda r: (r[1], r[0].id))
    for some, page in ((opened, True), (rows, False)):
        there = [r for r in some if c.actor_ip and r[0].ip == c.actor_ip]
        if there:
            return likeliest(there, AS_NEAR, page)
    if opened:
        made = likeliest(opened, end - start, True)
        then = made[1]
        # A page of the person's own says nothing about a stranger who signed in just before the change on a network the
        # account does not use - opened by hand, when he came after it; in the background, whichever came first: their
        # laptop gets a token for one of the pages all day. (Opened by hand moments before the change, it is where a
        # new phone on mobile data was being set up.)
        if not _strange(rc, then) and not (then.interactive and away((then, then.created)) <= AS_NEAR):
            after = [r for r in rows if (then.created < r[0].created or not then.interactive)
                     and r[0].created <= c.created and away(r) <= AS_NEAR
                     and r[0].asn not in rc.assessor.asns(r[0]) and _strange(rc, _as_of(*r))]
            if after:
                return likeliest(after, AS_NEAR, False)
        return made
    return likeliest(rows, AS_NEAR, False) if rows else None


def _strange(rc: RuleContext, s: SignIn) -> bool:
    """Nothing ties the sign-in to its account (_own_place), and it comes from a network the account does not use or
    with a client it never used. The kind of phone the account uses is not strange on any network - on mobile data it
    has a new address every hour, and abroad a new provider -, unless the address is a known attacker's."""
    if _own_place(rc, s):
        return False
    clients = rc.profile(s.user_id).clients(rc.assessor.familiar_before(s))
    if s.client and s.client not in clients:
        return True
    if s.client and presence.is_mobile_os(s) and rc.hostile(s) is None:
        return False
    return s.asn not in rc.assessor.asns(s)


def _mfa_side(rc: RuleContext, m: "indicators.Indicator", until: datetime) -> bool:
    """Whether the address of a mark is only the place where the session of the proof began: the person did the MFA
    there, and what is suspicious is the other network the session was used from (aitm_replay's second finding,
    session_theft) - a phone going from mobile data to the Wi-Fi at home looks the same. A hosting network did the MFA
    for the person: a proxy."""
    kind, _, rest = m.proof.partition("|")
    if kind not in ("replay", "session"):
        return False
    session = rest.partition("|")[2]
    if kind == "session":
        session = session.rpartition("|")[0]  # (its key ends with the day)
    first = next((s for s in rc.session_signins(session, (m.begun or m.when) - timedelta(hours=24), until)
                  if s.interactive and s.fresh_mfa), None)
    if first is None or first.ip != m.value:
        return False
    net = rc.assessor.network(first)
    return not net or net[1] not in PROXY_CATEGORIES


def _from_attacker(rc: RuleContext, c: AccountChange, made_by: SignIn | None, page: bool) -> "indicators.Indicator | None":
    """What proved the address an account's change was made from an attacker's: access from there, on whatever account
    (not mere attack traffic), that began before the change. The address is the one the audit entry names, or that of
    the sign-in to the page the change is made on (``made_by`` when it is one to that ``page``; for a client on IPv6
    Entra names one of its own) - not of some other sign-in nearby. None where a device of the account's own was, and none at an
    address that is the account's own as well (_own_there; for the account the proof is about it was not: only one of
    its own devices there says so). Nor where the person did the MFA of a session that was used elsewhere afterwards
    (_mfa_side). An admin's change: the admin's account, and the address the entry names.

    What counts is when the proving alert's sign-ins began, not the mark's time: that is the latest of them, and moves
    past the change while the attacker goes on - the alert would fall back."""
    ips = {c.actor_ip} if c.actor_ip else set()
    if made_by is not None:
        if page:
            ips.add(made_by.ip)
        if made_by.ip in ips and (rc.trusted(made_by) or rc.assessor.known_device(made_by)):
            ips.discard(made_by.ip)  # (only that one: the person's page at home does not clear the address of the entry)
    marks = [m for ip in ips if ip and ip not in rc.ignore_ips and ip not in rc.trusted_ips
             for m in rc.hostile_index().get(ip, ())
             if m.points >= indicators.HIGH and (m.begun or m.when) <= c.created and not _mfa_side(rc, m, c.created)]
    if not marks:
        return None
    who = c.user_id
    if c.by_admin:  # (the entry names the admin by name: the account of that name that signed in from there, if any)
        near = rc.history.activity_from(c.created - timedelta(days=31), c.created + OWN_DEVICE_NEARBY, [c.actor_ip])
        who = next((x.user_id for x, *_ in near if x.upn and x.upn == c.actor), "")
    if who:
        runs = [(x, b, e) for x, b, e, _n in rc.runs(who)]
        marks = [m for m in marks if not _own_there(rc, who, m.value, c.created,
                                                    m.begun if m.user_id != who else None, runs)]
    return min(marks, key=lambda m: (m.begun or m.when, m.source, m.user_id), default=None)


def mfa_change(rc: RuleContext) -> list[Finding]:
    """MFA method added/reset, TAP issued or password reset - judged by WHERE it was done and WHAT signed in after.

    Covers the attacker who registers his own authenticator after an AiTM phish, and the cloned-voice help-desk
    call (admin resets MFA / issues a TAP, then a "clean" MFA sign-in from a new device). A user adding a passkey
    on his known laptop, or a new phone signing in after he registered it there, stays below the pop-up threshold.
    """
    cfg = rc.cfg("mfa_change")
    lookback = duration(cfg, "lookback_hours", 24, "hours", within="mfa_change", was=float)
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
        # The account's sign-ins are read as _account_signins gives them - by hand as they are, in the background by
        # its runs of activity (each by its first sign-in, judged at the moment of the run that counts: _as_of) -, never
        # as background rows but for those to a security-info page, which are kept (_made_by): the others go after
        # hours, the runs are kept as long as the sign-ins by hand, and the scans judge the change again for a day. So
        # the scan on time, the scans hours later and one that reads it all late
        # say the same about where it was made from and what came after it.
        reg = None    # the sign-in the change was made from (its evidence) ...
        judged = None  # ... as judged: at the moment of its run nearest the change
        place = ""  # where the change was made from, as the alert says it (_change_place)
        own = [c for c in changes if not c.by_admin]
        made: list[tuple[int, SignIn, SignIn, Assessment, AccountChange]] = []
        attacker = None  # what proved the address a new way to complete MFA was registered from (_from_attacker)
        for c in changes:
            x, then, page = (None if c.by_admin else _made_by(rc, c)) or (None, None, False)
            if x is not None:
                pts, ra = _context(rc, then)
                made.append((pts, x, then, ra, c))
            if attacker is None and c.kind in NEW_MFA:
                mark = _from_attacker(rc, c, then, page)
                attacker = (mark, c) if mark is not None else None
        if made:
            pts, reg, judged, ra, c = max(made, key=lambda m: m[0])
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
        cut = t0 - duration(cfg, "baseline_gap_hours", rc.assessor.familiar_after / timedelta(hours=1), "hours",
                            within="mfa_change", was=float)
        known_dev, known_asn = rc.history.user_devices(user_id, cut), rc.history.user_asns(user_id, cut)
        known_cli = rc.history.user_clients(user_id, cut)
        # (each with the moment from which it signed in after the change: one by hand, or a run that began after it,
        # its first sign-in's - a run that was going on already when the change was made, the change's)
        later = sorted(((x, max(b, t0)) for x, b, _e in _account_signins(rc, user_id, t0, min(rc.now, t0 + timedelta(hours=24)))
                        if not rc.trusted(x)), key=lambda r: (r[1], r[0].id))
        fresh, continued = [], False
        for s, when in later:
            if reg and s.asn == reg.asn and (s.device_id or s.client) == (reg.device_id or reg.client):
                continued = True
                continue  # the device/session the change was made from: already judged above
            new_dev = bool(s.device_id and s.device_id not in known_dev) or bool(
                not s.device_id and s.client and s.client not in known_cli)
            new_net = bool(s.asn) and s.asn not in known_asn
            if new_dev or new_net:
                pts, sa = _context(rc, _as_of(s, when))
                fresh.append((pts + (10 if new_dev and new_net else 0), s, new_dev, new_net, sa, when))
        if fresh:
            pts, s, new_dev, new_net, sa, when = max(fresh, key=lambda x: x[0])
            what = " and ".join(w for w, flag in (("device", new_dev), ("network", new_net)) if flag)
            factors.append(Factor(_clamp(pts, 0, 40), (f"Afterwards: sign-in from a new {what} at {timefmt.clock(s.created)}"
                                                       if when == s.created else
                                                       f"Afterwards: sign-ins from a new {what} since "
                                                       f"{timefmt.clock(s.created)}, before the change")
                                  + f": {_where(rc, s)}" + (f" - {sa.top_reasons(2)}" if sa.factors else "")))
        elif continued and judged and _context(rc, judged)[0] > 0:
            factors.append(Factor(0, "Afterwards only the (unfamiliar) device the change was made from"))
        else:
            factors.append(Factor(-15, "No sign-in from a new device or network since the change"))

        if acct and acct.created:
            age = t0 - parse_time(acct.created)  # at the change, not when it is read (RADAR was off for days)
            if age < duration(cfg, "new_account_days", 7, "days", within="mfa_change", was=float):
                factors.append(Factor(-20, f"New account ({numbered(age.days, 'day')} old when the change was made): onboarding"))
        factors.extend(Assessor.account_factors(
            acct, judged or (_as_of(*later[0]) if later else SignIn(id="", created=t0)),
            breakglass=rc.assessor.is_breakglass(acct, upn)))
        # An attacker who registers a method of his own keeps the account, whatever else is known about it: High
        short = ATTACKER_METHOD - sum(f.points for f in factors)
        if attacker is not None and short > 0:
            mark, c = attacker
            factors.append(Factor(short, "A new way to complete the account's MFA "
                                  + (f"given by {c.actor} from {c.actor_ip}, " if c.by_admin else "from ")
                                  + f"an address proven an attacker's: used in {mark.describe()}"))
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
            for x in sorted(fresh, key=lambda x: (x[5], x[1].created, x[1].id)):
                seen_where.setdefault((x[1].ip, x[1].device_id or x[1].client),
                                      ("" if x[5] == x[1].created else "since ")
                                      + f"{timefmt.stamp(x[1].created)} {_where(rc, x[1])}")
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
    window = duration(cfg, "window_minutes", 180, "minutes", within="aitm_replay", was=float)
    out: list[Finding] = []

    def entry(s: SignIn) -> tuple[tuple, tuple[SignIn, Assessment]] | None:
        if not (s.success and s.interactive and s.user_id and s.fresh_mfa) or s.device_id or rc.trusted(s):
            return None
        net = rc.assessor.network(s)
        if not net or not (net[1] in PROXY_CATEGORIES or _proxy_in_cloud(rc, s, net)):
            return None
        a = rc.assessor.assess(s, 35, f"MFA completed through a {net[1]} network ({net[0]}) without device identity "
                                      f"(AiTM proxy pattern)")
        if any("habitual network" in f.text.lower() and NOT_TIED not in f.text.lower() for f in a.factors):
            # the user's own long-standing VPN/hosting exit, not a fresh phishing server - only where something ties
            # the address to the account (scoring._label alike): a server can be rented with the person's provider
            return None
        return (s.user_id, _day(s.created)), (s, a)

    proxied = _whole_days(rc, entry, success=True, interactive_only=True)  # (the day's alert from the whole day)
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

    # 2) replay of a fresh-MFA session from another network: the session's first pair (the one that is judged) among
    # its sign-ins as the history holds them - from a day before its first new one: whichever scan read which side
    def replayable(r: SignIn) -> bool:
        # (a device-code sign-in and its tokens: one event, judged by the device_code rule)
        return bool(r.success and r.session_id and r.user_id and r.asn) and not rc.trusted(r) and not r.ms_backend \
            and not rc.device_code_flow(r)

    sessions: dict[str, tuple[datetime, datetime]] = {}
    for r in rc.new:
        if replayable(r):
            lo, hi = sessions.get(r.session_id, (r.created, r.created))
            sessions[r.session_id] = (min(lo, r.created), max(hi, r.created))
    pairs: dict[str, tuple[SignIn, SignIn]] = {}
    for sid, (lo, hi) in sessions.items():
        rows = rc.session_signins(sid, lo - timedelta(hours=24), hi + timedelta(minutes=15))
        fresh = [o for o in rows if o.interactive and o.fresh_mfa and o.asn and not rc.trusted(o)
                 and not rc.device_code_flow(o)]
        for r in rows if fresh else ():
            if not replayable(r):
                continue
            anchors = [o for o in fresh if r.created - window <= o.created <= r.created and o.id != r.id
                       and o.asn != r.asn and o.ip != r.ip]
            if not anchors:
                continue
            o = anchors[0]  # the MFA that created the session
            if r.device_id and (r.device_id == o.device_id or rc.assessor.known_device(r)):
                continue  # the user's own registered device on another network
            if o.country and r.country and o.country != r.country:
                continue  # session_theft reports pairs in two countries (the same device on both sides was passed above)
            pairs[sid] = (o, r)
            break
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
    min_days = duration(cfg, "min_history_days", 7, "days", within="unfamiliar_signin", was=float)
    h = rc.history

    def entry(s: SignIn) -> tuple[tuple, tuple[SignIn, Assessment]] | None:
        if not (s.success and s.interactive and s.user_id) or s.device_id or rc.trusted(s) or rc.on_virtual_host(s):
            return None
        if s.resource_id == netintel.DEVICE_REGISTRATION_RESOURCE:
            return None  # a device being registered: the sensitive_app rule
        if not any(m.lower() != "previously satisfied" for m in s.auth_methods):
            return None  # carried by an earlier session: what session_theft / aitm_replay look at
        first = h.user_first_seen(s.user_id)
        if first is None or s.created - first < min_days:
            return None  # nothing to compare a new account with
        if not _foreign_to_user(rc, s, networks=False):
            return None
        if s.country and s.country not in (set(rc.countries(s.user_id, s.created, True))
                                           | rc.profile_countries(s.user_id, s.created)):
            return None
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
        return (s.user_id, _day(s.created)), (s, a)

    groups = _whole_days(rc, entry, success=True, interactive_only=True)  # (the day's alert from the whole day)
    # A sign-in read late that is the account's first from its country makes the account's sign-ins from there that
    # earlier scans read ones of a country it knows: this rule's, not new_country's - their days are judged again
    # (from the beginning of the day of the first such sign-in on)
    since: dict[str, datetime] = {}
    for s in [] if rc.rerun else rc.new:
        if s.success and s.interactive and s.user_id and s.country and s.country not in (
                set(rc.countries(s.user_id, s.created, True)) | rc.profile_countries(s.user_id, s.created)):
            since[s.user_id] = min(since.get(s.user_id, s.created), s.created)
    fresh = {s.id for s in rc.new}
    for user_id, first in since.items():
        touched = set()
        for s in rc.keep(h.query(_day_start(first), rc.now, user_id=user_id, success=True, interactive_only=True)):
            item = None if s.id in fresh else entry(s)
            if item is not None and not any(x.id == s.id for x, _ in groups.get(item[0], ())):
                groups.setdefault(item[0], []).append(item[1])
                touched.add(item[0])
        for key in touched:
            groups[key].sort(key=lambda x: (x[0].created, x[0].id))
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


def _activation_wait(rc: RuleContext) -> timedelta:
    """How long role_activation waits for the sign-in from the address an activation names (wait_minutes)."""
    return duration(rc.cfg("role_activation"), "wait_minutes", 60, "minutes", within="role_activation", was=float)


def role_activation(rc: RuleContext) -> list[Finding]:
    """An eligible admin role was switched on (PIM). Routine for an admin at their desk - and the first thing done
    with a stolen admin session. So it is judged by where it was made - the address the audit log names, or where the
    account signed in from at that moment: only from outside its surroundings (no office, no device or address of
    its own) is an alert; anything else is recorded quietly, a step that counts only inside a chain that other
    findings already make."""
    cfg = rc.cfg("role_activation")
    lookback = duration(cfg, "lookback_hours", 24, "hours", within="role_activation", was=float)
    before, after = duration(cfg, "minutes_before", 90, "minutes", within="role_activation", was=float), timedelta(minutes=10)
    wait = _activation_wait(rc)
    groups: dict[tuple, list[AccountChange]] = defaultdict(list)
    # (what was read late - the activation, or a sign-in around one - is judged as well; and one that waited for its
    # sign-in when a scan read it is owed to the next scan, however late that comes: RuleContext.owed_from)
    start = rc.owed_from("role_activation", rc.window_start(lookback, reach=after, changes=True, interactive_only=True))
    for c in rc.history.changes(start, rc.now):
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
            ids = {s.id for s in rows}  # (a run of activity begins with a sign-in the query may have found already)
            rows += [x for x, _b, _e, _n in rc.history.activity(c.created - before, c.created + after, user_id)
                     if x.id not in ids]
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
            known = {x.id for x in foreign if x.id}  # (two activations around one sign-in: it is shown once)
            foreign += [x for x in pool if not x.id or x.id not in known]
            if ip and not gateway:
                named.add(ip)
        if waiting and not foreign:
            # an activation waits for its sign-in: what the day comes to is said once it is known - a record said now
            # would stay beside the alert the activation may yet turn out to be (another key), which a scan reading
            # both at once never raises
            continue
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
        why = "from the account's own surroundings" if judged else "no sign-in of the account is on record around it"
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


def _report_wait(rc: RuleContext) -> timedelta:
    """How long mfa_report waits for the sign-in that caused a reported prompt (wait_minutes)."""
    return duration(rc.cfg("mfa_report"), "wait_minutes", 120, "minutes", within="mfa_report", was=float)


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
    lookback = duration(cfg, "lookback_hours", 24, "hours", within="mfa_report", was=float)
    wait = _report_wait(rc)
    out = []
    # (what was read late - the report, or the sign-in that caused it - is judged as well; and a report that waited for
    # its sign-in when a scan read it is owed to the next scan, however late that comes: RuleContext.owed_from)
    reach = max(timedelta(minutes=10), duration(cfg, "match_seconds_after", 60, "seconds", within="mfa_report", was=float))
    start = rc.owed_from("mfa_report", rc.window_start(lookback, reach=reach, changes=True, interactive_only=True))
    for c in rc.history.changes(start, rc.now):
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
                     + (f" {numbered(len(near), 'other sign-in')} of the account around that time "
                        f"{'is' if len(near) == 1 else 'are'} listed below." if near else "")),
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
    window = duration(cfg, "window_hours", 6, "hours", within="signin_wave", was=float)
    minimum = number(cfg, "min_accounts", 4, within="signin_wave", was=int)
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
    least = max(minimum, 1)  # (a wave has one account at least: with 0, an empty one would be found for ever)
    for (kind, value), by_user in clusters.items():
        rest = sorted((s for items in by_user.values() for s in items), key=lambda s: s.created)
        while len({s.user_id for s in rest}) >= least:
            count, inside = _max_in_window(rest, window, key=lambda s: s.user_id)
            if count < least:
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
    from a device the account already used are left out (a colleague on the same hotel or mobile network), and so are
    those of an account whose own the address was before the attacker came (_own_there).

    Before the attacker's first sign-in there that is proved, he may have been at work from there unnoticed: what was
    tried from the address and who signed in from it by hand up to the look-back before counts. Background sign-ins do
    not: those that ended before it are far more often a phone that was at the same hotel or behind the same VPN."""
    days = indicators.settings(rc)[1]
    out = []
    for ip, marks in rc.hostile_index().items():
        if not any(m.points >= indicators.HIGH for m in marks):
            continue
        # (with the proofs that expired while a later one held: the alert goes on - under its key, their accounts no news)
        proven = indicators.standing(rc.history.address_marks(ip), rc.now)
        # when the attacker was first there, not when that was proved: that time moves on with the alert that proves it
        first = min(proven, key=lambda m: m.begun or m.when)
        came = first.begun or first.when
        victims = {m.user_id: m for m in proven}
        start = came - timedelta(days=days)
        # The attempts as rows; the successful sign-ins as _present gives them - by hand as they are, in the background
        # by their runs of activity (each by its first sign-in: what signed in from there in a run that went on past
        # the mark came after it). Those are kept as long as the sign-ins by hand, the background sign-ins themselves
        # go after hours: what the alert says of the sign-ins from the address is the same whenever a scan makes it
        # again - a later sign-in from there adds to it and never takes an account out. Those a server made with a token
        # of the account (an attacker's own web application) are in no run: they count while they are kept
        rows = rc.keep(rc.history.query(start, rc.now, ip=ip))
        present = _present(rc, ip, start, rc.now, goes_on=True)
        runs: dict[str, list[tuple[SignIn, datetime, datetime]]] = defaultdict(list)
        for _who, b, e, x in present:
            runs[x.user_id].append((x, b, e))
        seen = [(s, s.created) for s in rows if not s.success] + [(x, e) for _who, _b, e, x in present] + [
            (s, s.created) for s in rows if s.success and not s.interactive
            and presence.device_class(s) == presence.SERVICE]
        hits = []
        for s, until in seen:
            if not s.user_id or rc.trusted(s):
                continue
            mark = victims.get(s.user_id)
            if mark is not None and (not s.success or until <= mark.when):
                continue  # the sign-ins the address was marked for, and further attempts on that account
            if mark is None and s.success and not s.interactive and until < came:
                continue  # (over before the attacker came)
            when = max(s.created, min(until, came))  # (a run that went on past his coming: at that moment)
            if rc.assessor.known_device(_as_of(s, when)):
                continue
            if mark is None and _own_there(rc, s.user_id, ip, when, first.begun, runs[s.user_id]):
                continue
            hits.append(s)
        if not hits:
            continue
        hits.sort(key=lambda s: (s.created, s.id))
        # (in what it counts, a run of background sign-ins is one sign-in: its token refreshes go after hours)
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
                 f"Known attacker address also used on {numbered(len(others), 'other account')}: {ip}")
        s0 = hits[-1]
        # (the day the address was first proved is kept with its marks: indicators.one_alert)
        day = min(proven, key=lambda m: m.when).alert_day or _day(came)
        out.append(Finding(
            key=f"hostile-ip|{ip}|{day}", rule_id="hostile_reuse", severity=severity_for(score), score=score,
            factors=factors, title=title, subjects=sorted({s.upn for s in hits if s.upn}),
            summary=(f"{ip} ({s0.location}) was used in {first.describe()}. From the same address there "
                     f"{'was' if len(hits) == 1 else 'were'} {numbered(len(hits), 'more sign-in')}"
                     + (f" to {numbered(len(others), 'other account')}" if others else "")
                     + ((", and it was successful" if successes else ", and it was not successful") if len(hits) == 1
                        else f", {len(successes)} of them successful" if successes else ", none of them successful")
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
    RuleDef(Rule("device_enrolment", "Corporate device enrolments",
                 "Kept as a record, no alert: sign-ins of the enrolment service are not judged as the user's own when "
                 "the device they produced is a managed one from the organisation's automated enrolment"),
            device_enrolment),
]

# The checks that judge something a scan read only once it settled - a wrong password that can no longer be put right,
# an attempt the person did not complete, a reported prompt or an admin role activation whose sign-in had time to come:
# rule id -> up to where a scan at ``rc.now`` judges (what is newer waits for a later scan). The plug-in keeps each line
# once the scan's findings are in the alert store (SignInHistory.set_settled_lines): what settled after it is owed a
# judgement by the next scan, however late that comes (RuleContext.settled_line, owed_from).
SETTLING: dict[str, Callable[[RuleContext], datetime]] = {
    "slow_spray": lambda rc: rc.now - TYPO_PUT_RIGHT[1],
    "password_not_completed": lambda rc: rc.now - _settle_minutes(rc),
    "mfa_report": lambda rc: rc.now - _report_wait(rc),
    "role_activation": lambda rc: rc.now - _activation_wait(rc),
}
