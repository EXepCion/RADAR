"""Sign-in threat detection plugin: incremental ingestion of tenant sign-ins + detection rules."""
from __future__ import annotations

from ... import timefmt
import contextlib
import dataclasses
import json
import logging
import math
import time
from datetime import datetime, timedelta
from typing import Any, Iterator, Sequence

from ... import account_events, linkify, stacks, tenant_settings
from ...graph import MAX_STREAMS, Chain, Downloader, GraphError, PauseEnded, page_cut, page_more
from ...plugin_api import Finding, OperationCancelled, Plugin, PluginContext, Rule, StagedState
from . import apps, enrolment, indicators, netintel, overview, proofkeys, registrations, rules
from .accounts import AccountDirectory, read_missing, sync_directory
from .asnames import AsnNameResolver
from .history import SignInHistory, TimeLimit
from .models import AccountChange, SignIn, graph_time, numbered, parse_time
from .rules import RULES, RuleContext, RuleDef
from .setting import AT_LEAST_0, duration, number, section, text, texts

ENROLMENT_STATE = "enrolments"  # sign-ins of the enrolment service: proven ones, and those still waiting
REGISTRATION_STATE = "registrations"  # sign-ins to the registration service still waiting for their audit entry
# ... and what was known of those the scans judged (the device registered, a Windows Hello key - or nothing), kept for a
# re-run of the rules (reevaluate), which asks no audit log: registrations.remember
REGISTRATION_OUTCOMES = "registration_outcomes"

EVENT_TYPES = ("interactiveUser", "nonInteractiveUser", "servicePrincipal", "managedIdentity")
# the audit entries that say a user reported an MFA prompt as not theirs (mfa_report.activities, by default)
REPORT_ACTIVITIES = ["Suspicious activity reported"]


def _api(settings: dict) -> str:
    """The Graph version the sign-ins are read with: "beta" - or "v1.0", when api_version names anything else (a value
    that is no text as well: 1 or 1.0 is v1.0, as it always was)."""
    return "beta" if text(settings, "api_version", "beta", was=str).lower() == "beta" else "v1.0"


DATA_AS_OF = "data_as_of"  # state key: start of the last complete scan
RULE_FAILURES = "rule_failures"  # state key: rule id -> scans in a row the rule failed in
RULE_GIVE_UP = 3  # ... from this many on, a scan is complete without it (it is still tried, and the user is told)
RULE_TIMEOUTS = "rule_timeouts"  # state key: rule id -> scans in a row the rule ran out of time in
# ... the first time, the next scan judges the same sign-ins again; from the second time in a row on, a scan is complete
# without it: those sign-ins are not judged by it (it is tried again on the next scan's, and the user is told)
TIMEOUT_GIVE_UP = 2
# state key: scans in a row in which a check or step ran out of time (any of them) - from TIMEOUT_GIVE_UP on, whatever
# runs out of time is given up, so that checks out of time in turn do not keep every scan incomplete
TIMEOUT_SCANS = "timeout_scans"
# what is done after the checks with their findings, with a check's time and counted as a check is when it runs out of
# it (_step_timed): step id -> the name the user is told
STEPS = {"attacker_addresses": "Known attacker addresses", "proof_keys": "What ties alerts together"}
STEP_TIMEOUTS = "step_timeouts"  # state key: step id -> scans in a row the step ran out of time in
# the checks run at most this many times in one scan: again when the attacker addresses it proved count against its own
# later sign-ins (indicators.counted) - as they would in a later scan
JUDGE_PASSES = 3
# state key: what the account read could not read (the words before " (") -> scans in a row; told from the second on
ACCOUNT_UNREAD = "account_unread"
# accounts the copy calls disabled that are checked with Entra in one scan before a rule says so (one request each);
# should there ever be more, the rest are judged by the copy, as before
RECHECK_MAX = 20
# state key: sign-ins after the copy of the accounts was read for which it is not known yet whether the account was
# enabled at that moment (Entra says enabled, the audit log does not say since when yet - see _recheck_disabled):
# {"copy": when that copy was read, "signins": {account id: [sign-in as JSON, ...]}} - at most WAIT_MAX per account
DISABLED_UNKNOWN = "disabled_unknown"
WAIT_MAX = 50
# state key (+ the kind of sign-in): the first scan's cutoff - what happened before it is the baseline (initial_lookback_
# hours before the first scan), never judged, also when a later scan reads it: what the first scan's page limit left
# of it, read from a bookmark that lies in the baseline (no sign-in in the last hours), or owed
JUDGE_FROM = "judge_from:"
# how long a sign-in listed as Entra's preliminary record (no user name yet) waits for the completed record before it is
# judged as it is: Entra completes it seconds to minutes later - judged from it, the rules see a sign-in from nowhere
# (SignInHistory.add / release_held). A completion that comes later still is judged when it comes.
PRELIMINARY_WAIT = timedelta(minutes=30)


# A time slice of a download is never shorter than this: a shorter range is read in fewer slices (under ten minutes:
# in one) - each slice costs a request of its own, and a few minutes of sign-ins are seldom more than a page.
SLICE_MIN = timedelta(minutes=5)


def _slices(since: datetime, now: datetime, streams: int) -> list[tuple[datetime, datetime | None]]:
    """``since`` up to ``now`` in ``streams`` equal time slices, the oldest first - fewer when a slice would be shorter
    than SLICE_MIN. The newest has no end: what arrives while the scan reads is read with it, as by one stream. The
    bounds between them are whole seconds, as Graph is asked (graph_time)."""
    n = max(1, min(int(streams), int((now - since) / SLICE_MIN)))
    step = (now - since) / n
    edges = [since] + [(since + step * k).replace(microsecond=0) for k in range(1, n)]
    return [(edges[k], edges[k + 1] if k + 1 < n else None) for k in range(n)]


def _joined(gaps: list[list]) -> list[list]:
    """Periods [start, end, why] that touch or overlap made one (the earliest first); "time" is the why of one that
    holds any."""
    out: list[list] = []
    for start, end, why in sorted(gaps, key=lambda g: g[0]):
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
            out[-1][2] = "time" if "time" in (out[-1][2], why) else why
        else:
            out.append([start, end, why])
    return out


# why a part of the sign-ins was not read (Chain.stopped): said in the log when it is noted as owed
NOT_READ = {"time": "the scan's time for reading was used up", "pages": "more than one scan reads at once"}
# the kinds of sign-ins, as the user is told about them
KINDS = {"interactiveUser": "sign-ins by hand", "nonInteractiveUser": "background sign-ins",
         "servicePrincipal": "sign-ins of applications", "managedIdentity": "sign-ins of managed identities"}


@dataclasses.dataclass
class _Outcome:
    """How one check went: what it found, the seconds it took, whether its time ran out - and the TimeLimit that
    stopped it, when it did not catch that itself -, or what else it failed with."""

    found: list[Finding]
    seconds: float
    timed_out: bool = False
    stopped: TimeLimit | None = None
    error: Exception | None = None


def _run_rule(rule: RuleDef, rc: RuleContext, history: SignInHistory, limit: float) -> _Outcome:
    """Run one check within ``limit`` seconds (0: no limit). It ran out of time when the limit stopped it - also when
    it caught that and went on, or failed because of it: what it reports then is not all it would have found."""
    started = time.perf_counter()
    try:
        with history.time_limit(limit):
            found = list(rule.evaluate(rc))
    except TimeLimit as exc:
        return _Outcome([], time.perf_counter() - started, True, stopped=exc)
    except Exception as exc:  # noqa: BLE001 - counted by the caller
        return _Outcome([], time.perf_counter() - started, history.timed_out, error=None if history.timed_out else exc)
    if history.timed_out:
        return _Outcome([], time.perf_counter() - started, True)
    return _Outcome(found, time.perf_counter() - started)


def _rule_place(exc: BaseException) -> str:
    """Where a check was when its time ran out: the innermost frame of its own code - not the history or its stand-in
    (they only carry out what it asked), not Python's library -, e.g. 'session_theft, rules.py:1998'."""
    for f in stacks.of_exception(exc):
        if not (f.library or f.file == "history.py" or f.qualname.startswith("_Without.")):
            return str(f)
    return ""


class SignInThreatsPlugin(Plugin):
    id = "signin_threats"
    name = "Sign-in threat detection"
    description = ("Pulls every Entra ID sign-in of the tenant (interactive and non-interactive), looks for attack "
                   "patterns and ranks each finding with a context-based risk score.")
    version = "2.0"
    entry_id_field = "Sign-in ID"
    default_enabled = True
    default_interval_minutes = 10
    permissions = ["AuditLog.Read.All", "Directory.Read.All (role: Global Reader, Reports Reader or Security Reader)"]
    rules = [r.meta for r in RULES] + [
        Rule("app_signins", "App sign-ins (service principals)",
             "Apps signing in with their own secret: new country, new credential, failing credentials"),
    ]
    default_settings = {
        "api_version": "beta",
        "event_types": ["interactiveUser", "nonInteractiveUser"],
        "baseline_days": 30,  # Entra keeps sign-in logs for 30 days
        "initial_lookback_hours": 24,
        "non_interactive_initial_hours": 2,
        # After the PC was off: the first scan reads the last hours at once (non_interactive_max_catchup_hours), the
        # scans after it read what lies before, newest first, backlog_pages_per_run pages (of 1000) each time - up
        # to non_interactive_backlog_days back (0 = what is older than the catch-up hours is skipped). The same for
        # what a scan had no time or pages for - never less than the catch-up hours; sign-ins by hand are always read
        # afterwards, back to retention_days (Entra keeps 30).
        "non_interactive_max_catchup_hours": 6,
        "non_interactive_backlog_days": 7,
        "backlog_pages_per_run": 30,
        "overlap_minutes": 20,
        # sign-ins by hand are read again this far before the bookmark: Entra lists some up to 1-2 hours late (the
        # sign-in that caused a reported MFA prompt) and completes others later (up to 1.0.15: 60 - a settings file
        # that still holds that gets this, once: config.MOVED_DEFAULTS)
        "interactive_overlap_minutes": 120,
        "retention_days": 30,
        # 3 h covers the 60-min window rules. Raise to ~26 if you enable include_non_interactive
        # for impossible_travel / new_country (they look back up to 24 h). Background sign-ins that failed at the
        # password are kept at least retention_days: the password spray checks count them (history.purge).
        "non_interactive_retention_hours": 3,
        "max_pages_per_run": 400,
        # how a scan reads the new sign-ins (after the scan before it, and the catch-up after RADAR was off): the time
        # range in this many equal slices at once, each by a stream of its own (1 = in one, as before; 4 at most -
        # Microsoft answers more at once with "too many requests"). The very first scan reads its baseline in one.
        "download_streams": 3,
        # the seconds one scan reads sign-ins for at most - the new ones of each kind, then what is owed (0 = no limit):
        # what it has not read by then is owed and read by the scans after it, the newest first
        "download_seconds_per_scan": 240,
        # sign-ins owed for longer than this many hours: the user is told once that RADAR does not keep up (0 = never)
        "behind_warn_hours": 6,
        # the seconds each check of a scan has (0 = no limit): one that runs out of them is stopped where it next asks
        # the sign-in history, and the scan goes on with the next check - its sign-ins are judged again by the next
        # scan once, after that without it (the user is told which check and why). The same for what is done with
        # the findings after the checks: remembering attacker addresses, recording what ties alerts together
        "rule_timeout_seconds": 60,
        # the sign-ins one scan judges at most (0 = all at once): a backlog - days with the PC off - is judged in
        # portions, the oldest first, one scan right after the other (50,000 take about half a GB of memory)
        "judge_per_scan": 50000,
        "ignore_users": [],
        "ignore_ips": [],
        "trusted_ips": [],
        "trust_named_locations": True,
        "risky_signin": {"min_risk_level": "medium", "include_remediated": True, "include_failed": False},
        "password_spray": {"window_minutes": 60, "min_distinct_users": 5},
        "distributed_attack": {"window_hours": 72, "min_failures": 8, "min_distinct_ips": 6},
        # wrong passwords from addresses foreign to their accounts (not put right from there minutes later), counted
        # across the tenant within window_hours - or from one network nobody here signs in from; 0 = that count is off
        "slow_spray": {"window_hours": 24, "min_accounts": 10, "network_min_accounts": 5},
        "brute_force": {"window_minutes": 60, "min_failures": 10},
        "mfa_fatigue": {"window_minutes": 60, "min_denials": 3},
        "impossible_travel": {"min_distance_km": 500, "max_speed_kmh": 900, "lookback_hours": 24,
                              "ignore_phone_networks": True,
                              "ignore_same_device": True, "ignore_same_country": True,
                              "include_non_interactive": False},
        "new_country": {"min_baseline_signins": 5, "allowed_countries": [], "include_non_interactive": False},
        # app_server_min_accounts: an application (not Microsoft's own) that signs in for this many accounts from
        # one cloud / hosting network is its own server there, not a device abroad (0 = never assume that)
        "new_country_background": {"min_baseline_signins": 5, "app_server_min_accounts": 3},
        # a sign-in by hand from an address and device the account never used, in a known country
        "unfamiliar_signin": {"min_history_days": 7},
        # an admin role switched on (PIM), judged by where the account signed in from in the minutes before - by the
        # address the audit log names, when it names one; wait_minutes: how long the sign-in from it may take to arrive
        "role_activation": {"lookback_hours": 24, "minutes_before": 90, "wait_minutes": 60},
        # a disabled account refused this often within the window is reported once a week
        "account_state": {"disabled_attempts_window_hours": 3, "disabled_attempts_min": 10},
        "legacy_auth": {"allowed_users": []},
        # {"scanner@contoso.com": ["198.51.100.10", "203.0.113.0/28"]}: any successful sign-in of the account
        # from another IP raises a High alert; legacy auth from the pinned IPs counts as expected.
        "pinned_accounts": {"accounts": {}},
        "device_code": {"allowed_users": []},
        # account context (roles, MFA exclusions from Conditional Access, state), refreshed from Entra ID
        "account_sync_hours": 12,
        # emergency access accounts (UPN patterns and/or group object ids): any sign-in raises an alert
        "breakglass_accounts": [],
        "breakglass_groups": [],
        "mfa_exempt_watch": {"min_failures": 3, "window_hours": 24, "seed_accounts_per_run": 40},
        "mfa_exposure_report": {"unused_days": 90, "password_max_days": 365},
        "session_theft": {"lookback_hours": 24},
        # MFA-method / password changes (directory audit) judged by where they were made and what signs in after
        "mfa_change": {"lookback_hours": 24, "include_guests": False, "new_account_days": 7},
        # fresh MFA through a hosting network (AiTM proxy) / session moving networks right after a fresh MFA
        "aitm_replay": {"window_minutes": 180},
        # addresses another finding proved to be an attacker's count against every sign-in from them, to any
        # account, for this many days (indicators.py)
        # network_min_accounts: a network from which the passwords of this many accounts were guessed at and nobody
        # ever signed in counts against what gets past a password from it (0 = off)
        "hostile_indicators": {"enabled": True, "days": 7, "network_min_accounts": 3},
        # several accounts with an odd sign-in (past the password, outside their usual surroundings) within the
        # window, all from one network new to the tenant / a hosting or VPN network, or with one never-seen client
        "signin_wave": {"window_hours": 6, "min_accounts": 4},
        "password_not_completed": {"settle_minutes": 15, "window_hours": 3},
        # a user reported an MFA prompt as not theirs: the audit entries that say so (by name), how close in time the
        # failed sign-in must be to count as the one that caused the prompt, and how long to wait for it
        "mfa_report": {"activities": list(REPORT_ACTIVITIES), "lookback_hours": 24,
                       "match_seconds_before": 180, "match_seconds_after": 60, "wait_minutes": 120,
                       "setting_check_hours": 24},
        "attack_tooling": {"min_failures": 3},
        "new_shared_ip": {"min_accounts": 2, "new_ip_hours": 24},
        # Risk scoring: trusted_asns lower nothing but stop "VPN/hosting" points (e.g. your own ZTNA/VPN
        # provider); extra_asns adds networks: {"64500": ["My VPN provider", "vpn"]} (vpn|hosting|bulletproof|cloud);
        # suspicious_user_agents: null = built-in list, or your own list of regexes.
        # lookup_asn_names: classify unlisted networks by their registered name via RIPEstat (sends AS numbers only).
        "scoring": {"trusted_asns": [], "extra_asns": {}, "suspicious_user_agents": None, "lookup_asn_names": True},
        # corporate_types: what only a device of the organisation can have, in the directory's enrollmentType or
        # among its physical id marks ("DEP" = Apple's automated device enrolment, "ZTDID" = Windows Autopilot);
        # wait_minutes: how long the proof may take to show up
        "device_enrolment": {"corporate_types": list(enrolment.CORPORATE_TYPES), "wait_minutes": 30},
    }

    #: rule id -> a short note shown behind the rule's name in the menu (why it is inactive, what cannot be verified)
    rule_notes: dict[str, str] = {}
    #: what the time a scan reads for is measured with (a test puts a clock of its own here)
    clock = staticmethod(time.monotonic)
    # this scan: scans in a row with a time-out before it (TIMEOUT_SCANS), and whether something ran out of time in it
    _in_a_row, _timed_out = 0, False
    # this scan: the baseline a page limit cut short is still owed (and the next scan gets further) - see _scan
    _baseline_owed = False
    # this scan: up to where each check that judges what it read only once it settled judged it (rules.SETTLING; a check
    # that did not run through is not in it) - kept in the history once the findings are in the alert store
    # (SignInHistory.set_settled_lines)
    _settled: dict[str, datetime] = {}
    # this scan: the checks given up - the scan is complete without them (_judge)
    _given_up: set[str] = set()

    # ---------------------------------------------------------------- run
    def run(self, ctx: PluginContext) -> list[Finding]:
        """One scan. Nothing it reads is lost when it is stopped, crashes or fails: the sign-ins it stores wait as
        "unjudged" and its bookmarks are held back (StagedState) until the findings are in the alert store
        (``ctx.when_delivered``). A scan that could not judge everything commits nothing - the next one reads
        from the same place and judges what waits, again and again until it works."""
        # (kept either way: network names looked up, and how often each rule failed or ran out of time - a scan that
        # is not complete must still count, or a rule that always fails would hold every scan back for good)
        staged = StagedState(ctx.state, direct=("asn_names", RULE_FAILURES, RULE_TIMEOUTS, STEP_TIMEOUTS,
                                                TIMEOUT_SCANS, ACCOUNT_UNREAD))
        inner = dataclasses.replace(ctx, state=staged)  # (the same lists: incomplete, what waits for delivery)
        judged: list[str] = []
        apps_seen: list[tuple[str, float]] = []
        self._settled = {}
        findings = self._scan(inner, judged, apps_seen)
        settled = dict(self._settled)
        ctx.again = inner.again  # (a copy: what it says is passed on)
        if ctx.incomplete:
            ctx.log.warning("The scan could not judge everything (%s): nothing is ticked off, the next scan judges it again",
                            linkify.cut_list(ctx.incomplete, 300, "; "))
            return findings
        path = ctx.data_dir / "signins.db"

        def done() -> None:
            # (in this order, so that a stop in between loses nothing: the application sign-ins are seen before their
            # bookmark moves - read again, they are passed over -, and what was held back is written before the
            # sign-ins are ticked off - not ticked off, they are only judged again)
            history = SignInHistory(path)
            try:
                if apps_seen:
                    apps.AppStore(history.conn).remember(apps_seen)
                staged.commit()
                history.judged(judged)
                if settled:  # (what settled after a check's line is owed a judgement: rules.SETTLING)
                    history.set_settled_lines(settled)
            finally:
                history.close()

        ctx.when_delivered(done)
        return findings

    def _scan(self, ctx: PluginContext, judged: list[str], apps_seen: list[tuple[str, float]]) -> list[Finding]:
        if "rule_notes" not in self.__dict__:
            self.rule_notes = {}
        s = ctx.settings
        history = SignInHistory(ctx.data_dir / "signins.db")
        try:
            if history.was_reset:
                ctx.log.warning("Sign-in history schema upgraded: re-importing the baseline")
                for event_type in EVENT_TYPES:
                    ctx.state.delete(f"checkpoint:{event_type}")
            now = ctx.now()
            self._baseline_owed = False  # (see _extend_baseline, _ingest)
            self._extend_baseline(ctx, history, now)
            # a refresh asked for by the user reads everything again, so that all shown data has the same age
            full, self._full_refresh = getattr(self, "_full_refresh", False), False
            self._account_sync_error = ""
            accounts = self._accounts(ctx, now, max_age=timedelta(0) if full else None)
            learning = self._seed_patterns(ctx, history, accounts, now)
            fetched, new = self._download(ctx, history, now)
            self._refresh_incomplete(ctx, history, now)
            released = history.release_held(now - PRELIMINARY_WAIT)
            if released:
                ctx.log.info("%s not completed by Entra in %d minutes: judged as listed", numbered(
                    released, "preliminary sign-in record"), PRELIMINARY_WAIT.total_seconds() // 60)
            report_off =self._report_setting(ctx, now, force=full) == tenant_settings.OFF
            # where this scan reads the audit log from (the bookmark moves only once the findings are delivered): what
            # it reads there is judged however old it is - the last scan may have been on Friday
            changes_from = self._audit_read_from(ctx)
            self._ingest_changes(ctx, history, now, reports=ctx.rule_enabled("mfa_report") and not report_off)
            if history.rerated:
                ctx.log.info("%s Entra ID Protection rated riskier after they were read: judged again",
                             numbered(history.rerated, "sign-in"))
            # what is judged: everything stored and not judged yet - this scan's new sign-ins, and what a scan
            # before this one stored and did not get to (it was stopped, it failed), or rated riskier since. A backlog
            # of days goes in portions, the oldest first: the scans after this one follow at once (ctx.again)
            per_scan = number(s, "judge_per_scan", 50000, whole=True, was=AT_LEAST_0)
            if self._baseline_owed:
                # the first scan's page limit cut its baseline short: the scans right after this one complete it, and
                # what waits is judged with all of it - as when nothing is cut (the baseline is the baseline, whichever
                # scan reads it)
                keys, new, left = [], [], 0
                ctx.again = True
                ctx.log.info("The baseline is not read completely yet (the page limit): %s wait%s to be judged until "
                             "it is - the next scan follows at once", numbered(history.waiting(), "sign-in"),
                             "s" if history.waiting() == 1 else "")
            else:
                keys, new = history.pending(per_scan or None)
                left = max(0, history.waiting() - len(keys)) if per_scan and len(keys) >= per_scan else 0
            judged.extend(keys)

            settled = self._settle_enrolments(ctx, history, new, now)
            new = settled.new
            scoring = section(s, "scoring")
            resolver = AsnNameResolver(ctx.state, enabled=bool(scoring.get("lookup_asn_names", True)))
            # sign-ins to the registration service wait until it is known what they were (registrations.py)
            named = self._registrations(ctx, history, new, now)
            there = {x.id for x in new}
            new = [x for x in new if x.id not in named.hold] + [x for x in named.release if x.id not in there]
            rc = RuleContext.build(new, history, s, now, enabled_rules=ctx.enabled_rules, asn_resolver=resolver,
                                   accounts=accounts, excluded=set(settled.excluded) | named.hold)
            rc.learning = frozenset(learning)
            rc.enrolments = settled.records
            # (with what earlier scans settled: an alert about a day's registrations names the devices of all of them)
            rc.registrations = {**self._kept_registrations(ctx), **named.matches}
            self._keep_registrations(ctx, rc, now)
            rc.changes_read_from = changes_from
            # an account the copy calls disabled may have been enabled since the copy was read (one it calls enabled,
            # disabled): worked out, and asked, before the rules say so - what is learned goes into the copy the rules
            # use. What waited in an earlier scan for that and is known now comes first.
            findings: list[Finding] = self._recheck_disabled(ctx, accounts, rc)
            rechecked = list(findings)
            limit = number(s, "rule_timeout_seconds", 60, was=AT_LEAST_0)
            by_rule: dict[str, list[Finding]] = {}
            if not self._baseline_owed:
                findings.extend(self._judge(ctx, rc, history, limit, report_off, by_rule))
            else:
                # no check runs: what they judge from the store - the wrong passwords of the last hours, the account
                # changes, the attempts that came of age - they would judge against the part of the baseline read so
                # far. The first scan with all of it judges what waits, and what came of age meanwhile: e.g.
                # rules.slow_spray looks at what settled after the last scan it ran in. (As _judge begins: no check
                # of this scan ran out of time)
                kept = ctx.state.get(TIMEOUT_SCANS)
                self._in_a_row, self._timed_out = (kept if isinstance(kept, int) and kept > 0 else 0), False
            if ctx.failing:
                ctx.log.warning("Judged without what keeps failing: %s", linkify.cut_list(ctx.failing, 300, "; "))
            stopped: TimeLimit | None = None
            marked: list[indicators.Indicator] = []
            for passes in range(1, JUDGE_PASSES + 1):
                before = indicators.counted(rc)
                try:  # what these findings prove about attacker addresses is remembered and used from here on
                    with history.time_limit(limit):
                        marked = indicators.apply(rc, findings, reuse=ctx.rule_enabled("hostile_reuse"))
                except TimeLimit as exc:  # (the alerts go out without it; counted and said as a check's time-out is)
                    stopped = exc
                    break
                except Exception:
                    ctx.log.exception("Attacker addresses could not be worked out")
                    break
                if history.timed_out or indicators.counted(rc) == before:
                    break
                # what this scan proved counts against its own later sign-ins, as it would against a later scan's (and
                # as it does when they are judged in portions): the checks judge them once more with it
                if passes == JUDGE_PASSES:
                    ctx.log.warning("The checks ran %d times and what they proved still counts against more of this "
                                    "scan's sign-ins: the alerts go out as the last run found them", passes)
                    break
                ctx.log.info("Attacker addresses proved by this scan count against its later sign-ins: the checks "
                             "judge them again")
                self._judge_again(ctx, rc, history, limit, by_rule)
                findings = rechecked + [f for found in by_rule.values() for f in found]
            # (a check that waits for what it judges to settle and ran through judged what settled up to its line - kept
            # once delivered. Switched off - mfa_report: also while nobody can report a prompt -, it owes nothing:
            # switched on again, it judges from then on, not everything of the weeks it was off. Given up - out of time
            # or failing scan after scan -, it owes nothing either: the scan is complete without it, and the next one
            # judges with it again from here, not from a line that keeps it out of time. While the baseline is owed no
            # check ran: no line moves)
            if not self._baseline_owed:
                self._settled = {rid: line(rc) for rid, line in rules.SETTLING.items()
                                 if rid in by_rule or rid in self._given_up
                                 or not (ctx.rule_enabled(rid) and not (rid == "mfa_report" and report_off))}
            if marked:
                ctx.log.info("%d attacker address(es) remembered: %s", len({m.value for m in marked}),
                             linkify.cut_list(sorted({f"{m.value} ({m.source})" for m in marked}), 300))
            if self._step_timed(ctx, "attacker_addresses", stopped is not None or history.timed_out, limit,
                                len(findings), stopped):
                rc.forget_reads()  # (what it was reading may be half there)
            findings = rules.fold_same_signin(findings)  # one sign-in, one alert
            # what each finding saw - while its background sign-ins are still stored (they go below)
            stopped = self._record_keys(ctx, rc, findings, limit)
            self._step_timed(ctx, "proof_keys", stopped is not None, limit, len(findings), stopped)
            in_a_row = self._in_a_row + 1 if self._timed_out else 0  # (TIMEOUT_SCANS: see _gives_up)
            if in_a_row != self._in_a_row:
                ctx.state.set(TIMEOUT_SCANS, in_a_row)
            if stopped is not None and ctx.incomplete:
                # the findings whose keys were not worked out come with the next scan, which judges their sign-ins
                # again: an alert's ties are worked out when it is stored - without its keys it would be tied by time
                left_out = {id(f) for f in stopped.left}
                findings = [f for f in findings if id(f) not in left_out]
            resolver.save()
            if ctx.rule_enabled("app_signins"):
                if ctx.incomplete:  # (its bookmark is held back: what it counted now, the next scan would count again)
                    ctx.log.info("App sign-ins: read by the next scan - this one could not judge everything")
                else:
                    findings.extend(self._app_signins(ctx, history, now, apps_seen))
            ctx.state.set(DATA_AS_OF, now.isoformat())  # the sign-in history is complete up to here
            # (cleared after the rules: a background record read late is judged before it goes; what still waits
            # to be judged is never cleared - nor are the background sign-ins it is to be judged with: those of the
            # hours before the oldest sign-in that waits for a later scan. This scan's own go with the next scan's
            # purge, once they are delivered - unless this scan could not judge everything, or judged only a portion)
            waits_from = history.oldest_waiting() if ctx.incomplete or left else None
            background = min(now, waits_from) if waits_from else now
            for_hours = duration(s, "non_interactive_retention_hours", 3, "hours", was=float)
            history.purge(now - duration(s, "retention_days", 30, "days", was=float), background - for_hours,
                          unknown_from=now)
            self._compact(ctx, history, now)
            status = f"{numbered(fetched, 'sign-in')} fetched, {len(new):,} new, {numbered(len(findings), 'finding')}"
            if left:
                # (a scan that could not judge everything does not ask for the next one at once: it judges the same
                # sign-ins again at the usual time - it must not spin)
                ctx.again = bool(keys) and not ctx.incomplete
                ctx.log.info("%s sign-ins judged, %s still wait: %s", f"{len(keys):,}", f"{left:,}",
                             "the next scan follows at once" if ctx.again else "the scans after this one judge them")
                status = (f"{fetched:,} fetched, {len(keys):,} judged, {left:,} still wait"
                          f"{'s' if left == 1 else ''}, {numbered(len(findings), 'finding')}")
            ctx.log.info(status + f" (history {history.count():,})")
            ctx.set_status(status)
            return findings
        finally:
            history.close()

    def _judge(self, ctx: PluginContext, rc: RuleContext, history: SignInHistory, limit: float,
               report_off: bool, by_rule: dict[str, list[Finding]] | None = None) -> list[Finding]:
        """Run the checks over what this scan judges, each within ``limit`` seconds (0: no limit), and keep count of
        those that crash and those that run out of time - apart: they are told apart.

        A check that crashes keeps the scan incomplete (judged again by the next scan) until it failed RULE_GIVE_UP
        times in a row; from then on the scans are complete without it. One that runs out of time is stopped where it
        next asks the history and what it found is dropped (it is not all it would have found): the first time, the
        scan is incomplete - the next one judges the same sign-ins again -, from the second time in a row on
        (TIMEOUT_GIVE_UP) the scan is complete without it - those sign-ins are not judged by it, the next ones are. So
        it is too from the second scan in a row with any time-out (_gives_up). The user is told which check and why,
        either way. (The checks given up in this scan: _given_up.)"""
        kept = ctx.state.get(TIMEOUT_SCANS)
        self._in_a_row, self._timed_out = (kept if isinstance(kept, int) and kept > 0 else 0), False
        self._given_up = set()
        before = {key: ctx.state.get(key) for key in (RULE_FAILURES, RULE_TIMEOUTS)}
        failures, slow = ({k: int(v) for k, v in kept.items() if ctx.rule_enabled(k)} if isinstance(kept, dict) else {}
                          for kept in before.values())
        findings: list[Finding] = []
        took: list[tuple[float, str]] = []
        for rule in RULES:
            rid, name = rule.meta.id, rule.meta.name
            if not ctx.rule_enabled(rid) or (rid == "mfa_report" and report_off) or rid == "hostile_reuse":
                continue
            out = _run_rule(rule, rc, history, limit)
            took.append((out.seconds, rid))
            if out.timed_out:
                slow[rid] = slow.get(rid, 0) + 1
                at = _rule_place(out.stopped) if out.stopped is not None else ""
                why = (f"did not finish within {limit:g} s on {len(rc.new):,} sign-ins"
                       + (f"; it was at {at}" if at else ""))
                given_up = self._gives_up(slow[rid])
                ctx.log.warning("Rule %s %s (%s in a row): what it found is dropped - %s", rid, why,
                                numbered(slow[rid], "scan"),
                                "these sign-ins are judged without it, the next ones with it again" if given_up
                                else "the next scan judges these sign-ins again")
                (ctx.failing if given_up else ctx.incomplete).append(f"the check '{name}' ({why})"[:200])
                if given_up:
                    self._given_up.add(rid)
                rc.forget_reads()  # (what it was reading may be half there)
                continue
            slow.pop(rid, None)  # (it ended within its time: no longer "in a row")
            if out.error is not None:
                exc = out.error
                ctx.log.error("Rule %s failed", rid, exc_info=exc)
                failures[rid] = failures.get(rid, 0) + 1
                if failures[rid] >= RULE_GIVE_UP:  # it failed in the scans before too: the rest goes on
                    ctx.failing.append(f"the check '{name}' ({type(exc).__name__}: {exc})"[:200])
                    self._given_up.add(rid)
                else:
                    ctx.incomplete.append(f"the rule '{name}' ({rid}) failed: {type(exc).__name__}: {exc}"[:200])
                rc.forget_reads()
                continue
            failures.pop(rid, None)
            if limit and out.seconds > limit:  # (it asked the history nothing after its time was up: it judged all)
                ctx.log.warning("The check '%s' took %.0f s, more than its %g s: it finished all the same - what it "
                                "found is kept", name, out.seconds, limit)
            findings.extend(out.found)
            if by_rule is not None:  # (what each check found: _judge_again replaces it)
                by_rule[rid] = out.found
        for key, counted in ((RULE_FAILURES, failures), (RULE_TIMEOUTS, slow)):
            if counted != (before[key] if isinstance(before[key], dict) else {}):
                ctx.state.set(key, counted)
        # how long the checks took - a scan that gets slow is seen in the log before it is a problem
        total = sum(seconds for seconds, _rid in took)
        slowest = ", ".join(f"{rid} {seconds:.1f} s" for seconds, rid in sorted(took, reverse=True)[:3])
        ctx.log.log(logging.INFO if total >= 1 else logging.DEBUG, "The checks took %.1f s for %s sign-ins; the "
                    "slowest: %s", total, f"{len(rc.new):,}", slowest)
        return findings

    @staticmethod
    def _judge_again(ctx: PluginContext, rc: RuleContext, history: SignInHistory, limit: float,
                     by_rule: dict[str, list[Finding]]) -> None:
        """The checks that got through (``by_rule``: what each found) once more over the same sign-ins, with the
        attacker addresses the scan proved since (indicators.counted). One that does not get through again keeps what
        it found before - without them; nothing is counted (the sign-ins were judged)."""
        for rule in RULES:
            rid = rule.meta.id
            if rid not in by_rule:
                continue
            out = _run_rule(rule, rc, history, limit)
            if out.timed_out or out.error is not None:
                ctx.log.warning("The check '%s' did not get through again (%s): its alerts go out as it found them "
                                "first, without the attacker addresses this scan proved", rule.meta.name,
                                f"not within {limit:g} s" if out.timed_out else f"{type(out.error).__name__}: {out.error}")
                rc.forget_reads()
                continue
            by_rule[rid] = out.found

    def _gives_up(self, in_a_row: int) -> bool:
        """A check or step ran out of time, the ``in_a_row``-th scan in a row: is it given up - the scan complete
        without what it did not get to? From the TIMEOUT_GIVE_UP-th time in a row on - and in any scan that follows
        TIMEOUT_GIVE_UP - 1 scans in a row with a time-out (TIMEOUT_SCANS), whichever ran out of time in them: checks
        out of time in turn would otherwise keep every scan incomplete, and nothing would ever be ticked off."""
        self._timed_out = True
        return in_a_row >= TIMEOUT_GIVE_UP or self._in_a_row + 1 >= TIMEOUT_GIVE_UP

    def _step_timed(self, ctx: PluginContext, step: str, out_of_time: bool, limit: float, count: int,
                    stopped: TimeLimit | None = None) -> bool:
        """How a step after the checks went (STEPS): one that ran out of its time is counted and said as a check that
        does (see _judge) - the first time, the scan is incomplete and the next one judges the same sign-ins again;
        from the second time in a row on (_gives_up), the scan is complete without what it did not get to. Returns
        ``out_of_time``."""
        kept = ctx.state.get(STEP_TIMEOUTS)
        slow = {k: int(v) for k, v in kept.items() if k in STEPS} if isinstance(kept, dict) else {}
        before = dict(slow)
        if not out_of_time:
            slow.pop(step, None)
        else:
            slow[step] = slow.get(step, 0) + 1
            at = _rule_place(stopped) if stopped is not None else ""
            why = (f"did not finish within {limit:g} s on {count:,} finding{'' if count == 1 else 's'}"
                   + (f"; it was at {at}" if at else ""))
            given_up = self._gives_up(slow[step])
            ctx.log.warning("%s %s (%s in a row): %s", STEPS[step], why, numbered(slow[step], "scan"),
                            "the findings go out without what it did not get to" if given_up
                            else "the next scan judges these sign-ins again")
            (ctx.failing if given_up else ctx.incomplete).append(f"the check '{STEPS[step]}' ({why})"[:200])
        if slow != before:
            ctx.state.set(STEP_TIMEOUTS, slow)
        return out_of_time

    def _extend_baseline(self, ctx: PluginContext, history: SignInHistory, now: datetime) -> None:
        """If baseline_days was raised, fetch the missing older interactive sign-ins once (never treated as new)."""
        if ctx.state.get("checkpoint:interactiveUser") is None:
            return  # first run imports the full baseline anyway
        want = now - min(timedelta(days=30), duration(ctx.settings, "baseline_days", 30, "days", was=float))
        have = parse_time(ctx.state.get("baseline_from:interactiveUser") or "") if ctx.state.get(
            "baseline_from:interactiveUser") else history.oldest()
        if have is None or want >= have - timedelta(hours=1):
            return
        api = _api(ctx.settings)
        flt = f"createdDateTime ge {graph_time(want)} and createdDateTime le {graph_time(have)}"
        if api == "beta":
            flt += " and signInEventTypes/any(t: t eq 'interactiveUser')"
        ctx.set_status(f"Extending baseline back to {want.astimezone():%d.%m.}...")
        added, oldest, cut = 0, None, False
        for page in ctx.graph.get_pages(f"/{api}/auditLogs/signIns", {"$filter": flt, "$top": "1000"},
                                        max_pages=number(ctx.settings, "max_pages_per_run", 400, was=int)):
            ctx.check_cancelled()
            rows = [SignIn.from_graph(r, "interactiveUser") for r in page]
            added += len(history.add(rows))
            for r in rows:
                if oldest is None or r.created < oldest:
                    oldest = r.created
            cut = cut or page_cut(page)
        # newest first: a read the page limit cut short is complete from its oldest sign-in on - the next scan goes on
        # from there (the second it lies in is asked for again)
        reached = (oldest + timedelta(seconds=1)) if cut and oldest is not None else want
        # (still owed, and the next scan gets further: what waits is judged once it is all there - see _scan)
        self._baseline_owed = self._baseline_owed or want < reached < have
        ctx.state.set("baseline_from:interactiveUser", reached.isoformat())
        ctx.log.info("Baseline extended back to %s: %d older interactive sign-ins added%s", graph_time(reached), added,
                     f" (back to {graph_time(want)} in the scans after this one)" if reached != want else "")

    @staticmethod
    def _event_types(s: dict) -> list[str]:
        if _api(s) != "beta":
            return ["interactiveUser"]  # v1.0 only returns interactive sign-ins
        # (none at all: sign-ins by hand only, as it always was - one of another shape counts as the declared default)
        types = [t for t in texts(s, "event_types", list(EVENT_TYPES[:2]), absent=[]) if t in EVENT_TYPES]
        return types or ["interactiveUser"]

    def _download(self, ctx: PluginContext, history: SignInHistory, now: datetime) -> tuple[int, list[SignIn]]:
        """Read the sign-ins: what is new of each kind, then a portion of what scans before this one owe - all of it
        within the scan's time for reading (download_seconds_per_scan), the new ones in time slices at once
        (download_streams). Says how long the reading took when that was long or cut short, and fills ``ctx.behind``
        when RADAR does not keep up. Returns (how many were fetched, the new ones)."""
        s = ctx.settings
        limit = number(s, "download_seconds_per_scan", 240, was=AT_LEAST_0)
        reading = Downloader(ctx.graph, streams=self._streams(s), seconds=limit, clock=self.clock,
                             stop=ctx.stop_event, log=ctx.log)
        fetched, new = 0, []
        dropped = [line for t in self._owed_kinds(ctx) for line in self._age_out(ctx, t, now)]
        owed = {t for t in self._event_types(s) if ctx.state.get(f"backlog:{t}")}  # from scans before this one
        for event_type in self._event_types(s):
            n, fresh = self._ingest(ctx, history, event_type, now, reading)
            fetched += n
            new.extend(fresh)
        for event_type in sorted(owed):
            n, fresh = self._work_backlog(ctx, history, event_type, now, reading)
            fetched += n
            new.extend(fresh)
        # how long it took - a tenant that grows past what a scan reads is seen in the log before it is a problem
        took = reading.took()
        streams = "one stream" if reading.most == 1 else f"{reading.most} streams at once"
        if reading.one_at_a_time and reading.most > 1:
            streams += ", then one at a time ('too many requests')"
        ctx.log.log(logging.INFO if took >= 30 or reading.timed_out else logging.DEBUG,
                    "Reading sign-ins took %.0f s: %s sign-ins, with %s%s", took, f"{fetched:,}", streams,
                    f" - its time for reading ({limit:g} s) was used up: the rest is read by the scans after this one"
                    if reading.timed_out else "")
        ctx.behind[:] = self._behind(ctx, now, dropped)
        return fetched, new

    @staticmethod
    def _streams(s: dict) -> int:
        """download_streams: 1 to MAX_STREAMS - 2.5 is 2, true 1 (what is no number counts as the default, 3 - and the
        log says so, see number)."""
        return max(1, min(MAX_STREAMS, number(s, "download_streams", 3, whole=True, was=float)))

    def _ingest(self, ctx: PluginContext, history: SignInHistory, event_type: str,
                now: datetime, reading: Downloader | None = None) -> tuple[int, list[SignIn]]:
        """Read the new sign-ins of one kind: since the bookmark (less what is read again), or - the very first time -
        the baseline. ``reading``: the scan's reading (see _download); without it, in one stream without a time
        limit."""
        s = ctx.settings
        api = _api(s)
        key = f"checkpoint:{event_type}"
        checkpoint = ctx.state.get(key)
        interactive = event_type == "interactiveUser"
        if checkpoint is None:
            # (no baseline_days at all: the first scan reads 7 days back, as it always has)
            back = (duration(s, "baseline_days", 30, "days", absent=7, was=float) if interactive
                    else duration(s, "non_interactive_initial_hours", 2, "hours", was=float))
            since = now - back
            new_cutoff: datetime | None = now - duration(s, "initial_lookback_hours", 24, "hours", was=float)
            # what lies before it is the baseline - also what a later scan reads of it (JUDGE_FROM)
            ctx.state.set(JUDGE_FROM + event_type, new_cutoff.isoformat())
        else:
            # Interactive records are re-read for two hours: Entra lists some up to 1-2 hours late (the sign-in that
            # caused a reported MFA prompt) and may replace a preliminary result (e.g. 50097 -> 50074) after a while -
            # the rules that judge MFA outcomes need the final one. Cheap (few rows).
            overlap = (duration(s, "interactive_overlap_minutes", 120, "minutes", was=float) if interactive
                       else duration(s, "overlap_minutes", 20, "minutes", was=float))
            since = parse_time(checkpoint) - overlap
            new_cutoff = None
            if not interactive:
                floor = now - duration(s, "non_interactive_max_catchup_hours", 6, "hours", was=float)
                if since < floor:
                    self._note_backlog(ctx, event_type, since, floor, now)
                    since = floor

        flt = f"createdDateTime ge {graph_time(since)}"
        if api == "beta":
            flt += f" and signInEventTypes/any(t: t eq '{event_type}')"
        params = {"$filter": flt, "$top": "1000"}
        ctx.set_status(f"Fetching {event_type} sign-ins since {timefmt.stamp(since)}...")

        newest = parse_time(checkpoint) if checkpoint else None
        if reading is not None and new_cutoff is None:
            # after a scan before it (also the catch-up after RADAR was off): in time slices at once, within the time
            fetched, fresh, newest = self._read_slices(ctx, history, event_type, api, since, now, newest, reading)
        else:
            # the very first scan: its baseline - in one stream and without a time limit, as it always was
            fetched, fresh, oldest, cut = 0, [], None, False
            for page in ctx.graph.get_pages(f"/{api}/auditLogs/signIns", params,
                                            max_pages=number(s, "max_pages_per_run", 400, was=int)):
                ctx.check_cancelled()
                rows = [SignIn.from_graph(r, event_type) for r in page]
                fetched += len(rows)
                inserted = history.add(rows, unjudged=True, since=new_cutoff)  # (older: the baseline, nothing to judge)
                fresh.extend(x for x in inserted if new_cutoff is None or x.created >= new_cutoff)
                for r in rows:
                    if newest is None or r.created > newest:
                        newest = r.created
                    if oldest is None or r.created < oldest:
                        oldest = r.created
                cut = cut or page_cut(page)
                if fetched and fetched % 5000 < len(rows):
                    ctx.set_status(f"Fetching {event_type} sign-ins... {fetched:,}")
            if cut and oldest is not None:
                # Graph lists the newest first: what the page limit left unread lies between ``since`` and the oldest
                # one read. It is owed, like the hours RADAR was not running, and read by the scans after this one. (Of
                # a first run only what is to be judged: the baseline before it is completed by _extend_baseline - up to
                # there.)
                start = since if new_cutoff is None else max(since, new_cutoff)
                if start < oldest:
                    self._note_backlog(ctx, event_type, start, oldest + timedelta(seconds=1), now,
                                       why="more than one scan reads at once")
                    if new_cutoff is not None and interactive:
                        ctx.state.set("baseline_from:interactiveUser", start.isoformat())
                if new_cutoff is not None and interactive:
                    # the baseline is completed by the scans after this one (_extend_baseline): what this one is to
                    # judge waits until it is all there - judged on a part of it, it would come out otherwise
                    self._baseline_owed = True
        ctx.state.set(key, (newest or now).isoformat())
        ctx.log.info("%s: fetched %d since %s, %d new", event_type, fetched, graph_time(since), len(fresh))
        return fetched, fresh

    def _read_slices(self, ctx: PluginContext, history: SignInHistory, event_type: str, api: str, since: datetime,
                     now: datetime, newest: datetime | None,
                     reading: Downloader) -> tuple[int, list[SignIn], datetime | None]:
        """Read the sign-ins of one kind from ``since`` on: the range in equal time slices (_slices), each a chain of
        requests of its own, fetched at once by the reading's streams - and stored here, on the scan's own thread, as
        the pages arrive. (One slice asks exactly what one request always asked.)

        A slice that stopped with more to read - its page limit, the scan's time for reading - leaves the rest owed:
        Graph lists the newest first, so that is what lies between the slice's start and the oldest sign-in read in it
        (the second it lies in is asked for again), or the whole slice when none was. The bookmark is the newest sign-in
        read - or now, when the newest slice read none: what lies before now is owed then, all of it.
        Returns (how many were fetched, the new ones, the bookmark)."""
        bounds = _slices(since, now, reading.streams_now())
        # (the page limit shared out between the slices: one reads what one always read)
        per_slice = max(1, math.ceil(number(ctx.settings, "max_pages_per_run", 400, was=int) / len(bounds)))
        kind = f" and signInEventTypes/any(t: t eq '{event_type}')" if api == "beta" else ""
        chains: dict[Chain, tuple[datetime, datetime | None]] = {}
        for lo, hi in reversed(bounds):  # (the newest first: read one after the other, it is read first)
            # (a bound is asked for with "le", as everywhere else: what Microsoft documents for this field and is known
            # to take; a sign-in on that very second is in both answers - it is the later slice's, below)
            flt = f"createdDateTime ge {graph_time(lo)}" + (f" and createdDateTime le {graph_time(hi)}" if hi else "")
            chains[Chain(f"/{api}/auditLogs/signIns", {"$filter": flt + kind, "$top": "1000"}, per_slice)] = (lo, hi)
        if len(chains) > 1:
            ctx.log.debug("%s: read in %d time slices at once", event_type, len(chains))
        fetched, fresh, oldest = 0, [], {}
        judge_from = self._judge_from(ctx, event_type)
        with contextlib.closing(reading.pages(list(chains))) as pages:
            for chain, page in pages:
                ctx.check_cancelled()
                lo, hi = chains[chain]
                rows = [r for r in (SignIn.from_graph(x, event_type) for x in page)
                        if (lo == since or r.created >= lo) and (hi is None or r.created < hi)]
                fetched += len(rows)
                fresh.extend(x for x in history.add(rows, unjudged=True, since=judge_from)
                             if judge_from is None or x.created >= judge_from)
                for r in rows:
                    if newest is None or r.created > newest:
                        newest = r.created
                    if chain not in oldest or r.created < oldest[chain]:
                        oldest[chain] = r.created
                if fetched and fetched % 5000 < len(rows):
                    ctx.set_status(f"Fetching {event_type} sign-ins... {fetched:,}")
        gaps = []
        for chain, (lo, hi) in chains.items():
            if chain.ended:
                continue
            if chain in oldest:
                end = oldest[chain] + timedelta(seconds=1)
            else:
                end = hi or now
                if hi is None:  # (the newest slice read nothing: up to now is owed, the next scan reads on from there)
                    newest = max(newest, now) if newest else now
            if lo < end:
                gaps.append([lo, end, chain.stopped])
        for start, end, why in _joined(gaps):
            self._note_backlog(ctx, event_type, start, end, now, why=NOT_READ.get(why, NOT_READ["time"]))
        return fetched, fresh, newest

    # ------------------------------------------------- sign-ins read afterwards (RADAR was off, or too many at once)
    def _note_backlog(self, ctx: PluginContext, event_type: str, start: datetime, end: datetime, now: datetime,
                      why: str = "while RADAR was not running") -> None:
        """Sign-ins a scan did not read - RADAR was not running for longer than it reads at once, or there were more
        than a scan reads (``why``): remember them as owed - [start, end, when that was noted] (now: kept while the
        period is read in portions, for _behind). The scans after this one read them (``_owed_pages``), so a scan stays
        quick and nothing is left out - back to _read_back_to."""
        start = max(start, self._read_back_to(ctx.settings, event_type, now))
        if start >= end:
            ctx.log.warning("Skipping %s sign-ins older than %s (catch-up limit)", event_type, end)
            return
        key = f"backlog:{event_type}"
        # joined with what is owed already where they overlap or touch (a scan whose reading is cut again notes the
        # stretch before its bookmark again): owed once, since it was first noted
        periods = [[start, end, now]]
        for p in ctx.state.get(key) or []:
            try:
                periods.append([parse_time(p[0]), parse_time(p[1]), parse_time(p[2]) if len(p) > 2 else now])
            except (TypeError, ValueError, IndexError, AttributeError):
                continue
        joined: list[list[datetime]] = []
        for lo, hi, noted in sorted(periods, key=lambda p: p[0]):
            if joined and lo <= joined[-1][1]:
                joined[-1][1], joined[-1][2] = max(joined[-1][1], hi), min(joined[-1][2], noted)
            else:
                joined.append([lo, hi, noted])
        ctx.state.set(key, [[lo.isoformat(), hi.isoformat(), noted.isoformat()] for lo, hi, noted in joined])
        ctx.log.info("%s sign-ins from %s to %s (%s) are read in the scans after this one",
                     event_type, graph_time(start), graph_time(end), why)

    def _owed_kinds(self, ctx: PluginContext) -> list[str]:
        """The kinds of sign-ins a scan reads, and so may owe: those of event_types, and the applications' own
        sign-ins while their check is on."""
        return list(dict.fromkeys(self._event_types(ctx.settings)
                                  + (["servicePrincipal"] if ctx.rule_enabled("app_signins") else [])))

    def _age_out(self, ctx: PluginContext, event_type: str, now: datetime) -> list[str]:
        """What is owed of this kind and lies beyond _read_back_to by now - the scans did not get to it in time - is
        given up: said in the log, and returned as what the user is told once (ctx.behind, see _behind) - which, from
        when to when, that it was not read and will not be. Of a period only partly beyond, that part."""
        key = f"backlog:{event_type}"
        owed = ctx.state.get(key)
        if not isinstance(owed, list) or not owed:
            return []
        oldest_wanted = self._read_back_to(ctx.settings, event_type, now)
        kept, told = [], []
        for p in owed:
            try:
                start, end = parse_time(p[0]), parse_time(p[1])
            except (TypeError, ValueError, IndexError, AttributeError):
                kept.append(p)
                continue
            if start >= oldest_wanted:
                kept.append(p)
                continue
            lost = min(end, oldest_wanted)
            ctx.log.warning("%s sign-ins from %s to %s were not read and will not be: they lie further back than "
                            "RADAR reads back (%s)", event_type, graph_time(start), graph_time(lost),
                            "retention_days" if event_type == "interactiveUser"
                            else "non_interactive_backlog_days, never less than non_interactive_max_catchup_hours")
            kind = KINDS.get(event_type, f"{event_type} sign-ins")
            told.append(f"{kind[:1].upper()}{kind[1:]} from {timefmt.stamp(start)} to {timefmt.stamp(lost)} were not "
                        f"read and will not be: RADAR does not read back that far.")
            if end > oldest_wanted:
                kept.append([oldest_wanted.isoformat()] + list(p[1:]))
        if told:
            ctx.state.set(key, kept)
        return told

    @staticmethod
    def _read_back_to(s: dict, event_type: str, now: datetime) -> datetime:
        """How far back sign-ins of this kind that a scan did not read are read afterwards: sign-ins by hand as far as
        the history keeps them (retention_days - Entra keeps 30), whatever the catch-up setting; the others
        non_interactive_backlog_days, never less than the catch-up hours (with 0, what is older than them is
        skipped - what a scan's own reading left within them is read)."""
        if event_type == "interactiveUser":
            return now - min(timedelta(days=30), duration(s, "retention_days", 30, "days", was=AT_LEAST_0))
        return now - max(duration(s, "non_interactive_backlog_days", 7, "days", was=AT_LEAST_0),
                         duration(s, "non_interactive_max_catchup_hours", 6, "hours", was=AT_LEAST_0))

    def _owed_pages(self, ctx: PluginContext, event_type: str, now: datetime, api: str | None = None,
                    reading: Downloader | None = None) -> Iterator[list[dict[str, Any]]]:
        """The pages of a portion of the sign-ins owed from earlier scans (see _note_backlog): the newest gap first,
        within it from its end backwards, ``backlog_pages_per_run`` pages per scan - and, with ``reading`` (the scan's
        reading), while its time lasts. What is still owed is noted once the portion is read. ``api``: the Graph version
        to ask (default: the one the settings name)."""
        s = ctx.settings
        key = f"backlog:{event_type}"
        owed = ctx.state.get(key)
        if not owed:
            return
        api = api or _api(s)
        # [start, end, when it was noted] - or [start, end]: as RADAR noted them before it kept when (see _behind)
        pending = [list(p) for p in owed if isinstance(p, (list, tuple)) and len(p) >= 2]
        budget = max(1, number(s, "backlog_pages_per_run", 30, was=int))
        oldest_wanted = self._read_back_to(s, event_type, now)
        while pending and budget > 0:
            start, end = max(parse_time(pending[-1][0]), oldest_wanted), parse_time(pending[-1][1])
            if start >= end:
                pending.pop()
                continue
            ctx.set_status(f"Reading {event_type} sign-ins not read yet ({timefmt.stamp(start)} - {timefmt.stamp(end)})...")
            flt = f"createdDateTime ge {graph_time(start)} and createdDateTime le {graph_time(end)}"
            params = {"$filter": flt, "$top": "1000"}
            if api == "beta":  # (v1.0 lists the interactive sign-ins only, newest first as well)
                params.update({"$filter": flt + f" and signInEventTypes/any(t: t eq '{event_type}')",
                               "$orderby": "createdDateTime desc"})
            pages, oldest, out_of_time = 0, None, False
            listing = iter(ctx.graph.get_pages(f"/{api}/auditLogs/signIns", params))
            try:
                while True:
                    if reading is not None and not reading.time_left():  # (a request on its way was awaited)
                        out_of_time = reading.timed_out = True
                        break
                    try:  # (a pause for the pace ends when the reading's time does: Downloader._pausing)
                        with (reading._pausing(None) if reading is not None else contextlib.nullcontext()):
                            page = next(listing)
                    except StopIteration:
                        break
                    except PauseEnded:  # (not asked: its pause outlasted the time - it stays owed)
                        if reading.stop.is_set():   # (or RADAR is quitting: that wins, as in Downloader._read)
                            raise OperationCancelled() from None
                        out_of_time = reading.timed_out = True
                        break
                    ctx.check_cancelled()
                    pages += 1
                    for r in page:
                        created = parse_time(r["createdDateTime"])
                        if oldest is None or created < oldest:
                            oldest = created
                    yield page
                    if pages >= budget:
                        break  # this scan's portion; the rest is read by the next one
                    if page_more(page) is False:
                        break  # (all of it read: no time is needed for a page that is not there)
            finally:
                close = getattr(listing, "close", None)
                if close is not None:
                    close()
            if out_of_time:
                # the scan's time for reading is used up: what lies before the oldest one read stays owed (all of the
                # period when none of it was read), for the scans after this one
                if oldest is not None and start < oldest + timedelta(seconds=1) < end:
                    pending[-1] = [start.isoformat(), (oldest + timedelta(seconds=1)).isoformat()] + pending[-1][2:]
                break
            # the portion was used up: there may be more before the oldest one read (the second it lies in is
            # asked for again; what is already stored is not counted twice)
            more = pages >= budget and oldest is not None
            budget -= max(1, pages)
            new_end = (oldest + timedelta(seconds=1)) if more else start
            if more and start < new_end < end:
                pending[-1] = [start.isoformat(), new_end.isoformat()] + pending[-1][2:]
                break
            pending.pop()
        ctx.state.set(key, pending)

    @staticmethod
    def _judge_from(ctx: PluginContext, event_type: str) -> datetime | None:
        """From when on sign-ins of this kind are judged (JUDGE_FROM): what is older is the first scan's baseline,
        whichever scan reads it. None: no line (a first scan of a version before 1.0.16 - long past) - every sign-in
        stored afresh is judged, as before."""
        kept = ctx.state.get(JUDGE_FROM + event_type)
        try:
            return parse_time(kept) if kept else None
        except (TypeError, ValueError, AttributeError):
            return None

    def _work_backlog(self, ctx: PluginContext, history: SignInHistory, event_type: str,
                      now: datetime, reading: Downloader | None = None) -> tuple[int, list[SignIn]]:
        """Read a portion of the sign-ins owed from earlier scans (see _owed_pages) - while the scan's time for reading
        lasts (``reading``): at least one page, unless reading the new ones took all of it. What is read is kept and
        judged like any other new sign-in."""
        if reading is not None and not reading.time_left():
            reading.timed_out = True
            ctx.log.info("%s: no time left in this scan for the sign-ins still owed (%s): the scans after this one read "
                         "them", event_type, numbered(len(ctx.state.get(f"backlog:{event_type}") or []), "period"))
            return 0, []
        fetched, fresh = 0, []
        judge_from = self._judge_from(ctx, event_type)
        for page in self._owed_pages(ctx, event_type, now, reading=reading):
            rows = [SignIn.from_graph(r, event_type) for r in page]
            fetched += len(rows)
            fresh.extend(x for x in history.add(rows, unjudged=True, since=judge_from)
                         if judge_from is None or x.created >= judge_from)
        pending = ctx.state.get(f"backlog:{event_type}")
        ctx.log.info("%s: %s read afterwards, %d new%s", event_type, numbered(fetched, "sign-in"), len(fresh),
                     f"; still owed: {numbered(len(pending), 'period')}" if pending else "; nothing owed any more")
        return fetched, fresh

    def _behind(self, ctx: PluginContext, now: datetime, dropped: Sequence[str] = ()) -> list[str]:
        """What the user is told when RADAR does not keep up: sign-ins owed (see _note_backlog) for longer than
        ``behind_warn_hours`` since the oldest of them was noted ([]: it keeps up, or that is switched off) - which,
        from when to when, since when, what it means and what to do. A period RADAR noted before it kept when (two
        items) counts from now on: it is given the time now. ``dropped``: what this scan gave up (_age_out) - said
        whatever the hours, and with what is still owed: owed sign-ins are lost from then on, the reminder does not
        wait for the hours (with a catch-up as long as they, it would come only once all is lost). The kinds:
        _owed_kinds."""
        s = ctx.settings
        since, unread = None, []
        for event_type in self._owed_kinds(ctx):
            oldest_wanted = self._read_back_to(s, event_type, now)
            key = f"backlog:{event_type}"
            owed = ctx.state.get(key)
            if not isinstance(owed, list) or not owed:
                continue
            if any(isinstance(p, (list, tuple)) and len(p) == 2 for p in owed):
                owed = [list(p) + [now.isoformat()] if isinstance(p, (list, tuple)) and len(p) == 2 else p
                        for p in owed]
                ctx.state.set(key, owed)
            parts = []
            for p in owed:
                try:
                    start, end, noted = max(parse_time(p[0]), oldest_wanted), parse_time(p[1]), parse_time(p[2])
                except (TypeError, ValueError, IndexError, AttributeError):
                    continue
                if start < end:
                    parts.append((start, end, noted))
            if parts:
                unread.append((event_type, min(p[0] for p in parts), max(p[1] for p in parts), len(parts)))
                first = min(p[2] for p in parts)
                since = first if since is None else min(since, first)
        # (0: never - false, a number below 0 and nan are 0 as well. Any other number is a time - also one shorter than
        # a timedelta holds: that is at once)
        hours = number(s, "behind_warn_hours", 6, was=AT_LEAST_0)
        after = duration(s, "behind_warn_hours", 6, "hours", was=AT_LEAST_0)
        if not hours or since is None or (now - since < after and not dropped):
            return list(dropped)
        lines = [f"RADAR has not kept up with reading the sign-ins since {timefmt.stamp(since)}.", *dropped]
        for event_type, start, end, count in unread:
            kind = KINDS.get(event_type, f"{event_type} sign-ins")
            span = f"from {timefmt.stamp(start)} to {timefmt.stamp(end)}"
            lines.append(f"{kind[:1].upper()}{kind[1:]} {span} are not read yet." if count == 1
                         else f"Of the {kind} {span}, {count} stretches are not read yet.")
        pages = max(1, number(s, "backlog_pages_per_run", 30, was=int))
        limit = number(s, "download_seconds_per_scan", 240, was=AT_LEAST_0)
        # (the applications' own sign-ins are read by their check, without the scan's time for reading - unless
        # event_types names them: then they are read with the others)
        timed = [t for t, *_rest in unread if t != "servicePrincipal" or t in self._event_types(s)]
        lines.append("What is found in them is reported late. Each scan reads up to "
                     f"{pages} page{'s' if pages != 1 else ''} of 1,000 of them, the newest first"
                     + (f", while its time for reading lasts ({limit:g} s"
                        + ("; the sign-ins of applications are read without that limit" if len(timed) < len(unread)
                           else "") + ")" if limit and timed else "")
                     + ": RADAR catches up by itself once fewer sign-ins arrive than it reads.")
        lines.append("If this stays: leave the PC on (RADAR reads only while it runs), or let each scan read more - "
                     + ("raise download_seconds_per_scan or backlog_pages_per_run" if timed else
                        "raise backlog_pages_per_run")
                     + " in the settings file (RADAR > Settings > Advanced).")
        return lines

    def _compact(self, ctx: PluginContext, history: Any, now: datetime) -> None:
        """Once a week: let the history give back the room of what it purged (background sign-ins are stored by the
        thousand and deleted hours later; the file never shrinks by itself)."""
        last = ctx.state.get("compacted_at")
        if last and now - parse_time(last) < timedelta(days=7):
            return
        ctx.state.set("compacted_at", now.isoformat())
        try:
            freed = history.compact()
        except Exception:  # noqa: BLE001 - housekeeping must never cost a scan
            ctx.log.warning("The sign-in history could not be compacted", exc_info=True)
            return
        if freed:
            ctx.log.info("Sign-in history compacted: %.0f MB given back", freed / 1e6)

    @staticmethod
    def _audit_reread() -> timedelta:
        """What _ingest_changes reads again before its bookmark - the newest audit entry it read: Microsoft lists audit
        entries minutes to an hour after they happened. As far back as the audit check reads by default
        (directory_audit.OVERLAP_MINUTES; up to 1.0.15: 60 minutes before the time of the last reading)."""
        from ..directory_audit import OVERLAP_MINUTES  # (here: that module imports from this package)

        return timedelta(minutes=OVERLAP_MINUTES)

    def _audit_read_from(self, ctx: PluginContext) -> datetime | None:
        """Where the audit log is read from in this scan: the bookmark of the last delivered scan (the newest entry it
        read - as 1.0.15 kept it: when it read), less what is read again. None on the first scan (it reads the whole
        baseline: the rules keep to their own windows)."""
        mark = ctx.state.get("checkpoint:changes")
        try:
            return parse_time(mark) - self._audit_reread() if mark else None
        except (TypeError, ValueError):
            return None

    # ------------------------------------------------------- log entries
    def fetch_entry(self, ctx: PluginContext, evidence_row: dict[str, str]) -> dict[str, Any] | None:
        """The full Graph sign-in record behind an evidence row.

        A filter on a +-2 min window with the event type returns in ~2 s; GET /signIns/{id} takes ~40 s
        and does not find non-interactive sign-ins.
        """
        signin_id = evidence_row.get(self.entry_id_field) or ""
        if not signin_id:
            return None
        created, event = evidence_row.get("_created"), evidence_row.get("_event")
        if not created:
            history = SignInHistory(ctx.data_dir / "signins.db")
            try:
                known = history.get(signin_id)
            finally:
                history.close()
            if known:
                created, event = known.created.isoformat(), known.event_type
        if created:
            row = self._lookup(ctx, signin_id, datetime.fromisoformat(created), event or "")
            if row:
                return row
        try:
            return ctx.graph.get(f"/beta/auditLogs/signIns/{signin_id}")
        except Exception:
            return None

    @staticmethod
    def _lookup(ctx: PluginContext, signin_id: str, when: datetime, event: str) -> dict[str, Any] | None:
        """One sign-in by id via a +-2 min filter (fast; the time of a completed record may shift a few seconds)."""
        flt = (f"createdDateTime ge {graph_time(when - timedelta(minutes=2))} and "
               f"createdDateTime le {graph_time(when + timedelta(minutes=2))} and id eq '{signin_id}'")
        if event:
            flt += f" and signInEventTypes/any(t: t eq '{event}')"
        rows = ctx.graph.get("/beta/auditLogs/signIns", {"$filter": flt}).get("value", [])
        return rows[0] if rows else None

    def _app_signins(self, ctx: PluginContext, history: SignInHistory, now: datetime,
                     seen: list[tuple[str, float]] | None = None) -> list[Finding]:
        """Service-principal sign-ins: judged against each app's baseline (see apps.py); errors never block the scan."""
        store = apps.AppStore(history.conn)
        key = "checkpoint:servicePrincipal"
        checkpoint = ctx.state.get(key)
        since = (parse_time(checkpoint) - duration(ctx.settings, "overlap_minutes", 20, "minutes", was=float)
                 if checkpoint else now - duration(ctx.settings, "app_initial_hours", 24, "hours", was=float))
        flt = f"createdDateTime ge {graph_time(since)} and signInEventTypes/any(t: t eq 'servicePrincipal')"
        rows: list[apps.AppSignIn] = []
        try:
            try:
                pages = list(ctx.graph.get_pages("/beta/auditLogs/signIns", {"$filter": flt, "$top": "1000",
                                                                             "$select": apps.SELECT}, max_pages=200))
            except GraphError as exc:
                if exc.status != 400:
                    raise
                pages = list(ctx.graph.get_pages("/beta/auditLogs/signIns", {"$filter": flt, "$top": "1000"},
                                                 max_pages=200))
            for page in pages:
                rows.extend(apps.AppSignIn.from_graph(r) for r in page)
            oldest = min((r.created for r in rows), default=None)
            # what earlier scans left unread (a portion of it; see _note_backlog)
            for page in self._owed_pages(ctx, "servicePrincipal", now, api="beta"):
                rows.extend(apps.AppSignIn.from_graph(r) for r in page)
        except Exception as exc:
            ctx.log.warning("App sign-ins not readable: %s", exc)
            return []
        if oldest is not None and any(page_cut(p) for p in pages) and since < oldest:
            # newest first: what the page limit left unread lies before the oldest one read - owed to the next scans
            self._note_backlog(ctx, "servicePrincipal", since, oldest + timedelta(seconds=1), now,
                               why="more than one scan reads at once")
        # (ticked off as seen only when their findings are delivered - see run)
        fresh = store.new_rows(rows, remember=seen is None)
        if seen is not None:
            seen.extend((r.id, r.created.timestamp()) for r in fresh)
        findings = apps.app_findings(store, fresh, now)
        store.purge(now)
        newest = max((r.created for r in rows), default=None)
        ctx.state.set(key, (newest or now).isoformat())
        ctx.log.info("App sign-ins: %d fetched, %d new, %s", len(rows), len(fresh), numbered(len(findings), "finding"))
        return findings

    # Directory-audit sources of MFA-method / password changes (see AccountChange).
    CHANGE_FILTERS = ("loggedByService eq 'Authentication Methods'",
                      "loggedByService eq 'Self-service Password Management'",
                      "activityDisplayName eq 'Reset user password'",
                      # MFA methods that Core Directory logs (not in the Authentication Methods log)
                      "(activityDisplayName eq 'Add passwordless phone sign-in credential' or "
                      "activityDisplayName eq 'Add Passkey (device-bound)' or "
                      "activityDisplayName eq 'Add Windows Hello for Business credential' or "
                      "activityDisplayName eq 'Delete passwordless phone sign-in credential')")

    # An eligible admin role switched on (see the role_activation rule). PIM for Groups logs the activation of a
    # group's membership or ownership with the same words (category GroupManagement): it is read with it.
    ROLE_FILTER = "activityDisplayName eq 'Add member to role completed (PIM activation)'"

    def _report_setting(self, ctx: PluginContext, now: datetime, force: bool = False) -> str:
        """Is 'Report suspicious activity' on in the tenant? (enabled / off / unknown; asked once a day.) While it
        is off nobody can report a prompt: the mfa_report rule is left out and the menu says why. When the setting
        cannot be read with this sign-in (it needs Policy.Read.All) the rule stays active."""
        if not ctx.rule_enabled("mfa_report"):
            self.rule_notes.pop("mfa_report", None)
            return tenant_settings.UNKNOWN
        cfg = section(ctx.settings, "mfa_report")
        try:
            cached = json.loads(ctx.state.get("report_setting") or "{}")
        except (TypeError, ValueError):
            cached = {}
        fresh = cached.get("checked") and now - parse_time(cached["checked"]) < duration(
            cfg, "setting_check_hours", 24, "hours", within="mfa_report", was=float)
        if force or not fresh:
            try:
                state, scope = tenant_settings.report_suspicious_activity(ctx.graph)
            except GraphError as exc:
                # not allowed to read it: unknown. Anything else (throttling ...): what was known before stays
                denied = exc.status in (401, 403)
                state = tenant_settings.UNKNOWN if denied else cached.get("state", tenant_settings.UNKNOWN)
                scope = "" if denied else cached.get("scope", "")
            except Exception:  # noqa: BLE001 - no network: nothing learned
                state, scope = cached.get("state", tenant_settings.UNKNOWN), cached.get("scope", "")
            if state != cached.get("state"):
                ctx.log.info("Tenant setting 'Report suspicious activity': %s%s", state, f" ({scope})" if scope else "")
            cached = {"state": state, "scope": scope, "checked": now.isoformat()}
            ctx.state.set("report_setting", json.dumps(cached))
        state = cached.get("state", tenant_settings.UNKNOWN)
        note = {tenant_settings.OFF: "inactive: 'Report suspicious activity' is off in Entra",
                tenant_settings.UNKNOWN: "cannot verify the Entra setting"}.get(
                    state, "on for a group only" if cached.get("scope") == "group" else "")
        if note:
            self.rule_notes["mfa_report"] = note
        else:
            self.rule_notes.pop("mfa_report", None)
        return state

    def _ingest_changes(self, ctx: PluginContext, history: SignInHistory, now: datetime, reports: bool = False) -> None:
        """Fetch MFA-method and password changes for the mfa_change rule (first run: the whole baseline), and the
        reports of MFA prompts for the mfa_report rule."""
        changes_wanted = ctx.rule_enabled("mfa_change")
        roles_wanted = ctx.rule_enabled("role_activation")
        if not changes_wanted and not reports and not roles_wanted:
            return
        cfg = section(ctx.settings, "mfa_report")
        names = [n for n in (texts(cfg, "activities", REPORT_ACTIVITIES, within="mfa_report") or REPORT_ACTIVITIES)
                 if "'" not in n]
        report_names = {n.lower() for n in names} if reports else set()
        # the newest entry read (1.0.15 kept when it read: read from there, it reads more): audit entries arrive late
        checkpoint = ctx.state.get("checkpoint:changes")
        since = (parse_time(checkpoint) - self._audit_reread() if checkpoint
                 else now - min(timedelta(days=30), duration(ctx.settings, "baseline_days", 30, "days", was=float)))
        wanted = [(flt, since) for flt in (self.CHANGE_FILTERS if changes_wanted else ())]
        if roles_wanted:
            # the first time (also after an update): what the rule looks back on, not the whole baseline
            cfg_roles = section(ctx.settings, "role_activation")
            first = not ctx.state.get("checkpoint:roles")
            wanted.append((self.ROLE_FILTER, max(now - duration(cfg_roles, "lookback_hours", 24, "hours",
                                                                within="role_activation", was=float),
                                                 now - timedelta(days=30)) if first else since))
        if report_names:
            # the first time this is read (also after an update): what was reported within the rule's window
            first = not ctx.state.get("checkpoint:reports")
            wanted.append(("(" + " or ".join(f"activityDisplayName eq '{n}'" for n in names) + ")",
                           min(since, now - duration(cfg, "lookback_hours", 24, "hours", within="mfa_report",
                                                     was=float))
                           if first else since))
        audits: list[dict] = []
        try:
            for flt, start in wanted:
                for page in ctx.graph.get_pages("/v1.0/auditLogs/directoryAudits",
                                                {"$filter": f"activityDateTime ge {graph_time(start)} and {flt}",
                                                 "$top": "999"}, max_pages=50):
                    ctx.check_cancelled()
                    audits.extend(page)
        except Exception as exc:  # the sign-in rules must not depend on the audit log
            ctx.log.warning("Could not read MFA/password changes from the audit log: %s", exc)
            return
        if report_names:
            ctx.state.set("checkpoint:reports", now.isoformat())
        if roles_wanted:
            ctx.state.set("checkpoint:roles", now.isoformat())
        audits.sort(key=lambda a: a.get("activityDateTime") or "")
        # "User registered security info" does not name the method; the preceding "started" event does
        started: dict[str, tuple[datetime, str]] = {}
        changes = []
        for a in audits:
            if (a.get("activityDisplayName") or "").strip().lower() in report_names:
                report = AccountChange.from_report(a)
                if report:
                    changes.append(report)
                continue
            if (a.get("activityDisplayName") or "").lower() == "user started security info registration":
                method = next((str(d.get("value")) for d in a.get("additionalDetails") or []
                               if isinstance(d, dict) and d.get("key") == "AuthenticationMethod"), "")
                uid = next((t.get("id") for t in a.get("targetResources") or [] if t.get("id")), "")
                if uid and method:
                    started[uid] = (parse_time(a["activityDateTime"]), method)
                continue
            prior = started.get(next((t.get("id") for t in a.get("targetResources") or [] if t.get("id")), ""))
            method = prior[1] if prior and parse_time(a["activityDateTime"]) - prior[0] < timedelta(minutes=30) else ""
            change = AccountChange.from_audit(a, method)
            if change:
                changes.append(change)
        added = history.add_changes(changes)  # duplicates from the overlap are ignored
        # the bookmark: the newest entry read (in Microsoft's time, as the audit check keeps it) - now when none was
        newest = max((parse_time(a["activityDateTime"]) for a in audits if a.get("activityDateTime")), default=None)
        ctx.state.set("checkpoint:changes", (newest or now).isoformat())
        if added:
            ctx.log.info("%s recorded (MFA methods, passwords, reported prompts, role activations)",
                         numbered(added, "account event"))

    def _refresh_incomplete(self, ctx: PluginContext, history: SignInHistory, now: datetime) -> None:
        """Re-read preliminary records (no UPN/network yet) until Entra has completed them.

        Without this an MFA interrupt of the user himself stays 'unknown network' and can look like an attacker
        who got past the password (error 50074 from the user's own computer is logged first without ASN/UPN).
        """
        if _api(ctx.settings) != "beta":
            return
        rows = history.incomplete(now - duration(ctx.settings, "refresh_incomplete_hours", 6, "hours", was=float),
                                  limit=number(ctx.settings, "refresh_incomplete_max", 10, was=int))
        before = history.enriched
        for s in rows:
            ctx.check_cancelled()
            try:
                raw = self._lookup(ctx, s.id, s.created, s.event_type)
            except Exception as exc:  # never let this block the scan
                ctx.log.debug("Re-reading sign-in %s failed: %s", s.id, exc)
                continue
            if raw:  # (a risk rating Entra added meanwhile has the sign-in judged again: see SignInHistory.add)
                history.add([SignIn.from_graph(raw, s.event_type)], unjudged=True)
        if rows:
            ctx.log.info("Re-read %s, %d completed by Entra since", numbered(len(rows), "incomplete sign-in record"),
                         history.enriched - before)

    @staticmethod
    def _directory_device(ctx: PluginContext, device_id: str) -> dict | None:
        """The directory's record of a device (what says whether it is the organisation's own), or None."""
        if not enrolment.GUID.match(device_id):
            return None
        data = ctx.graph.get("/v1.0/devices", {"$filter": f"deviceId eq '{device_id}'",
                                               "$select": enrolment.DEVICE_SELECT})
        values = (data or {}).get("value") or []
        return values[0] if values else None

    # ----------------------------------------------------- registrations
    def _registrations(self, ctx: PluginContext, history: SignInHistory, new: list[SignIn],
                       now: datetime) -> "registrations.Outcome":
        """What the sign-ins to the device registration service were, by the audit log (see registrations.py).
        The audit log is only asked while there is such a sign-in."""
        if not ctx.rule_enabled("sensitive_app"):
            return registrations.Outcome()

        def entries(since: datetime) -> list[dict]:
            found: list[dict] = []
            for page in ctx.graph.get_pages(
                    "/v1.0/auditLogs/directoryAudits",
                    {"$filter": f"activityDateTime ge {graph_time(since)} and loggedByService eq 'Device Registration Service'",
                     "$top": "999"}, max_pages=5):
                found.extend(page)
            return found

        cfg = section(ctx.settings, enrolment.RULE_ID)
        types = texts(cfg, "corporate_types", list(enrolment.CORPORATE_TYPES), within=enrolment.RULE_ID) or list(
            enrolment.CORPORATE_TYPES)
        wait = max(timedelta(minutes=1), duration(cfg, "wait_minutes", registrations.WAIT.total_seconds() / 60,
                                                  "minutes", within=enrolment.RULE_ID, was=AT_LEAST_0))
        try:
            state = ctx.state.get(REGISTRATION_STATE)
            out = registrations.settle(new, history, state if isinstance(state, dict) else {}, now, entries,
                                       lambda device_id: self._directory_device(ctx, device_id), types, wait)
            if out.state != (state or {}):
                ctx.state.set(REGISTRATION_STATE, out.state)
            return out
        except Exception:  # never let this stop the scan
            ctx.log.exception("Device registrations could not be matched with the audit log")
            return registrations.Outcome()

    @staticmethod
    def _kept_registrations(ctx: PluginContext) -> dict[str, "registrations.Match"]:
        """What the scans settled about sign-ins to the registration service and kept: sign-in id -> what it was."""
        if not ctx.rule_enabled("sensitive_app"):
            return {}
        return {i: m for i, m in registrations.recall(ctx.state.get(REGISTRATION_OUTCOMES)).items() if m is not None}

    @staticmethod
    def _keep_registrations(ctx: PluginContext, rc: RuleContext, now: datetime) -> None:
        """Keep what is known of the sign-ins to the registration service this scan judges - also that nothing is - for
        a re-run of the rules (reevaluate): it asks no audit log, and the new device's own sign-in, a background one,
        is gone after a few hours. What is older than registrations.KEEP goes."""
        if not ctx.rule_enabled("sensitive_app"):
            return
        state = ctx.state.get(REGISTRATION_OUTCOMES)
        state = state if isinstance(state, dict) else {}
        try:
            kept = registrations.remember(state, rc.new, rules.registration_outcomes(rc), now)
        except Exception:  # never let this stop the scan (a re-run then leaves those alerts as they are)
            ctx.log.exception("What was known of the device registrations could not be kept")
            return
        if kept != state:
            ctx.state.set(REGISTRATION_OUTCOMES, kept)

    # -------------------------------------------------------- enrolments
    def _settle_enrolments(self, ctx: PluginContext, history: SignInHistory, new: list[SignIn],
                           now: datetime) -> "enrolment.Outcome":
        """Sign-ins of the device enrolment service: a record when the device they produced proves a corporate
        enrolment, held back while that may still show up, judged like any other otherwise (see enrolment.py).
        The audit log and the directory are only asked while such a sign-in is waiting."""
        unchanged = enrolment.Outcome(new, set(), {})
        if not ctx.rule_enabled(enrolment.RULE_ID):
            return unchanged
        cfg = section(ctx.settings, enrolment.RULE_ID)
        types = texts(cfg, "corporate_types", list(enrolment.CORPORATE_TYPES), within=enrolment.RULE_ID) or list(
            enrolment.CORPORATE_TYPES)
        wait = max(timedelta(minutes=1), duration(cfg, "wait_minutes", enrolment.WAIT.total_seconds() / 60,
                                                  "minutes", within=enrolment.RULE_ID, was=AT_LEAST_0))

        def registrations(since: datetime) -> list[dict]:
            found: list[dict] = []
            for page in ctx.graph.get_pages(
                    "/v1.0/auditLogs/directoryAudits",
                    {"$filter": f"activityDateTime ge {graph_time(since)} and activityDisplayName eq 'Register device'",
                     "$top": "999"}, max_pages=5):
                found.extend(page)
            return found

        def device(device_id: str) -> dict | None:
            return self._directory_device(ctx, device_id)

        try:
            state = ctx.state.get(ENROLMENT_STATE)
            out = enrolment.settle(new, history, state if isinstance(state, dict) else {}, now, registrations, device,
                                   types, wait)
            if out.state != state:
                ctx.state.set(ENROLMENT_STATE, out.state)
            if out.records:
                ctx.log.info("%s recognised: their sign-ins are not judged",
                             numbered(len(out.records), "corporate device enrolment"))
            return out
        except Exception:  # never let this stop the scan: everything is judged as usual
            ctx.log.exception("Device enrolments could not be worked out")
            return unchanged

    # ---------------------------------------------------------- rescore
    def reevaluate(self, ctx: PluginContext, hours: int) -> list[Finding]:
        """Run the enabled rules again over the stored history of the last ``hours`` (no Graph calls), with what the
        scans learned from Graph about those sign-ins and kept - only where the history shows that it holds every
        background sign-in the rules may read. They read all it holds: the remote desktop sign-ins of 31 days, the first
        time an address was seen, the countries of every stored sign-in, what was trusted (proof keys) ... - so that is
        where it holds them as far back as the other sign-ins: its line of background sign-ins lies at or before its
        own limit (history.background_from, kept_from - both kept by this version's purges; not known for a history of
        a version before, which kept none). Background sign-ins kept as long as the rest (non_interactive_retention_hours
        24 x retention_days) get there once this version has kept them that long. Otherwise nothing is handed back, for
        any rule: the alerts stay as the scans left them, and ``ctx.incomplete`` says why. One INFO line says which.

        Where it judges, it judges as the re-run of the release before did, which has less than the scans had in two
        ways: what has passed the history's own limit since they judged - the oldest hours of the 30 days: a network or
        device last seen then counts as new, a remote desktop session begun then as the person's place -, and what lies
        before the ``hours`` judged or before a rule's own window up to now, for an alert of a day or a week that stands
        for more than that."""
        s = ctx.settings
        history = SignInHistory(ctx.data_dir / "signins.db")
        try:
            now = ctx.now()
            whole, why = self._holds_everything(history)
            if not whole:
                ctx.incomplete.append(why)
                ctx.log.info("Open alerts not judged again: %s, and the rules read all of it - the alerts stay as the "
                             "scans left them. %s", why, self._complete_when(history, s, now))
                return []
            recent = history.query(now - timedelta(hours=hours), now)
            scoring = section(s, "scoring")
            resolver = AsnNameResolver(ctx.state, enabled=bool(scoring.get("lookup_asn_names", True)))
            known = ctx.state.get(ENROLMENT_STATE) if ctx.rule_enabled(enrolment.RULE_ID) else None
            known = known if isinstance(known, dict) else {}
            # sign-ins to the registration service still waiting for their audit entry: no rule sees them, as in a scan
            waiting = ctx.state.get(REGISTRATION_STATE) if ctx.rule_enabled("sensitive_app") else None
            waiting = waiting if isinstance(waiting, dict) else {}
            rc = RuleContext.build(recent, history, s, now, enabled_rules=ctx.enabled_rules, asn_resolver=resolver,
                                   accounts=AccountDirectory.load(ctx.data_dir / "accounts.json"),
                                   excluded=set(known.get("explained") or {}) | set(known.get("held") or {}) | set(waiting))
            # (everything of those hours is "new" here: the time-window rules keep to their own windows up to now, not
            # to a window before each of those sign-ins as for sign-ins read late)
            rc.rerun = True
            # what the scans settled about the sign-ins to the registration service: those are judged with it, the
            # others (judged before it was kept) not at all - their alerts stay as the scan left them
            kept = registrations.recall(ctx.state.get(REGISTRATION_OUTCOMES)) if ctx.rule_enabled("sensitive_app") else {}
            rc.registrations = {i: m for i, m in kept.items() if m is not None}
            rc.settled_registrations = frozenset(kept)
            findings: list[Finding] = []
            # each check within its time, as in a scan: one that runs out of it is left out - its alerts stay as the
            # scans left them (nothing is counted: a re-run judges nothing new)
            limit = number(s, "rule_timeout_seconds", 60, was=AT_LEAST_0)
            for rule in RULES:
                if not ctx.rule_enabled(rule.meta.id):
                    continue
                out = _run_rule(rule, rc, history, limit)
                if out.timed_out:
                    at = _rule_place(out.stopped) if out.stopped is not None else ""
                    ctx.log.warning("Rule %s did not finish within %g s on %s sign-ins%s: left out of this re-run - "
                                    "its alerts stay as the scans left them", rule.meta.id, limit, f"{len(rc.new):,}",
                                    f" (it was at {at})" if at else "")
                    rc.forget_reads()
                elif out.error is not None:
                    ctx.log.error("Rule %s failed", rule.meta.id, exc_info=out.error)
                    rc.forget_reads()
                else:
                    findings.extend(out.found)
            resolver.save()
            findings = rules.fold_same_signin(findings)
            stopped = self._record_keys(ctx, rc, findings, limit)
            if stopped is not None:  # (as a check that runs out of time: their alerts stay as the scans left them)
                ctx.log.warning("%s whose keys were not worked out within %g s: left out of this re-run",
                                numbered(len(stopped.left), "finding"), limit)
                left_out = {id(f) for f in stopped.left}
                findings = [f for f in findings if id(f) not in left_out]
            # A scan may have cleared the history meanwhile (the run after an update starts with the first scan;
            # --rescore beside the tray app). Each purge moves the line only forward and keeps its limit: where the line
            # still lies at or before the limit now, every background sign-in a purge took was older than what the last
            # one took of both kinds - nothing was read with less than the other sign-ins of its time
            whole, why = self._holds_everything(history)
            if not whole:
                ctx.incomplete.append(why)
                ctx.log.info("Open alerts not judged again: while the rules ran, a scan cleared the sign-in history - "
                             "%s - the alerts stay as the scans left them. %s", why, self._complete_when(history, s, now))
                return []
            ctx.log.info("Open alerts judged again with the rules as they are now: %s", why)
            return findings
        finally:
            history.close()

    @staticmethod
    def _holds_everything(history: SignInHistory) -> tuple[bool, str]:
        """Does the history hold every background sign-in as far back as it holds the others - its line of background
        sign-ins at or before its own limit, both kept by this version's purges (see reevaluate)? (yes or no, in words)"""
        line, kept = history.background_from(), history.kept_from()
        if line is not None and kept is not None and line <= kept:
            return True, (f"the sign-in history holds the background sign-ins as far back as the others (from "
                          f"{timefmt.stamp_year(kept)} on)")
        if line is None or kept is None:
            return False, ("the sign-in history does not say from when on it holds every background sign-in (it was "
                           "kept by a version before this one, or this one has not cleared it yet)")
        return False, (f"the sign-in history holds the background sign-ins in full only from {timefmt.stamp_year(line)} "
                       f"on, the others from {timefmt.stamp_year(kept)} on")

    @staticmethod
    def _complete_when(history: SignInHistory, s: dict, now: datetime) -> str:
        """When the history will hold every background sign-in as far back as the others, with the settings as they are
        now: once its limit (now less retention_days) has passed its line - never while background sign-ins are kept
        for less time than the rest. (A clock that was put forward once left the line in the future: that, too.)"""
        hours = duration(s, "non_interactive_retention_hours", 3, "hours", was=float)
        days = duration(s, "retention_days", 30, "days", was=float)
        if hours < days:
            return (f"With background sign-ins kept {hours.total_seconds() / 3600:g} hours (wrong passwords as long as "
                    f"the rest) and the rest {days.total_seconds() / 86400:g} days it never holds them all "
                    f"(non_interactive_retention_hours "
                    f"{days.total_seconds() / 3600:g} keeps them as long).")
        line = history.background_from() if history.kept_from() is not None else None
        # (not known: the next scan's purge keeps the moment it purges as the line - about now)
        return (f"With background sign-ins kept as long as the rest, it holds them all from about "
                f"{timefmt.stamp_year(max(line or now, now - days) + days)} on.")

    @staticmethod
    def _record_keys(ctx: PluginContext, rc: RuleContext, findings: list[Finding],
                     limit: float = 0) -> TimeLimit | None:
        """What the findings saw that can tie them to others (proofkeys.py) - within ``limit`` seconds (0: no limit).
        Returns the TimeLimit that stopped it (None: it got through); its ``left`` names the findings whose keys were
        not worked out - each marked with proofkeys.NOT_WORKED_OUT."""
        try:
            with rc.history.time_limit(limit):
                proofkeys.attach(rc, findings)
        except TimeLimit as exc:
            exc.left = list(getattr(exc, "left", findings))
            proofkeys.not_worked_out(exc.left)
            ctx.log.warning("What %d of %s saw could not be recorded within %g s", len(exc.left),
                            numbered(len(findings), "finding"), limit)
            return exc
        except Exception:  # noqa: BLE001
            ctx.log.exception("What the findings saw could not be recorded")
            proofkeys.not_worked_out(findings)
        return None

    # ---------------------------------------------------- live overview
    def ongoing(self, ctx: PluginContext, hours: float = 72) -> "overview.AttackOverview":
        """Password attacks running in the last ``hours`` - from the local history, independent of reminders."""
        history = SignInHistory(ctx.data_dir / "signins.db")
        try:
            scoring = section(ctx.settings, "scoring")
            # the overview names every attacking network (parallel lookups, see AsnNameResolver.prefetch)
            resolver = AsnNameResolver(ctx.state, enabled=bool(scoring.get("lookup_asn_names", True)), budget=200)
            # (a view, no scan: the checks it runs keep to the hours asked for - what the scans owe is theirs)
            rc = RuleContext.build([], rules.HistoryView(history), ctx.settings, ctx.now(),  # type: ignore[arg-type]
                                   enabled_rules=ctx.enabled_rules, asn_resolver=resolver,
                                   accounts=AccountDirectory.load(ctx.data_dir / "accounts.json"))
            result = overview.ongoing_attacks(rc, hours)
            resolver.save()
            return result
        finally:
            history.close()

    # ------------------------------------------------------------ offices
    def office_suggestions(self, ctx: PluginContext, days: int = 30, min_users: int = 4, limit: int = 12) -> list[dict]:
        """Addresses many different people sign in from that are no office yet - most likely offices (or a VPN
        exit). For the first set-up of the offices; read from the local history only."""
        from . import offices
        from .rules import IpMatcher

        path = ctx.data_dir / "signins.db"
        if not path.exists():
            return []
        known = IpMatcher(offices.trusted_map(ctx.settings))
        history = SignInHistory(path)
        try:
            since = (ctx.now() - timedelta(days=days)).timestamp()
            rows = history.conn.execute(
                "SELECT ip, COUNT(DISTINCT user_id) AS users, COUNT(*) AS n, MAX(data) FROM signins "
                "WHERE error_code=0 AND ts>=? AND ip<>'' AND user_id<>'' GROUP BY ip HAVING users>=? "
                "ORDER BY users DESC LIMIT 60", (since, min_users)).fetchall()
        finally:
            history.close()
        out = []
        for ip, users, n, sample in rows:
            if ip in known:
                continue
            s = SignIn.from_json(sample)
            info = netintel.asn_info(s.asn, None)
            out.append({"ip": ip, "users": users, "signins": n, "city": s.city, "country": s.country,
                        "lat": s.lat, "lon": s.lon, "network": f"{info[0]} ({info[1]})" if info else ""})
            if len(out) >= limit:
                break
        return out

    def host_suggestions(self, ctx: PluginContext, days: int = 30) -> list[dict]:
        """Machines that look like virtual desktops / shared hosts and are not configured yet (local history only)."""
        from . import hosts, presence

        path = ctx.data_dir / "signins.db"
        if not path.exists():
            return []
        history = SignInHistory(path)
        try:
            now = ctx.now()
            rc = RuleContext.build([], history, ctx.settings, now)
            rows = history.query(now - timedelta(days=days), now, success=True)
            return hosts.suggest(rows, ctx.settings, lambda s: rc.trusted_label(s) if rc.trusted(s) else None,
                                 lambda s: presence.device_class(s) == presence.SERVICE, rc.assessor.extra_asns)
        finally:
            history.close()

    # ------------------------------------------------- age of the data / refresh on demand
    def request_full_refresh(self) -> None:
        """The next scan also re-reads the accounts (normally only every ``account_sync_hours``): after it, sign-ins
        and account data are from the same moment. Used by the Refresh buttons of the live windows."""
        self._full_refresh = True

    def data_as_of(self, ctx: PluginContext) -> datetime | None:
        """Moment up to which ALL local data is current: the older of 'sign-in history read' and 'accounts read'.
        None = nothing has been read yet."""
        stamps = []
        try:
            stamps.append(parse_time(ctx.state.get(DATA_AS_OF)) if ctx.state.get(DATA_AS_OF) else None)
        except ValueError:
            stamps.append(None)
        stamps.append(AccountDirectory.load(ctx.data_dir / "accounts.json").synced_at)
        return None if None in stamps else min(stamps)

    def refresh_error(self) -> str:
        """Why the accounts could not be re-read in the last scan ('' = they were, or it was not their turn)."""
        return getattr(self, "_account_sync_error", "")

    def exposure_report(self, ctx: PluginContext) -> Finding | None:
        """The MFA exposure report on demand (same rule as the weekly reminder, which may be switched off).

        Built from the local data without touching the network, so a window can show it at once; the caller refreshes
        the data in the background (request_full_refresh + a scan) and builds it again. None = no account without
        MFA, or no account data yet."""
        history = SignInHistory(ctx.data_dir / "signins.db")
        try:
            now = ctx.now()
            accounts = AccountDirectory.load(ctx.data_dir / "accounts.json")
            rc = RuleContext.build([], history, ctx.settings, now, accounts=accounts)
            found = rules.mfa_exposure_report(rc)
        finally:
            history.close()
        if not found:
            return None
        f = found[0]
        f.key = "mfaexposure|on-demand"
        as_of = self.data_as_of(ctx)
        f.fields = {"Data as of": timefmt.sortable(as_of) if as_of else "unknown", **f.fields}
        return f

    # ---------------------------------------------------------- accounts
    def _accounts(self, ctx: PluginContext, now: datetime, max_age: timedelta | None = None) -> AccountDirectory:
        """Account directory, refreshed every ``account_sync_hours`` (or when older than ``max_age``); the last good
        copy is kept on errors (the error is remembered in ``_account_sync_error``). What a read could not read is
        read again by the next scan - only that part (read_missing) - and told as _tell_unread says."""
        path = ctx.data_dir / "accounts.json"
        directory = AccountDirectory.load(path)
        if max_age is None:
            max_age = duration(ctx.settings, "account_sync_hours", 12, "hours", was=float)
        groups = texts(ctx.settings, "breakglass_groups", [])

        def save(copy: AccountDirectory) -> None:
            try:
                copy.save(path)
            except OSError as exc:  # (the file stayed in use): what was read is used all the same
                ctx.log.warning("Accounts read, but not saved (%s): this scan uses them, the next one reads them again", exc)

        if directory.synced_at and now - directory.synced_at < max_age and directory.licenses_synced \
                and sorted(groups) == sorted(directory.breakglass_groups):
            try:
                if read_missing(ctx.graph, directory):
                    save(directory)
            except Exception as exc:  # (the copy as it is: what it lacks is still missing)
                ctx.log.warning("Accounts: what the copy lacks could not be read again (%s)", exc)
        else:
            try:
                ctx.set_status("Reading accounts, roles and MFA exclusions...")
                directory = sync_directory(ctx.graph, now, groups)
                save(directory)
            except Exception as exc:  # e.g. throttling: keep working with the previous snapshot
                ctx.log.warning("Account sync failed (%s); using the snapshot from %s", exc, directory.synced_at)
                self._account_sync_error = str(exc).splitlines()[0][:160] if str(exc) else type(exc).__name__
        self._tell_unread(ctx, directory)
        return directory

    def _tell_unread(self, ctx: PluginContext, directory: AccountDirectory) -> None:
        """What the copy of the accounts lacks (AccountDirectory.unread) is told (``ctx.failing``) from the second scan
        in a row on that could not read it - at once when it does not heal by itself (a group that does not exist).
        The first time it is only logged: Microsoft failing once is no news, the next scan reads it again."""
        kept = ctx.state.get(ACCOUNT_UNREAD)
        before = {str(k): int(v) for k, v in kept.items()} if isinstance(kept, dict) else {}
        counted: dict[str, int] = {}
        for unread, for_good in directory.unread.items():
            what = unread.split(" (")[0]
            counted[what] = before.get(what, 0) + 1
            if for_good or counted[what] > 1:
                ctx.failing.append(unread)
            else:
                ctx.log.warning("Accounts: not read - %s; the next scan reads it again", unread)
        if directory.unread and not getattr(self, "_account_sync_error", ""):  # (said after a Refresh click)
            self._account_sync_error = linkify.cut_list(list(counted), 160, "; ") + " could not be read"
        if counted != before:
            ctx.state.set(ACCOUNT_UNREAD, counted)

    def _recheck_disabled(self, ctx: PluginContext, accounts: AccountDirectory, rc: RuleContext) -> list[Finding]:
        """Make sure an account is disabled before a rule says so - and say what could not be said before.

        The copy of the accounts is read every ``account_sync_hours``: an account enabled in the meantime (a shared
        account taken into use again, somebody back from leave) would otherwise "sign in while disabled" with every
        sign-in until the next read, and one disabled in the meantime sign in unnoticed. Whether an account was
        disabled at a moment is worked out from the copy, the audit watch's "Account enabled" / "Account disabled" since
        and what Entra said when it was asked (AccountInfo.state_at - the same for every reader of the copy).

        Accused - a successful sign-in at a moment that calls disabled, among what is judged now - an account is asked
        about again, unless Entra's last answer about it came after that sign-in already: one request each, at most
        RECHECK_MAX in a scan. The answer goes into the copy (with the name Entra has now) and decides with the rest.

        Entra says enabled and the "Account enabled" is not on file (yet - the audit log comes minutes to an hour late;
        or the audit watch is off): nobody knows since when, so nothing is said - and nothing is forgotten. Those
        sign-ins wait (state DISABLED_UNKNOWN). Once the event is on file, a later scan places them without asking Entra
        again; what was a disabled account's comes back from here as that rule's findings, first of this scan's.

        Entra does not answer (throttled, no network: each request waits through its retries): after the first such
        request none is sent in this scan - the copy and the audit watch's events decide. Never fails the scan."""
        if not accounts.synced_at or not accounts.accounts:
            return []
        accounts.learn(account_events.load(AccountDirectory.events_path(ctx.data_dir / "accounts.json")))
        copy = accounts.synced_at.isoformat()
        kept = ctx.state.get(DISABLED_UNKNOWN)
        waiting: list[SignIn] = []
        if isinstance(kept, dict) and kept.get("copy") == copy:   # (a new copy: before it, nothing is said - see disabled_at)
            there = {s.id for s in rc.new}
            for rows in (kept.get("signins") or {}).values():
                for row in rows if isinstance(rows, list) else ():
                    try:
                        s = SignIn.from_json(row)
                    except (TypeError, ValueError, KeyError):
                        continue
                    if s.id not in there:
                        waiting.append(s)
            waiting = rc.keep(waiting)
        looked = sorted((s for s in rc.new + waiting if s.success and accounts.get(s.user_id)
                         and s.created > accounts.synced_at), key=lambda s: s.created)
        ask: list[str] = []
        for s in looked:
            acct = accounts.get(s.user_id)
            if acct.user_id not in ask and accounts.disabled_at(acct, s.created) \
                    and (acct.checked is None or s.created > acct.checked[0]):
                ask.append(acct.user_id)
        if len(ask) > RECHECK_MAX:
            ctx.log.warning("%d accounts signed in while disabled by the copy of %s and the audit log: %d are checked "
                            "with Entra, the others are judged by those", len(ask), timefmt.stamp(accounts.synced_at),
                            RECHECK_MAX)
        changed, answered = False, set()
        for n, user_id in enumerate(ask[:RECHECK_MAX]):
            ctx.check_cancelled()
            acct = accounts.get(user_id)
            if not enrolment.GUID.match(user_id):  # (an id goes into the address asked: nothing else does)
                continue
            try:
                user = ctx.graph.get(f"/v1.0/users/{user_id}",
                                     {"$select": "id,accountEnabled,userPrincipalName,displayName"}) or {}
                if not isinstance(user.get("accountEnabled"), bool):
                    raise ValueError("the answer does not say whether the account is enabled")
            except OperationCancelled:
                raise
            except Exception as exc:  # noqa: BLE001 - throttled, no network ...: the copy and the account events decide
                why = str(exc).splitlines()[0][:160] if str(exc) else type(exc).__name__
                if isinstance(exc, GraphError) and exc.status == 404:   # (gone since the copy was read: this one only)
                    ctx.log.warning("%s is not in Entra any more (%s): judged by the copy of %s and the audit log",
                                    acct.upn, why, timefmt.stamp(accounts.synced_at))
                    continue
                left = len(ask[:RECHECK_MAX]) - n - 1
                ctx.log.warning("%s could not be checked with Entra (%s): it%s is judged by the copy of %s and the audit "
                                "log; Entra is not asked again in this scan", acct.upn, why,
                                f" and {numbered(left, 'more account')}" if left else "", timefmt.stamp(accounts.synced_at))
                break
            if user.get("userPrincipalName"):  # (renamed since the copy was read: the copy shows the old name)
                acct.upn = str(user["userPrincipalName"]).lower()
            if user.get("displayName"):
                acct.display_name = str(user["displayName"])
            was = acct.enabled
            acct.learned(user["accountEnabled"], ctx.now())
            answered.add(user_id)
            changed = True
            if user["accountEnabled"]:
                again = acct.enabled_again
                ctx.log.info("%s is enabled (%s)%s", acct.upn,
                             "the copy of %s said disabled" % timefmt.stamp(accounts.synced_at) if not was
                             else "enabled again since the audit log says it was disabled",
                             f": since {timefmt.stamp(again)}, by the audit log" if again
                             else "; the audit log does not say since when (yet) - what signed in before Entra said so "
                                  "waits for it")
            else:
                ctx.log.info("%s is disabled (checked with Entra)", acct.upn)
        # not asked (or no answer): what the copy and the events say last is the state now - for the windows and the map
        for user_id in dict.fromkeys(s.user_id for s in looked):
            acct = accounts.get(user_id)
            if user_id not in answered and acct.latest != acct.enabled:
                acct.learned(acct.latest)
                changed = True
                ctx.log.info("%s is %s by the audit log since the copy of %s was read", acct.upn,
                             "enabled" if acct.enabled else "disabled", timefmt.stamp(accounts.synced_at))
        # what waited and is known now: a disabled account's sign-ins are said (the rest is let go); what is still
        # not known keeps waiting - the earliest WAIT_MAX of an account (the likeliest to be from while it was disabled)
        late = [s for s in waiting if accounts.disabled_at(accounts.get(s.user_id), s.created)]
        still: dict[str, list[SignIn]] = {}
        for s in rc.new + waiting:
            if s.success and accounts.unknown_at(accounts.get(s.user_id), s.created):
                still.setdefault(s.user_id, []).append(s)
        findings: list[Finding] = []
        if late and ctx.rule_enabled("account_state"):
            try:
                findings = rules.account_state(RuleContext.build(
                    late, rc.history, rc.settings, rc.now, enabled_rules=rc.enabled_rules, asn_resolver=rc.asn_resolver,
                    accounts=accounts))
                ctx.log.info("%s that waited turned out to be from while the account was disabled (%s)",
                             numbered(len(late), "sign-in"), linkify.cut_list(sorted({s.who for s in late}), 200))
            except Exception:  # (they wait on: the next scan tries again)
                ctx.log.exception("Sign-ins that waited could not be judged")
                for s in late:
                    still.setdefault(s.user_id, []).append(s)
        judged_now = {x.id for x in rc.new}
        new = sum(1 for items in still.values() for s in items if s.id in judged_now)
        if new:
            ctx.log.info("%s of %s %s: Entra says the account is enabled, the audit log does not say since when yet",
                         numbered(new, "sign-in"), linkify.cut_list(sorted({accounts.get(u).upn for u in still}), 200),
                         "waits" if new == 1 else "wait")
        rows = {u: [s.to_json() for s in sorted(items, key=lambda s: s.created)[:WAIT_MAX]] for u, items in still.items()} \
            if ctx.rule_enabled("account_state") else {}
        if rows:
            ctx.state.set(DISABLED_UNKNOWN, {"copy": copy, "signins": rows})
        elif kept is not None:
            ctx.state.delete(DISABLED_UNKNOWN)
        if changed:  # later scans, a re-run of the rules, the windows and the live map see it too
            try:
                accounts.save(ctx.data_dir / "accounts.json")
            except OSError as exc:  # (the file stayed in use): this scan uses it all the same
                ctx.log.warning("Accounts checked again, but not saved (%s): the next scan checks them again", exc)
        return findings

    def _seed_patterns(self, ctx: PluginContext, history: SignInHistory, accounts: AccountDirectory,
                       now: datetime) -> set[str]:
        """Learn the 30-day pattern of MFA-excluded accounts once, including their background sign-ins.

        Only a few hours of non-interactive sign-ins are kept locally, but service accounts and shared mailboxes
        mostly sign in non-interactively - without seeding, everything they normally do would look new.
        """
        seeded = ctx.state.get("seeded_patterns", {}) or {}
        todo = [a for a in accounts.mfa_excluded() if a.user_id not in seeded and a.enabled]
        if not todo:
            return set()
        # (no seed_accounts_per_run at all: 10 a scan, as it always has)
        budget = number(section(ctx.settings, "mfa_exempt_watch"), "seed_accounts_per_run", 40, absent=10,
                        within="mfa_exempt_watch", was=int)
        since = graph_time(now - timedelta(days=30))
        for acct in todo[:budget]:
            ctx.check_cancelled()
            ctx.set_status(f"Learning the pattern of {acct.upn}...")
            base = (f"createdDateTime ge {since} and userId eq '{acct.user_id}' and "
                    f"signInEventTypes/any(t: t eq 'nonInteractiveUser')")
            added = 0
            try:
                for flt in (base + " and status/errorCode eq 0", base):
                    try:
                        for page in ctx.graph.get_pages("/beta/auditLogs/signIns", {"$filter": flt, "$top": "1000"},
                                                        max_pages=1):
                            added += len(history.add([SignIn.from_graph(r, "nonInteractiveUser") for r in page]))
                        break
                    except Exception as exc:  # the status filter may not be supported
                        if flt != base:
                            continue
                        raise exc
            except Exception as exc:
                ctx.log.warning("Could not seed the pattern of %s: %s", acct.upn, exc)
                continue
            seeded[acct.user_id] = now.isoformat()
            ctx.log.info("Seeded pattern of %s with %d background sign-ins", acct.upn, added)
        ctx.state.set("seeded_patterns", seeded)
        return {a.user_id for a in todo if a.user_id not in seeded}  # still learning
