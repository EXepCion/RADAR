"""What the settings of the sign-in check come to - the same probes run with the code of this version and with the code
of the release before it, each in a process of its own, on the same made-up sign-ins (example data only). Used by
test_settings_as_before.py.

    python settings_probes.py <cases.json>      (the code that is on PYTHONPATH)

cases.json: [[case id, probe, settings], ...]. Prints one JSON line per case: [case id, what the probe found] - or
"ERROR <kind>" when the code raised. A case that runs longer than LIMIT seconds prints "HANG" and ends the process:
whoever runs it starts it again with the cases after that one."""
import copy
import json
import logging
import os
import random
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

logging.disable(logging.CRITICAL)

import radar  # noqa: E402
from radar.plugins.signin_threats import (SignInThreatsPlugin, enrolment, hosts, indicators, netintel,  # noqa: E402
                                          offices, registrations, rules)
from radar.plugins.signin_threats import plugin as plugin_module  # noqa: E402
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo  # noqa: E402
from radar.plugins.signin_threats.history import SignInHistory  # noqa: E402
from radar.plugins.signin_threats.models import SignIn  # noqa: E402
from radar.plugins.signin_threats.rules import RuleContext  # noqa: E402

LIMIT = 20.0
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
HAND, BG = "interactiveUser", "nonInteractiveUser"
DECLARED = SignInThreatsPlugin.default_settings
UPNS = ["user1@contoso.com", "svc-backup@contoso.com", "svc-x@contoso.com", "none", "true", "5", "anna@contoso.com"]
IPS = ["203.0.113.10", "203.0.113.20", "198.51.100.7", "192.0.2.1", "198.18.0.1"]
ASNS = [64500, 64501, 64502, 64510, 8075, 16509]
AGENTS = ["curl/8.0", "zgrab/0.x", "Mozilla/5.0 (Windows NT 10.0)", "python-requests/2.31", "tool5/1", "5", "True",
          "None"]


# ------------------------------------------------------------------------------------------------ the tenant
def tenant():
    """Sign-ins of a made-up tenant over ten days (old) and the last day (new): every check has something to judge."""
    rng = random.Random(7)
    places = [("CA", "Toronto", 43.65, -79.38), ("US", "Chicago", 41.88, -87.63), ("NZ", "Auckland", -36.85, 174.76),
              ("DK", "Copenhagen", 55.68, 12.57), ("NL", "Amsterdam", 52.37, 4.9), ("KR", "Seoul", 37.57, 126.98)]
    codes = [0] * 20 + [50126, 50126, 50074, 500121, 50053, 53003, 50097]
    agents = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "python-requests/2.31", "Mozilla/5.0 (iPhone)", "curl/8.0"]
    clients = ["Browser"] * 12 + ["IMAP4", "Mobile Apps and Desktop clients"]
    old, new = [], []
    n = 1200
    for i in range(2 * n):
        u = rng.randrange(40)
        cc, city, lat, lon = places[0] if rng.random() < 0.85 else rng.choice(places)
        net = rng.randrange(12)
        s = SignIn(id=f"x{i}", created=NOW - timedelta(days=10) + timedelta(minutes=i * (60 * 24 * 10 / (2 * n))),
                   user_id=f"u{u}", upn=f"user{u}@contoso.com", ip=f"203.0.113.{net}", asn=64500 + net, country=cc,
                   city=city, lat=lat, lon=lon, app="Office 365", client_app=rng.choice(clients),
                   error_code=rng.choice(codes), device_id=f"d{u}" if rng.random() < 0.7 else "",
                   device_name=f"PC-{u}" if rng.random() < 0.5 else f"CTX-A-{u % 3}",
                   interactive=rng.random() < 0.6, user_agent=rng.choice(agents),
                   session_id=f"S{u}-{i // 200}", risk_during=rng.choice(["", "", "", "", "low", "medium", "high"]),
                   auth_protocol="deviceCode" if rng.random() < 0.01 else "",
                   password_ok=rng.random() < 0.1)
        (old if i < n else new).append(s)
    # a network that only guesses: failed passwords for seven accounts, nobody signs in from it
    new += [SignIn(id=f"g{k}", created=NOW - timedelta(hours=20 - k), user_id=f"u{k}", upn=f"user{k}@contoso.com",
                   ip=f"198.18.66.{k}", asn=64666, country="RO", city="Bucharest", lat=44.43, lon=26.1, app="Office 365",
                   client_app="Browser", error_code=50126, interactive=True, user_agent="Mozilla/5.0")
            for k in range(7)]
    # the service account the list settings name
    new += [SignIn(id=f"b{k}", created=NOW - timedelta(minutes=30 + k), user_id="u99", upn="svc-backup@contoso.com",
                   ip="203.0.113.20", asn=64510, country="BR", city="Sao Paulo", lat=-23.55, lon=-46.63, app="Office 365",
                   client_app="IMAP4" if k % 2 else "Browser", error_code=0, interactive=True,
                   user_agent="python-requests/2.31", device_name="CTX-A-9")
            for k in range(4)]
    new += attacks()
    return old, new


def attacks():
    """What each check is made for, at a size its settings change: a password attack on one account from one
    address, one from rotating addresses, a spray, MFA prompts denied, a wave from one new network, a new address
    several accounts use, sign-ins from a disabled account."""
    out = []

    def add(tag, minutes_ago, user, ip, **kw):
        base = dict(id=f"{tag}{len(out)}", created=NOW - timedelta(minutes=minutes_ago), user_id=f"u{user}",
                    upn=f"user{user}@contoso.com", ip=ip, asn=64520, country="NL", city="Amsterdam", lat=52.37,
                    lon=4.9, app="Office 365", client_app="Browser", error_code=50126, interactive=True,
                    user_agent="Mozilla/5.0")
        base.update(kw)
        out.append(SignIn(**base))

    for k in range(14):                       # one account, one address: 14 wrong passwords in 70 minutes
        add("bf", 80 - 5 * k, 1, "198.51.100.66")
    for k in range(12):                       # one account, rotating addresses and countries over two days
        add("da", 60 * 4 * k + 30, 2, f"198.18.{10 + k}.1", asn=64530 + k, country=["US", "BR", "VN", "IN"][k % 4],
            city="x", lat=10.0 + k, lon=20.0 + k)
    for k in range(8):                        # one address, eight accounts in 40 minutes
        add("sp", 50 - 5 * k, 10 + k, "198.51.100.77", asn=64521, country="RO", city="Bucharest", lat=44.43, lon=26.1)
    for k in range(5):                        # MFA prompts denied
        add("mf", 40 - 4 * k, 6, "203.0.113.6", asn=64506, country="CA", city="Toronto", lat=43.65, lon=-79.38,
            error_code=500121)
    for k in range(6):                        # a wave: six accounts from one new network with a script
        add("wv", 100 + 7 * k, 20 + k, f"198.18.7.{k + 1}", asn=64511, country="CA", city="Montreal", lat=45.5,
            lon=-73.57, error_code=0, user_agent="python-requests/2.32", password_ok=True, auth_methods=["Password"])
    for k in range(3):                        # a new address three accounts sign in from
        add("ns", 20 + k, 30 + k, "198.18.9.9", asn=64512, country="CA", city="Ottawa", lat=45.42, lon=-75.7,
            error_code=0, password_ok=True, auth_methods=["Password"])
    for k in range(12):                       # a disabled account: attempts and a sign-in
        add("ds", 100 - 5 * k, 4, "198.51.100.44", asn=64522, country="DK", city="Copenhagen", lat=55.68, lon=12.57,
            error_code=50057 if k else 0)
    for k in range(4):                        # the account excluded from MFA: wrong passwords from abroad
        add("mx", 200 - 10 * k, 3, "198.51.100.33", asn=64523, country="FR", city="Paris", lat=48.85, lon=2.35)
    add("mx", 150, 3, "198.51.100.33", asn=64523, country="FR", city="Paris", lat=48.85, lon=2.35, error_code=0,
        password_ok=True, auth_methods=["Password"])
    for k in range(3):                        # correct password, MFA stopped it
        add("pw", 70 + 30 * k, 7, "198.18.4.1", asn=14061, country="DK", city="Aalborg", lat=57.05, lon=9.92,
            error_code=50074, password_ok=True, auth_methods=["Password"])
    return out


def changes():
    from radar.plugins.signin_threats.models import AccountChange

    return [AccountChange(id="c1", created=NOW - timedelta(hours=3), user_id="u8", upn="user8@contoso.com",
                          kind="method_added", detail="User registered security info (Authenticator app)",
                          actor="user8@contoso.com", actor_ip="198.18.5.5"),
            AccountChange(id="c2", created=NOW - timedelta(hours=5), user_id="u9", upn="user9@contoso.com",
                          kind="mfa_prompt_reported", detail="Suspicious activity reported"),
            AccountChange(id="c3", created=NOW - timedelta(minutes=50), user_id="u11", upn="user11@contoso.com",
                          kind="role_activated", detail="Global Administrator", actor="user11@contoso.com")]


OLD, NEW = tenant()
HISTORY = SignInHistory(":memory:")
HISTORY.add(OLD)
HISTORY.add(NEW)
HISTORY.add_changes(changes())
ACCOUNTS = AccountDirectory({
    "u3": AccountInfo(user_id="u3", upn="user3@contoso.com", mfa_excluded=["MFA exceptions group"]),
    "u4": AccountInfo(user_id="u4", upn="user4@contoso.com", enabled=False),
    "u5": AccountInfo(user_id="u5", upn="user5@contoso.com", mfa_registered=False, created="2026-12-12T00:00:00Z"),
    "u99": AccountInfo(user_id="u99", upn="svc-backup@contoso.com", breakglass=False),
}, NOW)


def rule_findings(settings, names):
    rc = RuleContext.build(list(NEW), HISTORY, settings, NOW, accounts=ACCOUNTS)
    out = []
    for name in names:
        out += [[f.rule_id, f.key, f.score] for f in getattr(rules, name)(rc)]
    return sorted(out)


# ------------------------------------------------------------------------------------------------ fakes
class State(dict):
    def get(self, key, default=None):
        return super().get(key, default)

    def set(self, key, value):
        self[key] = value

    def delete(self, key):
        self.pop(key, None)


class Graph:
    """Records what is asked; ``pages`` pages of ``size`` rows for each listing."""

    def __init__(self, pages=0, size=0):
        self.asked, self.pages, self.size = [], pages, size

    def get_pages(self, path, params=None, max_pages=None):
        self.asked.append([path, (params or {}).get("$filter", ""), max_pages])
        for n in range(self.pages):
            if max_pages and max_pages > 0 and n >= max_pages:
                return
            yield [{"id": f"p{n}-{k}", "createdDateTime": (NOW - timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "status": {"errorCode": 0}} for k in range(self.size)]

    def get(self, path, params=None):
        self.asked.append([path, (params or {}).get("$filter", ""), None])
        return {"value": []}

    def get_all(self, path, params=None, max_pages=None):
        for page in self.get_pages(path, params, max_pages):
            yield from page


def context(settings, state=None, graph=None, enabled=None):
    return SimpleNamespace(settings=settings, state=state if state is not None else State(), graph=graph or Graph(),
                           log=logging.getLogger("probe"), check_cancelled=lambda: None, set_status=lambda *_a: None,
                           rule_enabled=lambda rule: True if enabled is None else rule in enabled,
                           enabled_rules=None, stop_event=threading.Event(), incomplete=[], failing=[], behind=[],
                           again=False, data_dir=None, now=lambda: NOW)


def at(when):
    return when.isoformat() if isinstance(when, datetime) else when


# ------------------------------------------------------------------------------------------------ the probes
def p_rules(settings, names):
    return rule_findings(settings, names.split(","))


def p_context(settings):
    rc = RuleContext.build(list(NEW), HISTORY, settings, NOW, accounts=ACCOUNTS)
    a = rc.assessor
    sample = [s for s in NEW if s.upn == "svc-backup@contoso.com"] + NEW[:40]
    return {"ignore_users": [u in rc.ignore_users for u in UPNS], "breakglass": [u in rc.breakglass for u in UPNS],
            "ignore_ips": [ip in rc.ignore_ips for ip in IPS], "trusted": [rc.trusted_ips.label(ip) for ip in IPS],
            "new": len(rc.new), "virtual": [bool(rc.on_virtual_host(s)) for s in sample],
            "pins": sorted([u, labels] for u, labels, _m in rc.pins),
            "trusted_asns": sorted(a.trusted_asns), "extra": [netintel.asn_info(n, a.extra_asns) for n in ASNS],
            "agents": [bool(a.ua_re and a.ua_re.search(x)) for x in AGENTS],
            "familiar": a.familiar_after.total_seconds(), "unvouched": a.unvouched_after.total_seconds()}


def p_hosts(settings):
    return hosts.load(settings)


def p_offices(settings):
    return {"configured": offices.configured(settings),
            "offices": [[o.name, o.city, o.country, o.hq, o.ips, o.lat, o.lon] for o in offices.load(settings)],
            "trusted": offices.trusted_map(settings), "names": sorted(offices.by_name(settings))}


def p_event_types(settings):
    return SignInThreatsPlugin._event_types(settings)


def p_streams(settings):
    return SignInThreatsPlugin._streams(settings)


def p_read_back_to(settings):
    return [at(SignInThreatsPlugin._read_back_to(settings, t, NOW)) for t in (HAND, BG)]


def p_ingest(settings, kind):
    """What a scan's reading asks Graph for: the first scan (no bookmark) and a later one (a bookmark 9 h back)."""
    out = []
    for checkpoint in (None, NOW - timedelta(hours=9)):
        graph, state = Graph(), State()
        if checkpoint:
            state.set(f"checkpoint:{kind}", checkpoint.isoformat())
        h = SignInHistory(":memory:")
        try:
            SignInThreatsPlugin()._ingest(context(settings, state, graph), h, kind, NOW)
        finally:
            h.close()
        out.append([graph.asked, {k: v for k, v in state.items() if k.startswith("backlog")}])
    return out


def p_extend_baseline(settings):
    graph, state = Graph(), State()
    state.set("checkpoint:interactiveUser", NOW.isoformat())
    state.set("baseline_from:interactiveUser", (NOW - timedelta(days=3)).isoformat())
    h = SignInHistory(":memory:")
    try:
        SignInThreatsPlugin()._extend_baseline(context(settings, state, graph), h, NOW)
    finally:
        h.close()
    return graph.asked


def p_owed(settings):
    """How many pages a scan reads of what earlier scans owe (backlog_pages_per_run)."""
    graph, state = Graph(pages=200, size=1), State()
    state.set(f"backlog:{BG}", [[(NOW - timedelta(hours=5)).isoformat(), (NOW - timedelta(hours=1)).isoformat(),
                                 (NOW - timedelta(hours=4)).isoformat()]])
    pages = list(SignInThreatsPlugin()._owed_pages(context(settings, state, graph), BG, NOW))
    return [len(pages), graph.asked]


def p_behind(settings):
    state = State()
    state.set(f"backlog:{BG}", [[(NOW - timedelta(hours=9)).isoformat(), (NOW - timedelta(hours=8)).isoformat(),
                                 (NOW - timedelta(hours=7)).isoformat()]])
    ctx = context(settings, state, enabled=set())
    return SignInThreatsPlugin()._behind(ctx, NOW)


def p_app_since(settings):
    out = []
    for checkpoint in (None, NOW - timedelta(hours=2)):
        graph, state = Graph(), State()
        if checkpoint:
            state.set("checkpoint:servicePrincipal", checkpoint.isoformat())
        h = SignInHistory(":memory:")
        try:
            SignInThreatsPlugin()._app_signins(context(settings, state, graph), h, NOW, [])
        finally:
            h.close()
        out.append(graph.asked[:1])
    return out


def p_report_setting(settings):
    """Is the tenant's setting asked again, a ``hours`` after it was last asked?"""
    from radar import tenant_settings

    out = []
    for hours in (0.5, 2, 30):
        asked = []
        state = State()
        state.set("report_setting", json.dumps({"checked": (NOW - timedelta(hours=hours)).isoformat(), "state": "on",
                                                "scope": "all"}))
        before = tenant_settings.report_suspicious_activity
        tenant_settings.report_suspicious_activity = lambda graph: asked.append(1) or ("on", "all")
        try:
            SignInThreatsPlugin()._report_setting(context(settings, state), NOW)
        finally:
            tenant_settings.report_suspicious_activity = before
        out.append(len(asked))
    return out


def p_changes(settings):
    out = []
    for first in (True, False):
        graph, state = Graph(), State()
        if not first:
            state.set("checkpoint:changes", (NOW - timedelta(hours=2)).isoformat())
            state.set("checkpoint:roles", (NOW - timedelta(hours=2)).isoformat())
            state.set("checkpoint:reports", (NOW - timedelta(hours=2)).isoformat())
        h = SignInHistory(":memory:")
        try:
            SignInThreatsPlugin()._ingest_changes(context(settings, state, graph), h, NOW, reports=True)
        finally:
            h.close()
        out.append(graph.asked)
    return out


def p_refresh(settings):
    asked = []
    h = SignInHistory(":memory:")
    real = h.incomplete
    h.incomplete = lambda since, limit=None: asked.append([at(since), limit]) or real(since, limit=limit)
    try:
        SignInThreatsPlugin()._refresh_incomplete(context(settings), h, NOW)
    finally:
        h.close()
    return asked


def p_enrolment(settings):
    asked = []
    keep = enrolment.settle, registrations.settle

    def record(*args, **kw):
        asked.append([list(args[-2]), args[-1].total_seconds()])
        raise RuntimeError("recorded")

    enrolment.settle = registrations.settle = record
    try:
        p = SignInThreatsPlugin()
        h = SignInHistory(":memory:")
        try:
            p._settle_enrolments(context(settings), h, [], NOW)
            p._registrations(context(settings), h, [], NOW)
        finally:
            h.close()
    finally:
        enrolment.settle, registrations.settle = keep
    return asked


def p_accounts(settings):
    """How old the copy of the accounts may be, and which break-glass groups are read."""
    import tempfile
    from pathlib import Path

    asked = []
    keep = plugin_module.sync_directory

    def record(graph, *args, **kw):
        asked.append([repr(a) for a in args] + sorted(f"{k}={v!r}" for k, v in kw.items()))
        raise RuntimeError("recorded")

    plugin_module.sync_directory = record
    folder = Path(tempfile.mkdtemp())
    copy_ = AccountDirectory({}, NOW - timedelta(hours=5))
    copy_.licenses_synced = True
    try:
        copy_.save(folder / "accounts.json")
    except Exception:  # noqa: BLE001
        pass
    ctx = context(settings)
    ctx.data_dir = folder
    try:
        SignInThreatsPlugin()._accounts(ctx, NOW)
    except Exception as exc:  # noqa: BLE001 - the copy was to be renewed (recorded) - or the reading failed
        asked.append("recorded" if str(exc) == "recorded" else f"ERROR {type(exc).__name__}")
    finally:
        plugin_module.sync_directory = keep
    return asked


def p_seed(settings):
    state = State()
    ctx = context(settings, state)
    excluded = SimpleNamespace(mfa_excluded=lambda: [SimpleNamespace(user_id=f"u{i}", enabled=True,
                                                                     upn=f"user{i}@contoso.com") for i in range(60)])
    SignInThreatsPlugin()._seed_patterns(ctx, SimpleNamespace(add=lambda rows: []), excluded, NOW)
    return len(state.get("seeded_patterns") or [])


def p_scan(settings):
    """What a scan judges at once (judge_per_scan), each check's time (rule_timeout_seconds) and what it keeps
    (retention): the steps before and around them stand in."""
    import tempfile
    from pathlib import Path

    asked = {}
    p = SignInThreatsPlugin()
    p._extend_baseline = lambda *a, **k: None
    p._accounts = lambda *a, **k: ACCOUNTS
    p._seed_patterns = lambda *a, **k: set()
    p._download = lambda *a, **k: (0, [])
    p._refresh_incomplete = lambda *a, **k: None
    p._report_setting = lambda *a, **k: "on"
    p._audit_read_from = lambda *a, **k: None
    p._ingest_changes = lambda *a, **k: None
    p._recheck_disabled = lambda *a, **k: []
    p._record_keys = lambda *a, **k: None
    p._app_signins = lambda *a, **k: []
    p._compact = lambda *a, **k: None

    def judge(ctx, rc, history, limit, *a, **k):
        asked["limit"] = limit
        return []

    p._judge = judge
    keep = SignInHistory.pending, SignInHistory.purge

    def pending(self, limit=None):
        asked["pending"] = limit
        return keep[0](self, limit)

    def purge(self, *args, **kw):
        asked["purge"] = [at(a) for a in args]

    SignInHistory.pending, SignInHistory.purge = pending, purge
    folder = Path(tempfile.mkdtemp())
    ctx = context(settings, State(), enabled={"x"})
    ctx.data_dir = folder
    ctx.when_delivered = lambda action: None
    try:
        p._scan(ctx, [], [])
    finally:
        SignInHistory.pending, SignInHistory.purge = keep
    return asked


def p_downloader(settings):
    asked = []
    keep = plugin_module.Downloader

    class Recorder:
        def __init__(self, graph, streams=1, seconds=0.0, **kw):
            asked.extend([streams, seconds])
            raise RuntimeError("recorded")

    plugin_module.Downloader = Recorder
    try:
        h = SignInHistory(":memory:")
        try:
            SignInThreatsPlugin()._download(context(settings), h, NOW)
        except RuntimeError:
            pass
        finally:
            h.close()
    finally:
        plugin_module.Downloader = keep
    return asked


def p_indicators(settings):
    rc = RuleContext.build(list(NEW), HISTORY, settings, NOW, accounts=ACCOUNTS)
    return [list(indicators.settings(rc)),
            [[i.value, at(i.when), at(i.expires)] for i in indicators.derive_networks(rc)]]


def p_overview(settings):
    from radar.plugins.signin_threats.overview import ongoing_attacks

    rc = RuleContext.build([], HISTORY, settings, NOW, accounts=ACCOUNTS)
    result = ongoing_attacks(rc, hours=72)
    return sorted([a.account, a.kind, a.status, a.attempts] for a in result.accounts)


def p_scheduler(settings):
    """general.tick_seconds and general.startup_delay_seconds (``settings`` here: the general section)."""
    from radar.scheduler import Scheduler

    general = settings

    class Cfg:
        def get(self, *path, default=None):
            node = {"general": general}
            for part in path:
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return node

    waited = []
    stop = threading.Event()

    class Wake:
        def wait(self, timeout=None):
            waited.append(timeout)
            stop.set()

        def clear(self):
            pass

        def set(self):
            pass

    rt = SimpleNamespace(plugin=SimpleNamespace(id="p"))
    pm = SimpleNamespace(ordered=lambda: [rt], is_enabled=lambda pid: True, interval_seconds=lambda pid: 900,
                         again=lambda pid: False)
    app = SimpleNamespace(cfg=Cfg(), stop_event=stop, on_tick=lambda: None, paused=False, plugins=pm,
                          run_plugin=lambda pid: True)
    sched = Scheduler(app)
    sched._wake = Wake()
    out = {}
    try:
        sched.run()
        out["tick"] = waited
    except Exception as exc:  # noqa: BLE001
        out["tick"] = f"ERROR {type(exc).__name__}"
    stop.clear()
    sched._t0 = 1000.0
    real = time.monotonic
    time.monotonic = lambda: 1000.0 + 15
    try:
        sched._due.clear()
        sched._tick()
        due = sched._due.get("p")
        out["due"] = None if due is None else round(due - 1000.0, 3) if due < 1e15 else "HANG (never due)"
    except Exception as exc:  # noqa: BLE001
        out["due"] = f"ERROR {type(exc).__name__}"
    finally:
        time.monotonic = real
    return out


def p_manager(settings):
    """plugins.signin_threats as a whole (``settings`` here: the plug-in's entry): its interval, its rules, its
    settings as the scan gets them."""
    import tempfile
    from pathlib import Path

    from radar.config import ConfigManager
    from radar.plugin_manager import PluginManager
    from radar.store import Store

    folder = Path(tempfile.mkdtemp())
    os.environ["RADAR_HOME"] = str(folder)
    cfg = ConfigManager(folder / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: None, user_dir=folder / "none",
                       stop_event=threading.Event())
    pm.discover()
    for key, value in settings.items():
        cfg.set("plugins", "signin_threats", key, value=value)
    out = {}
    for name, fn in (("interval", lambda: pm.interval_seconds("signin_threats")),
                     ("context", lambda: (lambda c: [c.settings if c.settings != DECLARED else "DECLARED",
                                                     sorted(c.enabled_rules),
                                                     SignInThreatsPlugin._event_types(c.settings)])(
                         pm.build_context("signin_threats")))):
        try:
            out[name] = fn()
        except Exception as exc:  # noqa: BLE001
            out[name] = f"ERROR {type(exc).__name__}"
    return out


def p_retry(settings):
    """graph's wait before asking again (``settings`` here: {"value": Retry-After}), for the 1st to 3rd attempt."""
    from radar import graph

    resp = SimpleNamespace(headers={"Retry-After": settings["value"]})
    return [graph._retry_after(resp, attempt) for attempt in (1, 2, 3)]


PROBES = {name[2:]: fn for name, fn in list(globals().items()) if name.startswith("p_")}


# ------------------------------------------------------------------------------------------------ the run
def main():
    src = os.environ.get("RADAR_SRC")
    assert not src or os.path.normcase(radar.__file__).startswith(os.path.normcase(src)), radar.__file__
    cases = json.loads(open(sys.argv[1], encoding="utf-8").read())
    current = {"id": None, "began": None}

    def watchdog():
        while True:
            time.sleep(0.5)
            began = current["began"]
            if began is not None and time.monotonic() - began > LIMIT:
                sys.stdout.write(json.dumps([current["id"], "HANG"]) + "\n")
                sys.stdout.flush()
                os._exit(3)

    threading.Thread(target=watchdog, daemon=True).start()
    for case_id, probe, settings, *args in cases:
        current["id"], current["began"] = case_id, time.monotonic()
        try:
            result = PROBES[probe](copy.deepcopy(settings), *args)
            text = json.dumps([case_id, result], default=repr, allow_nan=True)
        except Exception as exc:  # noqa: BLE001
            text = json.dumps([case_id, f"ERROR {type(exc).__name__}"])
        current["began"] = None
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
