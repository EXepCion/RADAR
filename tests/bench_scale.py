"""How long each sign-in rule takes on a bigger tenant: a measurement, not a test (pytest does not collect it).

Builds a made-up tenant in a SignInHistory on a file (WAL, as the app keeps it: the indexes work as they do there),
times every rule of rules.RULES on its own - each in a process of its own, given up on after --limit seconds - and
then all of them in one process as a scan runs them, with the stages after them (on a copy of the history, so a
folder can be measured again with --dir). From the repo root, with a throw-away data folder:

    T="$(mktemp -d)" && RADAR_HOME="$(cygpath -w "$T")" .venv/Scripts/python.exe tests/bench_scale.py --scale 10 --scenario a

--scale 1: 300 accounts, 1,500 sign-ins by hand and 35,000 background sign-ins a day, those by hand kept 30 days
(--scale 10: ten such blocks). --scenario a: a scan - the newest --new sign-ins are new (default 2,000 per block);
b: the oldest slice of a 3-day backlog - --new background sign-ins of 3 days ago (default 5,000 per block); c: the
sign-ins by hand of that backlog (default 4,500 per block: 3 days). --scan: only the scan (no rule on its own). Made-up
data only: contoso.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 10.x, made-up ids. Peak memory is the process's
peak working set (Windows). Each rule's findings and the proof keys are printed as a digest: a change that only makes
the rules faster must leave every digest as it was.
"""
import argparse, copy, ctypes, hashlib, itertools, json, os, random, sqlite3, subprocess, sys, tempfile, threading, time  # noqa
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
if not os.environ.get("RADAR_HOME"):
    sys.exit("Set RADAR_HOME to a throw-away folder first (see the docstring).")
from radar.plugins.signin_threats import indicators, netintel, proofkeys, rules  # noqa: E402
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo  # noqa: E402
from radar.plugins.signin_threats.history import SignInHistory  # noqa: E402
from radar.plugins.signin_threats.models import AccountChange, SignIn  # noqa: E402
from radar.plugins.signin_threats import plugin as plugin_module  # noqa: E402
from radar.plugins.signin_threats.plugin import SignInThreatsPlugin  # noqa: E402

UTC, H, DAY, MIN, SEC = timezone.utc, timedelta(hours=1), timedelta(days=1), timedelta(minutes=1), timedelta(seconds=1)
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
BLOCK, BY_HAND, BACKGROUND = 300, 1500, 35000  # accounts, sign-ins by hand and background sign-ins a day of one block
WEIGHTS = [1e-4 if b in (7, 8) else (b + 1) ** -0.8 for b in range(BLOCK)]  # a few very busy accounts, many quiet ones
PLACES = {"CA": ("Toronto", 43.65, -79.38), "US": ("Chicago", 41.88, -87.63), "NZ": ("Auckland", -36.85, 174.76),
          "DK": ("Copenhagen", 55.68, 12.57), "FR": ("Paris", 48.86, 2.35), "KR": ("Seoul", 37.57, 126.98),
          "BR": ("Sao Paulo", -23.55, -46.63), "NL": ("Amsterdam", 52.37, 4.9)}
APPS = [(n, f"0000{k:04x}-aaaa-4bbb-8ccc-{k:012x}") for k, n in enumerate(
    ("Microsoft Teams", "Office 365 Exchange Online", "OfficeHome", "SharePoint Online", "Microsoft Edge"))]
MS, ADMIN_TOOL = sorted(netintel.MICROSOFT_TENANTS)[0], sorted(netintel.SENSITIVE_APPS)[0]
TOOLS = ("python-requests/2.32", "Mozilla/5.0", "axios/1.7", "Go-http-client/2.0")
SEQ = itertools.count()
# Accounts by their place b in a block: 1-2 busy sync accounts and 3 a scanner (the three excluded from MFA), 4 rated
# risky for days, 5 disabled with an old phone still trying, 6 disabled with a session still alive, 7-8 break-glass,
# 16+33k guessed at from rotating addresses, 17 brute force, 18 MFA fatigue + report, 19 phishing proxy, 20 device
# code, 21 stolen session; b%50==9 admins, b%33==10 no MFA method, b%100 in 11-13 a phone with an old password,
# b%35==14 travels, b%30==15 uses a VPN now and then; 70% work in an office (a trusted named location) on weekdays.


def uid(i): return f"{i:08x}-0000-4000-8000-{i:012x}"
def upn(i): return f"{('svc' if i % BLOCK in (1, 2, 3) else 'glass' if i % BLOCK in (7, 8) else 'user')}{i}@contoso.com"


def peak_mb() -> float:
    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(f"f{k}", ctypes.c_size_t) for k in range(8)]
    c, k32 = Counters(), ctypes.WinDLL("kernel32")
    c.cb, k32.GetCurrentProcess.restype = ctypes.sizeof(c), wintypes.HANDLE
    ctypes.WinDLL("psapi").GetProcessMemoryInfo(wintypes.HANDLE(k32.GetCurrentProcess()), ctypes.byref(c), c.cb)
    return c.f0 / 1e6  # PeakWorkingSetSize


def place(i: int, t: datetime, kind: str, offices: int) -> dict:
    b, ago, extra = i % BLOCK, (NOW - t).days, {}
    cc = "CA" if b % 10 < 8 else ("US", "NZ")[b % 2]
    if b % 35 == 14 and (i * 3) % 28 <= ago < (i * 3) % 28 + 3:  # travelling
        cc, ip, asn = ("DK", "FR", "KR", "BR", "NL")[i % 5], f"10.150.{i & 255}.{ago}", 4200000500 + i % 20
    elif b % 30 == 15 and t.hour % 3 == 0:
        cc, ip, asn = "NL", f"198.51.100.{i % 250 + 1}", 9009
    elif b in (1, 2, 3) or (kind == "laptop" and b % 10 < 7 and t.weekday() < 5 and 8 <= t.hour < 17):
        cc, ip, asn = "CA", f"192.0.2.{i % offices + 1}", 64500
        extra = dict(trusted_network=True, network_names=[f"Office {i % offices + 1}"])
    elif kind == "phone" and (t.hour + i) % 2:  # mobile data
        ip, asn = f"10.{100 + i % 50}.{(ago * 7 + t.hour) % 256}.{i // 50 % 256}", 64510 + i % 2
    else:
        ip, asn = f"10.{i >> 8 & 255}.{i & 255}.1", 64496 + i % 8
    city, lat, lon = PLACES[cc]
    return dict(ip=ip, asn=asn, country=cc, city=city, lat=lat, lon=lon, **extra)


def sig(i: int, t: datetime, hand: bool, kind: str, code: int = 0, offices: int = 1, **kw) -> SignIn:
    n, b = next(SEQ), i % BLOCK
    app = APPS[n % len(APPS)]
    d = dict(id=f"{n:08x}-0000-4000-9000-{n:012x}", created=t, user_id=uid(i), upn=upn(i), user_name=f"User {i}",
             interactive=hand, event_type="interactiveUser" if hand else "nonInteractiveUser", error_code=code,
             app=app[0], app_id=app[1], resource=app[0], app_owner_tenant=MS, client_credential="none",
             correlation_id=f"{n:08x}-c000-4000-8000-{n:012x}",
             client_app="Browser" if hand and kind != "phone" else "Mobile Apps and Desktop clients")
    if kind == "laptop":
        d.update(device_id=f"{i:08x}-d100-4000-8000-{i:012x}", device_name=f"LT-{i}", os="Windows10", browser="Edge 131.0",
                 trust_type="Azure AD joined", compliant=b % 5 > 0, managed=True, incoming_token="" if hand else
                 "primaryRefreshToken", user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0")
    elif kind == "phone":
        d.update(device_id=f"{i:08x}-d200-4000-8000-{i:012x}", device_name=f"PH-{i}", os=("Ios 18.1", "Android 15")[i % 2],
                 browser="Rich Client 4.6", trust_type="Azure AD registered" if b % 5 < 3 else "",
                 user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Outlook-iOS/4.2")
    else:
        d.update(os="Windows10", browser="Chrome 131.0", user_agent="Mozilla/5.0 (Windows NT 10.0) Chrome/131.0")
    d["session_id"] = f"{i:08x}-5e55-4{kind[0]}00-8000-{(NOW - t).days // (7 if kind != 'none' else 1):012x}"
    if hand and code in (0, 50074, 500121, 53003):  # past the password
        d.update(password_ok=True, auth_methods=["Password"], auth_requirement="multiFactorAuthentication")
        if code == 0:
            d["auth_methods"] = (["Password", "Mobile app notification"], ["Previously satisfied"])[n % 3 > 0]
            d["mfa_device_id"] = f"{i:08x}-a000-4000-8000-{i:012x}" if n % 3 == 0 else ""
    return SignIn(**{**d, **place(i, t, kind, offices), **kw})


def draw(rng, users, t0, t1, count, offices, hand):
    out = []
    for i in rng.choices(range(users), cum_weights=list(itertools.accumulate(WEIGHTS * (users // BLOCK))), k=count):
        b, t, r, kw = i % BLOCK, t0 + (t1 - t0) * rng.random(), rng.random(), {}
        if hand:
            kind = rng.choices(("laptop", "phone", "none"), (55, 25, 20))[0]
            code = 0 if r < .85 else 50126 if r < .9 else 50074 if r < .95 else 500121 if r < .96 else 53003 if r < .965 else 50140
            if rng.random() < .003:
                kw = dict(risk_during="medium", risk_state="atRisk", risk_events=["unfamiliarFeatures"])
            if b % 50 == 9 and rng.random() < .05:
                kw.update(app="Microsoft Azure CLI", app_id=ADMIN_TOOL)
        else:
            kind = "phone" if rng.random() < .3 else "laptop"
            code = 50057 if b == 5 else 50126 if b % 100 in (11, 12, 13) and kind == "phone" else (
                0 if r > .07 else (70044, 50173)[r < .035])
            if b == 4 and t > NOW - 4 * DAY:
                kw = dict(risk_aggregated="medium", risk_state="atRisk")
        out.append(sig(i, t, hand, kind, code, offices, **kw))
    return out


def attacks(rng, scale, offices):
    out, ccs = [], sorted(PLACES)

    def a(i, t, code, ip, asn, cc, hand=True, kind="none", **kw):
        city, lat, lon = PLACES[cc]
        out.append(sig(i, t, hand, kind, code, offices, ip=ip, asn=asn, country=cc, city=city, lat=lat, lon=lon,
                       trusted_network=False, network_names=[], **kw))
    for blk, o in ((blk, blk * BLOCK) for blk in range(scale)):
        for b, _ in itertools.product(range(16, BLOCK, 33), range(56)):  # rotating addresses, 8 a day for a week
            r = rng.randrange(1 << 24)
            a(o + b, NOW - 7 * DAY * rng.random(), rng.choice((50126, 50126, 50053)), f"10.{200 + r % 50}.{r >> 6 & 255}."
              f"{r >> 14 & 255}", 4200000000 + r % 300, rng.choice(ccs), user_agent=rng.choice(TOOLS))
        for w in range(7):  # slow spray: every 12 h one wrong password for each of 30 accounts, each from its own address
            for k, b in enumerate(rng.sample(range(22, BLOCK), 30)):
                a(o + b, NOW - (12 * w + 1) * H + 2 * k * MIN, 50126, f"10.{250 + w % 5}.{blk}.{k + 30 * (w // 5)}",
                  4200001000 + k % 5, rng.choice(ccs))
        for t in (NOW - 30 * MIN, NOW - 47 * H, NOW - 71 * H):  # password spray: 25 accounts in 30 min from one address
            for k, b in enumerate(rng.sample(range(22, BLOCK), 25)):
                a(o + b, t + 72 * k * SEC, 50126, f"203.0.113.{10 + blk}", 14061, "US")
        for t in (NOW - 50 * MIN, NOW - 70 * H):
            for k in range(30):  # brute force: 30 wrong passwords in 40 min, then the right one
                a(o + 17, t + 80 * k * SEC, 50126, f"10.201.{blk}.1", 4200002000, "US")
            a(o + 17, t + 42 * MIN, 0, f"10.201.{blk}.1", 4200002000, "US")
            for k in range(5):  # MFA fatigue
                a(o + 18, t + 4 * k * MIN, 500121, f"10.202.{blk}.1", 4200002001, "DK", auth_methods=["Password"])
            # a phishing proxy: fresh MFA at a hoster without a device; the session replayed elsewhere 20 min later
            a(o + 19, t - 10 * MIN, 0, f"10.203.{blk}.1", 14061, "CA", kind="laptop", device_id="", device_name="",
              auth_methods=["Password", "Mobile app notification"])
            a(o + 19, t + 10 * MIN, 0, f"10.204.{blk}.1", 4200003000, "CA", False, "laptop", device_id="", device_name="")
            a(o + 20, t + 5 * MIN, 0, f"10.{(o + 20) >> 8 & 255}.{(o + 20) & 255}.1", 64496 + (o + 20) % 8, "CA",
              kind="laptop", auth_protocol="deviceCode")
            a(o + 21, t + 20 * MIN, 0, f"10.205.{blk}.1", 4200004000, "BR", False, "laptop", device_id="", device_name="")
        for d, k in itertools.product(range(30), range(20)):  # a scanner sends mail with legacy SMTP
            a(o + 3, NOW - d * DAY - k * 37 * MIN, 0, f"192.0.2.{(o + 3) % offices + 1}", 64500, "CA",
              client_app="Authenticated SMTP", auth_protocol="ropc", user_agent="BAV2ROPC")
    return out


def build(folder: Path, scale: int, scenario: str, new: int) -> None:
    """The history as a scan finds it: 30 days by hand, the background sign-ins of the last hours (and their traces in
    the 30-day profile and activity record: two a day per device), what is new marked unjudged."""
    rng, users, offices = random.Random(7), BLOCK * scale, max(1, scale // 2)
    if scenario == "a":  # the newest sign-ins of both kinds; the background ones of the 3 h before are still stored
        span = timedelta(hours=new / ((BY_HAND + BACKGROUND) * scale / 24))
        windows, is_new, read_from = [(NOW - span - 3 * H, NOW)], (lambda s: s.created >= NOW - span), NOW - 70 * MIN
    elif scenario == "b":  # the oldest slice of a 3-day backlog; the 6 h a catch-up reads first are stored as well
        lo = NOW - 72 * H
        hi = lo + timedelta(hours=new / (BACKGROUND * scale / 24))
        windows, is_new, read_from = [(NOW - 6 * H, NOW), (lo, hi)], (lambda s: not s.interactive and lo <= s.created < hi), lo - H
    else:  # the sign-ins by hand of that backlog (read without a catch-up limit)
        lo = NOW - timedelta(hours=new / (BY_HAND * scale / 24))
        windows, is_new, read_from = [(NOW - 6 * H, NOW)], (lambda s: s.interactive and s.created >= lo), lo - H
    history = SignInHistory(folder / "signins.db")
    pool = attacks(rng, scale, offices)
    for d in range(30, -1, -1):
        t0, t1 = NOW - (d + 1) * DAY, NOW - d * DAY
        rows = draw(rng, users, t0, t1, BY_HAND * scale, offices, True) + [x for x in pool if t0 <= x.created < t1]
        rows += [sig(i, t0 + h * H, False, kind, 0, offices) for i in range(users) for kind in ("laptop", "phone")
                 for h in (8, 18)]
        for w0, w1 in windows:
            if max(w0, t0) < min(w1, t1):
                rows += draw(rng, users, max(w0, t0), min(w1, t1), int(BACKGROUND * scale * (min(w1, t1) - max(w0, t0))
                                                                         / DAY), offices, False)
        rows.sort(key=lambda s: s.created)
        history.add([s for s in rows if not is_new(s)])
        history.add([s for s in rows if is_new(s)], unjudged=True)
    changes = []
    for blk, o in ((blk, blk * BLOCK) for blk in range(scale)):
        for d in range(31):
            i, t = o + (d * 7) % BLOCK, NOW - d * DAY - 2 * H
            changes += [AccountChange(f"c{blk}-{d}", t, uid(i), upn(i), "method_added", "User registered security info",
                                      upn(i), actor_ip=f"10.{i >> 8 & 255}.{i & 255}.1"),
                        AccountChange(f"r{blk}-{d}", t - H, uid(o + 9), upn(o + 9), "role_activated", "Exchange "
                                      "Administrator", upn(o + 9), actor_ip=f"192.0.2.{(o + 9) % offices + 1}")]
        changes += [AccountChange(f"p{blk}-{t:%d%H}", t, uid(o + 18), upn(o + 18), "mfa_prompt_reported",
                                  "Suspicious activity reported", upn(o + 18)) for t in (NOW - 35 * MIN, NOW - 70 * H)]
    history.add_changes(changes)
    history.add_indicators([indicators.Indicator("ip", f"10.203.{blk}.1", "aitm_replay", "a phishing proxy", indicators.HIGH,
                                                 uid(blk * BLOCK + 19), upn(blk * BLOCK + 19), NOW - 71 * H, NOW + 4 * DAY)
                            for blk in range(scale)])
    history.purge(NOW - 30 * DAY, windows[0][0])  # as a scan leaves it (what waits to be judged is kept)
    history.close()
    AccountDirectory({uid(i): AccountInfo(
        user_id=uid(i), upn=upn(i), display_name=f"User {i}", enabled=i % BLOCK not in (5, 6), created="2024-01-15T09:00:00Z",
        roles=["Global Administrator"] if i % BLOCK % 50 == 9 else [], breakglass=i % BLOCK in (7, 8),
        mfa_excluded=["Conditional Access: 'Service accounts' (group)"] if i % BLOCK in (1, 2, 3) else [],
        mfa_registered=i % BLOCK % 33 != 10) for i in range(users)}, NOW - 2 * H).save(folder / "accounts.json")
    (folder / "meta.json").write_text(json.dumps(dict(scale=scale, scenario=scenario, new=new, read_from=read_from.isoformat())))


def digest(texts) -> str:
    return hashlib.sha1("\n".join(sorted(texts)).encode()).hexdigest()[:12]


def findings_digest(found) -> str:
    return digest(json.dumps([f.key, f.rule_id, str(f.severity), f.score, f.title, f.summary, f.fields, f.evidence,
                              f.factors, str(f.occurred_at), f.supersedes], sort_keys=True, default=str) for f in found)


def child(folder: Path, what: str, limit: float, only: set[str], stages: bool) -> None:
    """One rule - or ALL: the rules of ``only`` (all when empty) on one context as a scan runs them, and with ``stages``
    the stages after them - on the history in ``folder``. Prints its times as JSON."""
    started, history = time.perf_counter(), SignInHistory(folder / "signins.db")
    keys, new = history.pending()
    out = dict(pending=time.perf_counter() - started, new=len(new), times={}, found={}, digest={})
    started = time.perf_counter()
    rc = rules.RuleContext.build(new, history, copy.deepcopy(SignInThreatsPlugin.default_settings), NOW,
                                 accounts=AccountDirectory.load(folder / "accounts.json"))
    rc.changes_read_from = datetime.fromisoformat(json.loads((folder / "meta.json").read_text())["read_from"])
    out["build"], started = time.perf_counter() - started, time.perf_counter()
    rc.machines.concerned("")  # (read once per scan, by whichever rule asks first: timed by itself)
    out["machines"] = time.perf_counter() - started
    threading.Timer(limit, os._exit, args=(3,)).start()  # given up on: the parent says "> limit"
    found = []
    for rule in rules.RULES:
        if rule.meta.id == what or (what == "ALL" and rule.meta.id != "hostile_reuse" and (not only or rule.meta.id in only)):
            started = time.perf_counter()
            result = rule.evaluate(rc)
            out["times"][rule.meta.id], out["found"][rule.meta.id] = time.perf_counter() - started, len(result)
            out["digest"][rule.meta.id] = findings_digest(result)
            found += result
    if stages:  # (they write - attacker addresses, purge, compact, judged: done on a copy, the folder stays as built)
        scratch = folder / "scratch.db"
        with sqlite3.connect(scratch) as target:
            history.conn.backup(target)
        target.close()
        spare = rc.history = SignInHistory(scratch)
        ran = [rule for rule in rules.RULES if rule.meta.id in out["times"]]

        def apply_and_judge_again() -> None:
            """As the scan does (plugin._scan): what the findings prove about attacker addresses counts against the
            scan's own later sign-ins - the checks judge them again, at most JUDGE_PASSES times in all."""
            for passes in range(1, plugin_module.JUDGE_PASSES + 1):
                before = indicators.counted(rc)
                indicators.apply(rc, found, reuse=True)
                if indicators.counted(rc) == before or passes == plugin_module.JUDGE_PASSES:
                    break
                again = time.perf_counter()
                found[:] = [f for rule in ran for f in rule.evaluate(rc)]
                out["times"][f"checks judged again (run {passes + 1})"] = time.perf_counter() - again
                out["found"]["(judged again)"] = len(found)

        for name, stage in (("indicators.apply (+ judged again, hostile_reuse)", apply_and_judge_again),
                            ("fold_same_signin", lambda: found.__setitem__(slice(None), rules.fold_same_signin(found))),
                            ("proofkeys.attach", lambda: proofkeys.attach(rc, found)),
                            ("history.purge", lambda: spare.purge(NOW - 30 * DAY, NOW - 3 * H)),
                            ("history.compact (weekly)", spare.compact), ("history.judged", lambda: spare.judged(keys))):
            started = time.perf_counter()
            stage()
            out["times"][name] = time.perf_counter() - started
        out["digest"]["(all, folded)"] = findings_digest(found)
        out["digest"]["(proof keys)"] = digest(json.dumps([f.key, [repr(k) for k in f.keys]]) for f in found)
        spare.close()
        for path in folder.glob("scratch.db*"):
            path.unlink()
    out["peak_mb"] = peak_mb()
    print(json.dumps(out), flush=True)
    os._exit(0)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--scale", type=int, default=1)
    p.add_argument("--scenario", choices=("a", "b", "c"), default="a")
    p.add_argument("--new", type=int, default=0, help="new sign-ins (default per block: a 2000, b 5000, c 4500)")
    p.add_argument("--limit", type=float, default=120, help="seconds a rule may take before it is given up on")
    p.add_argument("--dir", help="a folder with a history built before (else one is built in RADAR_HOME)")
    p.add_argument("--only", default="", help="comma-separated rule ids (default: all, and the stages after them)")
    p.add_argument("--scan", action="store_true", help="only the scan: no rule on its own")
    p.add_argument("--child", help=argparse.SUPPRESS)
    p.add_argument("--stages", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()
    only = set(filter(None, args.only.split(",")))
    if args.child:
        return child(Path(args.dir), args.child, args.limit, only, args.stages)
    folder = Path(args.dir or tempfile.mkdtemp(prefix="bench-", dir=os.environ["RADAR_HOME"]))
    if not (folder / "meta.json").exists():
        started = time.perf_counter()
        build(folder, args.scale, args.scenario, args.new or {"a": 2000, "b": 5000, "c": 4500}[args.scenario] * args.scale)
        print(f"built in {time.perf_counter() - started:.0f} s, peak {peak_mb():.0f} MB: {folder}")
    meta, h = json.loads((folder / "meta.json").read_text()), SignInHistory(folder / "signins.db")
    q = lambda sql: h.conn.execute(sql).fetchone()  # noqa: E731
    print("rows {} (by hand {}, background {}), unjudged {}, sessions {}, IPs {}, accounts {}; most rows of one session {}, "
          "account {}, IP {}; activity runs {}; {:.0f} MB".format(
              *q("SELECT COUNT(*), SUM(interactive), SUM(1-interactive) FROM signins"), *q("SELECT COUNT(*) FROM unjudged"),
              *q("SELECT COUNT(DISTINCT session_id), COUNT(DISTINCT ip), COUNT(DISTINCT user_id) FROM signins"),
              *(q(f"SELECT MAX(n) FROM (SELECT COUNT(*) n FROM signins GROUP BY {c})")[0] for c in ("session_id", "user_id", "ip")),
              *q("SELECT COUNT(*) FROM activity"), (folder / "signins.db").stat().st_size / 1e6))
    h.close()
    print(f"scale {meta['scale']}, scenario {meta['scenario']}, new {meta['new']}, limit {args.limit:.0f} s\n"
          f"{'rule':<26}{'alone s':>9}{'found':>7}{'peak MB':>9}{'in scan s':>11}  digest")
    alone, slow, setup = {}, [], None
    rule_ids = [r.meta.id for r in rules.RULES if (not only or r.meta.id in only) and r.meta.id != "hostile_reuse"]
    for rule_id in [] if args.scan else rule_ids:
        run = subprocess.run([sys.executable, __file__, "--child", rule_id, "--dir", str(folder), "--limit", str(args.limit)],
                             capture_output=True, text=True)
        if run.returncode not in (0, 3):
            sys.exit(f"{rule_id} failed:\n{run.stderr[-3000:]}")
        alone[rule_id] = setup = json.loads(run.stdout.strip().splitlines()[-1]) if run.returncode == 0 else None
        slow += [] if alone[rule_id] else [rule_id]
    whole = subprocess.run([sys.executable, __file__, "--child", "ALL", "--dir", str(folder), "--limit", "7200",
                            "--only", ",".join(x for x in rule_ids if x not in slow)] + ([] if only else ["--stages"]),
                           capture_output=True, text=True)
    scan = json.loads(whole.stdout.strip().splitlines()[-1]) if whole.returncode == 0 else {"times": {}, "digest": {}}
    for rule_id in rule_ids:
        r, shared, found = alone.get(rule_id), scan["times"].get(rule_id), scan.get("found", {}).get(rule_id, "-")
        print(f"{rule_id:<26}{(f'{r['times'][rule_id]:.2f}' if r else f'>{args.limit:.0f}' if rule_id in alone else '-'):>9}"
              f"{(r['found'][rule_id] if r else found):>7}{(f'{r['peak_mb']:.0f}' if r else '-'):>9}"
              f"{(f'{shared:.2f}' if shared is not None else '-'):>11}  {scan['digest'].get(rule_id, '-')}")
    print("".join(f"{name:<44}{s:>8.2f}\n" for name, s in scan["times"].items() if name not in rule_ids), end="")
    print("".join(f"{name:<44}{d:>14}\n" for name, d in scan["digest"].items() if name not in rule_ids), end="")
    setup = setup or (scan if whole.returncode == 0 else None)
    if setup:
        print(f"history.pending() {setup['pending']:.2f} s for {setup['new']} new, RuleContext.build {setup['build']:.3f} s, "
              f"Machines._load (once per scan, by the first rule that asks) {setup['machines']:.2f} s")
    print(f"one scan ({'all rules' if not slow else 'without ' + ', '.join(slow)}): "
          f"{sum(v for k, v in scan['times'].items() if k in rule_ids):.1f} s of rules, peak {scan.get('peak_mb', 0):.0f} MB"
          + ("" if whole.returncode == 0 else f" - FAILED ({whole.returncode}): {whole.stderr[-2000:]}"))
    print("not measured (they need Graph): _ingest, _work_backlog, _settle_enrolments, _registrations, _recheck_disabled, "
          "_seed_patterns, _app_signins; device_enrolment only hands on what _settle_enrolments found")


if __name__ == "__main__":
    main()
