"""Every setting of the sign-in check means what it meant in the release before this one - value by value, shape by
shape: the code of that release (read from git) and this version's run the same probes (settings_probes.py) on the same
made-up sign-ins, each in processes of their own, with a time limit.

The checks themselves changed since that release - what they find is not the same. What a value counts as must be: two
values that come to the same with the earlier code must come to the same with this version's, and two that differed
must still differ (true is 1 in both, {entry: note} is its entries in both, a fraction is cut to a whole number where it
was, false is 0 where 0 switches off ...). Left out of the comparison are the values the earlier code failed with (it
raised, it hung - or nothing was ever due); none of them fails now. The values that come to something else now on
purpose are named in DIFFERENT, with the reason. Skipped where git or the earlier release's commit is not at hand.
Example data only."""
import concurrent.futures
import copy
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from earlier_version import RELEASE, REPO
from radar.plugins.signin_threats import SignInThreatsPlugin

PROBES = Path(__file__).resolve().parent / "settings_probes.py"
DECLARED = SignInThreatsPlugin.default_settings
NAN, INF = float("nan"), float("inf")
MISSING = "<missing>"
NUMBERS = [True, False, -1, 0, 0.5, 2.5, "2.5", "-1", 1e9, None, "abc", NAN, INF, 1, 2, 3, "3", [], {}, -0.5, " 4 ", 4,
           -1e9, MISSING]
LISTS = ["LIST", "DICT", "TEXT", "", None, 7, True, False, 0, [], {}, [None], [0], [True], [5], ["", " "], MISSING]

TOP_NUMBERS = {
    "judge_per_scan": ["scan"], "rule_timeout_seconds": ["scan"], "retention_days": ["scan", "read_back_to"],
    "non_interactive_retention_hours": ["scan"],
    "baseline_days": [("ingest", "interactiveUser"), "extend_baseline", "changes"],
    "max_pages_per_run": [("ingest", "interactiveUser"), ("ingest", "nonInteractiveUser"), "extend_baseline"],
    "download_seconds_per_scan": ["downloader", "behind"], "download_streams": ["streams", "downloader"],
    "non_interactive_initial_hours": [("ingest", "nonInteractiveUser")],
    "initial_lookback_hours": [("ingest", "interactiveUser"), ("ingest", "nonInteractiveUser")],
    "interactive_overlap_minutes": [("ingest", "interactiveUser")],
    "overlap_minutes": [("ingest", "nonInteractiveUser"), "app_since"],
    "non_interactive_max_catchup_hours": [("ingest", "nonInteractiveUser"), "read_back_to"],
    "non_interactive_backlog_days": ["read_back_to"], "backlog_pages_per_run": ["owed", "behind"],
    "behind_warn_hours": ["behind"], "app_initial_hours": ["app_since"],
    "refresh_incomplete_hours": ["refresh"], "refresh_incomplete_max": ["refresh"], "account_sync_hours": ["accounts"],
}
SECTION_PROBES = {
    "mfa_report": ["changes", "report_setting", ("rules", "mfa_report")],
    "role_activation": ["changes", ("rules", "role_activation")],
    "device_enrolment": ["enrolment"],
    "mfa_exempt_watch": ["seed", "overview", ("rules", "mfa_exempt_watch")],
    "scoring": ["context", ("rules", "new_country,unfamiliar_signin,mfa_change,password_not_completed")],
    "hostile_indicators": ["indicators"],
    "brute_force": ["overview", ("rules", "brute_force")],
    "impossible_travel": [("rules", "impossible_travel,new_country_background,session_theft")],
    "new_country": [("rules", "new_country")],
}
TOP_LISTS = {"ignore_users": ["context"], "ignore_ips": ["context"], "breakglass_accounts": ["context"],
             "virtual_desktops": ["hosts", "context"], "trusted_ips": ["offices", "context"],
             "offices": ["offices", "context"], "event_types": ["event_types"], "breakglass_groups": ["accounts"]}
SECTION_LISTS = {("scoring", "trusted_asns"): ["context"], ("scoring", "extra_asns"): ["context"],
                 ("scoring", "suspicious_user_agents"): ["context"],
                 ("new_country", "allowed_countries"): [("rules", "new_country")],
                 ("legacy_auth", "allowed_users"): [("rules", "legacy_auth")],
                 ("device_code", "allowed_users"): [("rules", "device_code")],
                 ("mfa_report", "activities"): ["changes"],
                 ("device_enrolment", "corporate_types"): ["enrolment"],
                 ("pinned_accounts", "accounts"): ["context"]}
LIST_VALUES = {
    "ignore_users": ["svc-backup@contoso.com", "svc-*@contoso.com"], "breakglass_accounts": ["svc-backup@contoso.com"],
    "ignore_ips": ["203.0.113.20", "198.51.100.0/24"], "virtual_desktops": ["CTX-A-*", "PC-1"],
    "trusted_ips": ["203.0.113.10", "203.0.113.0/30"], "event_types": ["interactiveUser", "nonInteractiveUser"],
    "breakglass_groups": ["11111111-2222-4333-8444-555555555555"], "trusted_asns": ["64500", 64501],
    "extra_asns": ["64500", "64510"], "suspicious_user_agents": ["zgrab", "tool5"], "allowed_countries": ["CA", "US"],
    "allowed_users": ["svc-backup@contoso.com", "user1*"], "activities": ["Suspicious activity reported", "Other"],
    "corporate_types": ["windowsAutopilot", "appleBulkEnrollment"],
    "accounts": ["svc-backup@contoso.com", "user2@contoso.com"], "offices": ["HQ", "Branch"],
}
LIST_GROUPS = ([f"{key} @{p if isinstance(p, str) else ':'.join(p)}" for key, probes in TOP_LISTS.items() for p in probes]
               + [f"{s}.{k} @{p if isinstance(p, str) else ':'.join(p)}" for (s, k), probes in SECTION_LISTS.items()
                  for p in probes] + ["offices[0].ips @offices"])

# what comes to something else now, on purpose: {group: {value: why}}
TEXT_FOR_A_LIST = "a text that is not empty where a list belongs counts as the default (its letters were the entries)"
DIFFERENT = {
    **{group: {"'TEXT'": TEXT_FOR_A_LIST} for group in LIST_GROUPS},
    "offices[0].lat/lon @offices": {v: "nan / infinity as a coordinate: the map could not read the place - now the "
                                       "office has none (placed where Entra locates it)" for v in ("nan", "inf")},
    "Retry-After @retry": {v: "a Retry-After of no time to wait (0 or less, a date that has passed): the request "
                              "waits its own growing pause, and holds no other back" for v in
                           ("'0'", "'-5'", "'-inf'", "'Wed, 21 Oct '")},
    "tick_seconds @scheduler": {"1000000000.0": "a tick longer than a wait can be (Windows: 49 days): the earlier "
                                                "scheduler's wait raised - it stopped; now it waits as long as it can"},
    "interactive_overlap_minutes @ingest:interactiveUser": {
        "120": "the default is 120 since 1.0.16 (it was 60): what counts as the default - a value missing, or one that "
               "is no number - comes to 120 now, as 120 itself does"},
    "slow_spray.window_hours @rules:slow_spray": {
        v: "a wrong password counts in a slow spray once it can no longer be put right, 30 minutes after it (1.0.16): "
           "the probes tell 0.5 h and 3 h from 1 h only by wrong passwords of the last half hour, which wait now"
        for v in ("0.5", "3", "'3'")},
}


def shape(name, kind):
    """The list setting ``name`` in the shape ``kind``."""
    items = LIST_VALUES[name]
    if kind == "LIST":
        if name == "offices":
            return [{"name": n, "city": "Toronto", "country": "ca", "ips": ["203.0.113.%d" % (10 + k)]}
                    for k, n in enumerate(items)]
        if name == "accounts":
            return {u: ["203.0.113.20"] for u in items}
        return list(items)
    if kind == "DICT":
        if name == "extra_asns":
            return {items[0]: ["Our VPN", "vpn"], items[1]: "My hoster"}
        if name == "accounts":
            return {u: {"203.0.113.20": "office line"} for u in items}
        return {i: "a note" for i in map(str, items)}
    if kind == "TEXT":
        return items[0] if name != "accounts" else {items[0]: "203.0.113.20"}
    if name == "accounts" and kind != MISSING:
        return {items[0]: kind}
    return kind


def put(settings, path, value):
    node = settings
    for part in path[:-1]:
        node = node.setdefault(part, {})
    if isinstance(value, str) and value == MISSING:
        node.pop(path[-1], None)
    else:
        node[path[-1]] = copy.deepcopy(value)
    return settings


def cases():
    """[case id, probe, settings, probe arguments ...] - a case id is "<setting> @<probe>|<value>"."""
    out = []

    def add(probe, settings, group, value):
        probe, *args = probe if isinstance(probe, tuple) else (probe,)
        out.append([f"{group} @{probe}{'' if not args else ':' + args[0]}|{value!r}", probe, settings, *args])

    def entry(key, v):
        return {} if isinstance(v, str) and v == MISSING else {key: v}

    for key, probes in TOP_NUMBERS.items():
        for v in NUMBERS + ([DECLARED[key]] if key in DECLARED else []):
            for p in probes:
                add(p, put(copy.deepcopy(DECLARED), (key,), v), key, v)
    for section, default in DECLARED.items():
        if not isinstance(default, dict):
            continue
        for key, value in default.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            for v in NUMBERS + [value]:
                for p in SECTION_PROBES.get(section, [("rules", section)]):
                    add(p, put(copy.deepcopy(DECLARED), (section, key), v), f"{section}.{key}", v)
    for key, probes in TOP_LISTS.items():
        for kind in LISTS:
            for p in probes:
                add(p, put(copy.deepcopy(DECLARED), (key,), shape(key, kind)), key, kind)
    for (section, key), probes in SECTION_LISTS.items():
        for kind in LISTS:
            for p in probes:
                add(p, put(copy.deepcopy(DECLARED), (section, key), shape(key, kind)), f"{section}.{key}", kind)
    for kind in LISTS:   # an office's addresses
        s = copy.deepcopy(DECLARED)
        s["offices"] = [{"name": "HQ", "city": "Toronto", "country": "ca"}]
        put(s["offices"][0], ("ips",), shape("trusted_ips", kind))
        add("offices", s, "offices[0].ips", kind)
    for v in NUMBERS:   # an office's place
        s = copy.deepcopy(DECLARED)
        s["offices"] = [{"name": "HQ", "city": "Toronto", "ips": ["203.0.113.10"]}]
        put(s["offices"][0], ("lat",), v)
        put(s["offices"][0], ("lon",), v)
        add("offices", s, "offices[0].lat/lon", v)
    for v in ["beta", "BETA", "v1.0", 1, 1.0, None, True, [], {}, "", 7, ["beta"], MISSING]:
        for p in (("ingest", "interactiveUser"), "event_types", "refresh", "extend_baseline"):
            add(p, put(copy.deepcopy(DECLARED), ("api_version",), v), "api_version", v)
    for v in ["low", "HIGH", "medium", "high", 7, None, True, [], "", "none", MISSING]:
        add(("rules", "risky_signin"), put(copy.deepcopy(DECLARED), ("risky_signin", "min_risk_level"), v),
            "risky_signin.min_risk_level", v)
    for section in list(SECTION_PROBES) + ["pinned_accounts", "slow_spray", "signin_wave", "account_state"]:
        probes = SECTION_PROBES.get(section, ["context"] if section == "pinned_accounts" else [("rules", section)])
        for v in [7, "abc", [7], None, True, "", [], 0, False, {}, MISSING]:
            for p in probes:
                add(p, put(copy.deepcopy(DECLARED), (section,), v), f"{section}(section)", v)
    for v in [[], "", 0, False, {}, None, [7], 7, "abc", True, MISSING]:
        add("manager", entry("settings", v), "plugin settings", v)
        add("manager", entry("rules", v), "plugin rules", v)
    for v in NUMBERS + [15]:
        add("manager", entry("interval_minutes", v), "interval_minutes", v)
        add("scheduler", entry("tick_seconds", v), "tick_seconds", v)
        add("scheduler", entry("startup_delay_seconds", v), "startup_delay_seconds", v)
    for v in ["inf", "Infinity", "1e400", "1" + "0" * 399, "nan", "-inf", "0", "-5", "30", "1", "2", "4", "200", "0.2",
              "abc", "", "Wed, 21 Oct 2015 07:28:00 GMT", "Fri, 01 Jan 2100 00:00:00 GMT"]:
        add("retry", {"value": v}, "Retry-After", v[:12])
    return out


CASES = cases()
GROUPS = list(dict.fromkeys(case_id.partition("|")[0] for case_id, *_ in CASES))


def failed(result):
    """Did the code fail with it - raise, hang, or never get round to it - anywhere in what the probe found?"""
    if isinstance(result, str):
        return result.startswith(("ERROR", "HANG"))
    if isinstance(result, dict):
        return any(failed(v) for v in result.values())
    if isinstance(result, list):
        return any(failed(v) for v in result)
    return False


def _run(src, chunk, path):
    """The cases of ``chunk`` with the code in ``src``: {case id: what the probe found}. A case that hangs ends its
    process ("HANG"); the cases after it go on in a new one."""
    left, results = list(chunk), {}
    while left:
        path.write_text(json.dumps(left, allow_nan=True), encoding="utf-8")
        home = path.with_suffix(".home")
        home.mkdir(exist_ok=True)
        env = {**os.environ, "PYTHONPATH": str(src), "RADAR_SRC": str(src), "RADAR_HOME": str(home)}
        done = subprocess.run([sys.executable, "-u", str(PROBES), str(path)], env=env, capture_output=True, text=True,
                              cwd=str(path.parent), timeout=1200)
        got = 0
        for line in done.stdout.splitlines():
            try:
                case_id, result = json.loads(line)
            except ValueError:
                continue
            results[case_id] = result
            got += 1
        assert got, done.stderr[-3000:]
        left = [c for c in left if c[0] not in results]
    return results


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    """{"earlier": ..., "now": ...}: every case, with the earlier release's code and with this version's."""
    root = tmp_path_factory.mktemp("settings-earlier")
    try:
        tar = subprocess.run(["git", "archive", RELEASE, "src"], cwd=REPO, capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(tar)).extractall(root, filter="data")
    except (OSError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        pytest.skip(f"the earlier version's code could not be read from git: {exc}")
    sources = {"earlier": root / "src", "now": REPO / "src"}
    n = max(1, min(6, (os.cpu_count() or 2) // 2))
    chunks = [CASES[k::n] for k in range(n)]
    out = {version: {} for version in sources}
    with concurrent.futures.ThreadPoolExecutor(2 * n) as pool:
        jobs = {pool.submit(_run, src, chunk, root / f"{version}{k}.json"): version
                for version, src in sources.items() for k, chunk in enumerate(chunks)}
        for job in concurrent.futures.as_completed(jobs):
            out[jobs[job]].update(job.result())
    return out


@pytest.mark.parametrize("group", GROUPS)
def test_a_setting_means_what_it_meant_in_the_release_before(results, group):
    values = [case_id.partition("|")[2] for case_id, *_ in CASES if case_id.partition("|")[0] == group]
    earlier = {v: results["earlier"][f"{group}|{v}"] for v in values}
    now = {v: results["now"][f"{group}|{v}"] for v in values}
    assert [v for v in values if failed(now[v])] == []                     # nothing fails now

    def sig(result):
        return json.dumps(result, allow_nan=True, sort_keys=True)

    allowed = DIFFERENT.get(group, {})
    kept = [v for v in values if not failed(earlier[v]) and v not in allowed]
    wrong = []
    for v in kept:
        alike_then = {w for w in kept if sig(earlier[w]) == sig(earlier[v])}
        alike_now = {w for w in kept if sig(now[w]) == sig(now[v])}
        if alike_then != alike_now:
            wrong.append(f"{v}: then alike {sorted(alike_then)}, now alike {sorted(alike_now)}")
    assert wrong == []


def test_every_value_named_as_different_is_a_case_of_its_group():
    ids = {case_id for case_id, *_ in CASES}
    assert [f"{g}|{v}" for g, values in DIFFERENT.items() for v in values if f"{g}|{v}" not in ids] == []
