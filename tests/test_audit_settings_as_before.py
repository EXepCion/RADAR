"""Every number setting of the audit check means what it meant in the release before this one - value by value: the
code of that release (read from git) and this version's run the same probes (audit_settings_probes.py) on the same
made-up audit log, each in processes of their own.

What a value counts as must be the same: two values that come to the same with the earlier code must come to the same
with this version's, and two that differed must still differ (true is 1, a fraction of a whole number is its whole part,
a page limit below 0 is one page, a deletion count of 0, false, null or 0.5 switches the kind off, one below 0 makes
every deletion many ...). Left out of the comparison are the values the earlier code failed with (the scan raised);
none of them fails now - each counts as its default. And so is a missing value of a setting whose default this version
changed (MOVED): it counts as the default of each version. Skipped where git or the earlier release's commit is not at
hand.
Example data only."""
import concurrent.futures
import copy
import io
import json
import os
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from earlier_version import RELEASE, REPO
from radar.plugins.directory_audit import DirectoryAuditPlugin

PROBES = Path(__file__).resolve().parent / "audit_settings_probes.py"
DECLARED = {**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False}   # (no application asked for)
NAN, INF = float("nan"), float("inf")
MISSING = "<missing>"
NUMBERS = [True, False, -1, 0, 0.5, 2.5, "2.5", "-1", 1e9, None, "abc", NAN, INF, 1, 2, 3, "3", [], {}, -0.5, " 4 ", 4,
           -1e9, int("9" * 400), "1e400", 5, 10, 30, MISSING]
READ = ("max_pages", "backlog_pages_per_run", "overlap_minutes", "initial_lookback_hours")
SECTION = [7, "abc", [7], None, True, "", [], 0, False, {}, [["users", 2]], {"users": 2, "groups": "3"},
           {"users": None}, MISSING]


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
    """[case id, probe, settings] - a case id is "<setting> @<probe>|<value>"."""
    out = {}
    for key in READ:
        for v in NUMBERS + [DECLARED[key]]:
            out[f"{key} @read|{v!r}"] = ["read", put(copy.deepcopy(DECLARED), (key,), v)]
    for kind in DECLARED["mass_deletion"]:
        for v in NUMBERS + [DECLARED["mass_deletion"][kind]]:
            out[f"mass_deletion.{kind} @deletions|{v!r}"] = [
                "deletions", put(copy.deepcopy(DECLARED), ("mass_deletion", kind), v)]
    for v in SECTION:
        out[f"mass_deletion @deletions|{v!r}"] = ["deletions", put(copy.deepcopy(DECLARED), ("mass_deletion",), v)]
    return [[case_id, *case] for case_id, case in out.items()]


CASES = cases()
GROUPS = list(dict.fromkeys(case_id.partition("|")[0] for case_id, *_ in CASES))


def failed(result):
    """Did the code fail with it anywhere in what the probe found?"""
    if isinstance(result, str):
        return result.startswith("ERROR")
    if isinstance(result, dict):
        return any(failed(v) for v in result.values())
    if isinstance(result, list):
        return any(failed(v) for v in result)
    return False


def _run(src, chunk, path, now):
    path.write_text(json.dumps(chunk, allow_nan=True), encoding="utf-8")
    home = path.with_suffix(".home")
    home.mkdir(exist_ok=True)
    env = {**os.environ, "PYTHONPATH": str(src), "RADAR_SRC": str(src), "RADAR_HOME": str(home), "PROBE_NOW": now}
    done = subprocess.run([sys.executable, "-u", str(PROBES), str(path)], env=env, capture_output=True, text=True,
                          cwd=str(path.parent), timeout=600)
    results = {}
    for line in done.stdout.splitlines():
        try:
            case_id, result = json.loads(line)
        except ValueError:
            continue
        results[case_id] = result
    assert len(results) == len(chunk), done.stderr[-3000:]
    return results


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    """{"earlier": ..., "now": ...}: every case, with the earlier release's code and with this version's."""
    root = tmp_path_factory.mktemp("audit-settings-earlier")
    try:
        tar = subprocess.run(["git", "archive", RELEASE, "src"], cwd=REPO, capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(tar)).extractall(root, filter="data")
    except (OSError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        pytest.skip(f"the earlier version's code could not be read from git: {exc}")
    sources = {"earlier": root / "src", "now": REPO / "src"}
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0).isoformat()
    n = max(1, min(4, (os.cpu_count() or 2) // 2))
    chunks = [CASES[k::n] for k in range(n)]
    out = {version: {} for version in sources}
    with concurrent.futures.ThreadPoolExecutor(2 * n) as pool:
        jobs = {pool.submit(_run, src, chunk, root / f"{version}{k}.json", now): version
                for version, src in sources.items() for k, chunk in enumerate(chunks)}
        for job in concurrent.futures.as_completed(jobs):
            out[jobs[job]].update(job.result())
    return out


@pytest.mark.parametrize("group", GROUPS)
def test_an_audit_number_setting_means_what_it_meant_in_the_release_before(results, group):
    values = [case_id.partition("|")[2] for case_id, *_ in CASES if case_id.partition("|")[0] == group]
    earlier = {v: results["earlier"][f"{group}|{v}"] for v in values}
    now = {v: results["now"][f"{group}|{v}"] for v in values}
    assert [v for v in values if failed(now[v])] == []                     # nothing fails now

    def sig(result):
        return json.dumps(result, allow_nan=True, sort_keys=True)

    kept = [v for v in values if not failed(earlier[v])]
    if group in MOVED:
        # a missing value is the default of each version: the old one then, the new one now (config.MOVED_DEFAULTS)
        old, new = MOVED[group]
        assert sig(earlier[repr(MISSING)]) == sig(earlier[repr(old)]) and sig(now[repr(MISSING)]) == sig(now[repr(new)])
        kept.remove(repr(MISSING))
    wrong = []
    for v in kept:
        alike_then = {w for w in kept if sig(earlier[w]) == sig(earlier[v])}
        alike_now = {w for w in kept if sig(now[w]) == sig(now[v])}
        if alike_then != alike_now:
            wrong.append(f"{v}: then alike {sorted(alike_then)}, now alike {sorted(alike_now)}")
    assert wrong == []


#: the settings whose default this version changed: (the release before's, this version's)
MOVED = {"overlap_minutes @read": (30, 90)}


@pytest.mark.parametrize("group", GROUPS)
def test_an_audit_number_setting_the_release_before_failed_with_counts_as_its_default(results, group):
    values = [case_id.partition("|")[2] for case_id, *_ in CASES if case_id.partition("|")[0] == group]
    name = group.split(" @")[0]
    default = repr(MISSING) if name == "mass_deletion" else repr(
        DECLARED["mass_deletion"][name.split(".")[1]] if "." in name else DECLARED[name])
    as_default = results["now"][f"{group}|{default}"]
    assert [v for v in values if failed(results["earlier"][f"{group}|{v}"]) and v not in LONGEST.get(group, ())
            and results["now"][f"{group}|{v}"] != as_default] == []


#: a time longer than any date (the release before failed: the time it reckoned was none) counts as the longest one,
#: 50 years back - or ahead -, as the sign-in check counts a time setting: not as the default
LONGEST = {"initial_lookback_hours @read": ("1000000000.0", "-1000000000.0")}


def test_the_probes_tell_the_values_apart(results):
    # (a probe that finds the same for every value proves nothing)
    for group in GROUPS:
        found = {json.dumps(r, sort_keys=True, allow_nan=True) for case_id, r in results["now"].items()
                 if case_id.partition("|")[0] == group}
        assert len(found) > 3, (group, found)
