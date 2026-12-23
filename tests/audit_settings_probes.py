"""What the number settings of the audit check come to - the same probes run with the code of this version and with the
code of the release before it, each in a process of its own, on the same made-up audit log (example data only). Used
by test_audit_settings_as_before.py.

    python audit_settings_probes.py <cases.json>      (the code that is on PYTHONPATH)

cases.json: [[case id, probe, settings], ...] - settings: the check's settings as the scan gets them. Prints one JSON
line per case: [case id, what the probe found] - or "ERROR <kind>" when the code raised."""
import copy
import json
import logging
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

logging.disable(logging.CRITICAL)

import radar  # noqa: E402
from radar.graph import GraphClient  # noqa: E402
from radar.plugin_api import PluginContext, PluginState  # noqa: E402
from radar.plugins.directory_audit import DirectoryAuditPlugin  # noqa: E402
from radar.store import Store  # noqa: E402

# (a time near the real one - what was kept is judged against the clock, too -, the same in every process: PROBE_NOW)
NOW = datetime.fromisoformat(os.environ.get("PROBE_NOW") or datetime.now(timezone.utc).replace(microsecond=0).isoformat())
AUDITS = "/v1.0/auditLogs/directoryAudits"
PAGES = 6       # pages the audit log has for each reading
COUNTS = (1, 2, 3, 4, 5, 6, 9, 10, 15, 30)   # deletions of one kind by one actor (one actor for each count)
KINDS = {"users": ("Delete user", "UserManagement"), "groups": ("Delete group", "GroupManagement"),
         "applications": ("Delete application", "ApplicationManagement")}
FOLDER = Path(tempfile.mkdtemp())


class Ctx(PluginContext):
    def now(self):
        return NOW


class AuditLog:
    """Microsoft Graph as the scan reads it - its own paging (GraphClient.get_pages of the version that runs): every
    reading of the audit log has PAGES pages (on the first: ``entries``), the rest of Graph nothing. ``readings``: the
    "ge" time each asked from, whether it had an end ("le": a gap read afterwards) and how many pages it read."""

    get_pages = GraphClient.get_pages
    get_all = GraphClient.get_all

    def __init__(self, entries=(), pages=PAGES):
        self.entries, self.pages, self.readings = list(entries), pages, []

    def get(self, url, params=None):
        if url == AUDITS:
            flt = (params or {}).get("$filter", "")
            self.readings.append({"ge": flt.partition("activityDateTime ge ")[2].split(" ")[0],
                                  "gap": "activityDateTime le" in flt, "pages": 1})
            k = 1
        elif url.startswith("next:"):
            self.readings[-1]["pages"] += 1
            k = int(url[5:])
        else:
            return {"value": []}
        return {"value": self.entries if k == 1 else [],
                **({"@odata.nextLink": f"next:{k + 1}"} if k < self.pages else {})}


def scan(settings, graph, state=None):
    store = Store(":memory:")
    for key, value in (state or {}).items():
        PluginState(store, "directory_audit").set(key, value)
    ctx = Ctx(plugin_id="directory_audit", graph=graph, settings=settings,
              enabled_rules=frozenset(r.id for r in DirectoryAuditPlugin.rules if r.default_enabled),
              state=PluginState(store, "directory_audit"), data_dir=FOLDER, log=logging.getLogger("probe"))
    return DirectoryAuditPlugin().run(ctx)


def p_read(settings):
    """Where a scan reads the audit log from and how many pages - after a scan before it (a bookmark an hour ago) and as
    the first one - and how many pages of a gap owed from before."""
    out = {}
    owed = [[(NOW - timedelta(hours=3)).isoformat(), (NOW - timedelta(hours=2)).isoformat()]]
    for name, state in (("after", {"checkpoint": (NOW - timedelta(hours=1)).isoformat(), "audit_backlog": owed}),
                        ("first", {"audit_backlog": owed})):
        graph = AuditLog()
        try:
            scan(settings, graph, state)
            out[name] = graph.readings
        except Exception as exc:  # noqa: BLE001
            out[name] = f"ERROR {type(exc).__name__}"
    return out


def p_deletions(settings):
    """Which of the actors who deleted COUNTS objects of one kind on a day are told of, and how high."""
    entries, i = [], 0
    for kind, (activity, category) in KINDS.items():
        for n in COUNTS:
            who = f"del-{kind}-{n}@contoso.com"
            for k in range(n):
                i += 1
                entries.append({
                    "id": f"e{i}", "activityDateTime": (NOW - timedelta(minutes=30, seconds=-i)).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"),
                    "activityDisplayName": activity, "category": category, "result": "success",
                    "initiatedBy": {"user": {"userPrincipalName": who, "id": f"id-{kind}-{n}"}},
                    "correlationId": f"c{i}",
                    "targetResources": [{"type": "Other", "id": f"{kind}-{n}-{k}", "displayName": f"{kind} {n} {k}"}]})
    found = scan(settings, AuditLog(entries, pages=1),
                 {"checkpoint": (NOW - timedelta(hours=1)).isoformat()})
    return sorted([f.subjects[0] if f.subjects else f.key, f.score] for f in found if f.rule_id == "mass_deletion")


PROBES = {name[2:]: fn for name, fn in list(globals().items()) if name.startswith("p_")}


def main():
    src = os.environ.get("RADAR_SRC")
    assert not src or os.path.normcase(radar.__file__).startswith(os.path.normcase(src)), radar.__file__
    cases = json.loads(open(sys.argv[1], encoding="utf-8").read())
    for case_id, probe, settings in cases:
        try:
            result = PROBES[probe](copy.deepcopy(settings))
            text = json.dumps([case_id, result], default=repr, allow_nan=True)
        except Exception as exc:  # noqa: BLE001
            text = json.dumps([case_id, f"ERROR {type(exc).__name__}"])
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
