"""The release before this one, run side by side with this version: its code read from git (the release commit) into a
temporary folder and run in a process of its own, on the same store and the same scans. A test that needs it is
skipped where git or the commit is not at hand.

``same``: the findings and helpers both versions are run with - the same source text, run in each process. (Example data
only.)"""
import io
import json
import os
import subprocess
import sys
import tarfile
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]
RELEASE = "v1.0.15"  # the release before this one (its tag: where it is not at hand, what needs it is skipped)

HELPERS = '''
import json
import sys
from datetime import datetime, timedelta, timezone

from radar.alerts import AlertCenter
from radar.plugin_api import Finding, Severity
from radar.quiet import Quiet
from radar.store import Store

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
ANNA, BOB = "anna@contoso.com", "bob@contoso.com"


def sev(score):
    return (Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25
            else Severity.INFO)


def finding(key, score, who=(ANNA,), rule="distributed_attack", days_ago=1.0, **kw):
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=kw.pop("title", f"{rule} ({key})"),
                   occurred_at=NOW - timedelta(days=days_ago), fields=kw.pop("fields", {"Accounts": ", ".join(who)}),
                   subjects=list(who), factors=[(score, f"rated {score}")], **kw)


def bob_alone(score=50):
    """Bob's own alert of a password attack - which the campaign below takes the place of."""
    return finding("m", score, who=(BOB,))


def campaign(score=60, title="Password attack from rotating IPs on 2 accounts: anna, bob", **kw):
    return finding("h", score, who=(ANNA, BOB), title=title, **kw)


def entry_for_anna(since):
    """"Don't remind me again" on the campaign, for Anna (App.quiet_alert: this entry - and the alert dismissed)."""
    return Quiet("distributed_attack", ANNA, NOW + timedelta(days=30), int(Severity.HIGH), since, "campaign")


def by_key(ac):
    return {a.key: a for a in ac.recent(1000)}


def told(ac, found, now=NOW, quiet=()):
    """One scan: the keys of what it announces (pops up)."""
    return [a.key for a in ac.ingest("signin_threats", list(found), Severity.LOW, now=now, quiet=list(quiet))]
'''

_names: dict = {}
exec(HELPERS, _names)  # noqa: S102  (the same definitions as the earlier version's process gets)
same = SimpleNamespace(**{k: v for k, v in _names.items() if not k.startswith("__")})


@pytest.fixture(scope="module")
def earlier_version(tmp_path_factory):
    """Runs a script with the earlier version's code on a store (its path: sys.argv[1]); returns the script's last
    printed line, read as JSON."""
    root = tmp_path_factory.mktemp("radar-earlier")
    try:
        tar = subprocess.run(["git", "archive", RELEASE, "src"], cwd=REPO, capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(tar)).extractall(root, filter="data")
    except (OSError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        pytest.skip(f"the earlier version's code could not be read from git: {exc}")
    (root / "home").mkdir()

    def run(script: str, db: Path):
        prelude = "import radar\nassert 'radar-earlier' in radar.__file__, radar.__file__\n" + HELPERS
        env = {**os.environ, "RADAR_HOME": str(root / "home"), "PYTHONPATH": str(root / "src")}
        done = subprocess.run([sys.executable, "-c", prelude + textwrap.dedent(script), str(db)], env=env,
                              capture_output=True, text=True, timeout=180, cwd=str(root))
        assert done.returncode == 0, done.stderr
        lines = done.stdout.strip().splitlines()
        return json.loads(lines[-1]) if lines else None

    return run
