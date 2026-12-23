"""A default that changed in a version: the audit check's overlap_minutes, 30 up to 1.0.15 and 90 from 1.0.16 on. Every
settings file holds the defaults written out (ensure_plugin fills in what is missing), so a new default alone would
change nothing for an installation that has one: the file that holds the old default - exactly it, as the version
before wrote it - gets the new one at the update, once, said in the log; a value of the user's stays, also the old one
set again afterwards. Shown on config.json as 1.0.15 itself left it (its code read from git, see earlier_version).
Example data only."""
import json
import logging
import threading

import pytest

from earlier_version import earlier_version  # noqa: F401  (the release before, run side by side)
from radar import config
from radar.config import ConfigManager
from radar.plugin_manager import PluginManager
from radar.plugins import directory_audit as da
from radar.store import Store

AUDIT = ("plugins", "directory_audit", "settings", "overlap_minutes")
MARK = "plugins.directory_audit.settings.overlap_minutes"
# the sign-in check's re-read of the sign-ins by hand: 60 up to 1.0.15, 120 from 1.0.16 on (a reported MFA prompt's
# sign-in is delivered up to 1-2 hours late, and the rule waits 120 minutes for it)
HAND = ("plugins", "signin_threats", "settings", "interactive_overlap_minutes")
HAND_MARK = "plugins.signin_threats.settings.interactive_overlap_minutes"

#: the release before starts as RADAR starts - its settings, its plug-ins - and leaves config.json as it is then
LEFT = '''
import threading
from pathlib import Path
from radar.config import ConfigManager
from radar.plugin_manager import PluginManager
home = Path(sys.argv[1]).parent
cfg = ConfigManager(home / "config.json")
PluginManager(cfg, Store(":memory:"), lambda: None, home / "plugins", threading.Event()).discover()
print(json.dumps((home / "config.json").read_text(encoding="utf-8")))
'''


@pytest.fixture(scope="module")
def left_by_1015(earlier_version, tmp_path_factory):  # noqa: F811
    """The text of config.json as 1.0.15 wrote it at its own start."""
    home = tmp_path_factory.mktemp("left-by-1015")
    return earlier_version(LEFT, home / "radar.db")


def start(path):
    """RADAR's start as far as the settings go: the file read, the plug-ins' sections completed."""
    cfg = ConfigManager(path)
    pm = PluginManager(cfg, Store(":memory:"), lambda: None, path.parent / "plugins", threading.Event())
    pm.discover()
    return cfg, pm


def file(path):
    return json.loads(path.read_text(encoding="utf-8"))


def overlap(data):
    return data["plugins"]["directory_audit"]["settings"]["overlap_minutes"]


def moved_lines(caplog, mark=MARK):
    return [r for r in caplog.records if r.name == "radar.config" and mark in r.getMessage()]


def written_with(left, value):
    data = json.loads(left)
    data["plugins"]["directory_audit"]["settings"]["overlap_minutes"] = value
    return json.dumps(data, indent=2)


def test_the_release_before_wrote_its_default_into_the_file(left_by_1015):
    assert overlap(json.loads(left_by_1015)) == 30 and "defaults_moved" not in json.loads(left_by_1015)["general"]


def test_the_step_moves_to_the_default_the_audit_check_declares():
    assert ("1.0.16", AUDIT, 30, da.OVERLAP_MINUTES) in config.MOVED_DEFAULTS
    assert da.DirectoryAuditPlugin.default_settings["overlap_minutes"] == da.OVERLAP_MINUTES == 90


def test_the_old_default_left_by_the_release_before_becomes_the_new_one_once_and_is_said_in_one_line(
        tmp_path, caplog, left_by_1015):
    path = tmp_path / "config.json"
    path.write_text(left_by_1015, encoding="utf-8")
    with caplog.at_level(logging.INFO, logger="radar.config"):
        cfg, pm = start(path)
    assert overlap(file(path)) == 90 and pm.build_context("directory_audit").settings["overlap_minutes"] == 90
    lines = moved_lines(caplog)
    assert len(lines) == 1 and lines[0].levelno == logging.INFO, [r.getMessage() for r in lines]
    assert "30" in lines[0].getMessage() and "90" in lines[0].getMessage()
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="radar.config"):
        start(path)                                                    # the next start: nothing more
    assert overlap(file(path)) == 90 and moved_lines(caplog) == []


@pytest.mark.parametrize("value", [45, "30", 30.0, True, -30, 0, None, "abc", [30], 1e300],
                         ids=["45", "text 30", "30.0", "true", "-30", "0", "null", "text", "a list", "1e300"])
def test_a_value_other_than_the_plain_old_default_is_the_users_and_stays(tmp_path, caplog, left_by_1015, value):
    path = tmp_path / "config.json"
    path.write_text(written_with(left_by_1015, value), encoding="utf-8")
    with caplog.at_level(logging.INFO, logger="radar.config"):
        cfg, pm = start(path)
        start(path)
    assert moved_lines(caplog) == []
    assert overlap(file(path)) == value and pm.build_context("directory_audit").settings["overlap_minutes"] == value


def test_text_of_the_old_default_is_read_as_it_was_read_before(tmp_path, left_by_1015):
    # ("30", as test_upgrade_audit stores it: the user's - the scan reads it as 30 minutes, as the release before did)
    path = tmp_path / "config.json"
    path.write_text(written_with(left_by_1015, "30"), encoding="utf-8")
    _cfg, pm = start(path)
    assert da.setting_minutes(pm.build_context("directory_audit"), "overlap_minutes", 90).total_seconds() == 30 * 60


def test_the_old_default_set_again_after_the_update_stays_after_a_restart(tmp_path, caplog, left_by_1015):
    path = tmp_path / "config.json"
    path.write_text(left_by_1015, encoding="utf-8")
    cfg, _pm = start(path)
    cfg.set(*AUDIT, value=30)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="radar.config"):
        cfg, pm = start(path)
        start(path)
    assert overlap(file(path)) == 30 and moved_lines(caplog) == []
    assert pm.build_context("directory_audit").settings["overlap_minutes"] == 30


def test_a_new_installation_gets_the_new_default_and_no_line_about_a_change(tmp_path, caplog):
    path = tmp_path / "config.json"
    with caplog.at_level(logging.INFO, logger="radar.config"):
        start(path)
    assert overlap(file(path)) == 90 and moved_lines(caplog) == []
    # (the old value set by hand later stays, too)
    assert file(path)["general"]["defaults_moved"] == {MARK: 90, HAND_MARK: 120}


def test_a_settings_file_that_cannot_be_read_is_left_as_it_is(tmp_path, caplog, left_by_1015):
    path = tmp_path / "config.json"
    broken = left_by_1015[:-3]                                          # (cut short: no JSON any more)
    path.write_text(broken, encoding="utf-8")
    with caplog.at_level(logging.INFO, logger="radar.config"):
        cfg, _pm = start(path)
    assert cfg.last_error and path.read_text(encoding="utf-8") == broken and moved_lines(caplog) == []
    path.write_text(left_by_1015, encoding="utf-8")                     # mended: the next start brings it up to date
    with caplog.at_level(logging.INFO, logger="radar.config"):
        start(path)
    assert overlap(file(path)) == 90 and len(moved_lines(caplog)) == 1


def test_the_step_is_saved_in_the_one_write_that_brings_the_file_up_to_date_at_the_start(tmp_path, monkeypatch,
                                                                                        left_by_1015):
    # (1.0.16 adds a general setting, log_requests_per_10_seconds: the file holds it and the new default together, or
    # neither - and the mark that the step was done goes with the value)
    path = tmp_path / "config.json"
    path.write_text(left_by_1015, encoding="utf-8")
    written = []
    real = config.os.replace

    def replace(src, dst):
        real(src, dst)
        written.append(file(path))
    monkeypatch.setattr(config.os, "replace", replace)
    ConfigManager(path)
    assert len(written) == 1
    data = written[0]
    assert overlap(data) == 90 and data["general"]["defaults_moved"] == {MARK: 90, HAND_MARK: 120}
    assert by_hand(data) == 120
    assert "log_requests_per_10_seconds" in data["general"]


def test_a_save_that_fails_leaves_the_old_file_and_the_next_start_tries_again(tmp_path, monkeypatch, caplog,
                                                                              left_by_1015):
    path = tmp_path / "config.json"
    path.write_text(left_by_1015, encoding="utf-8")

    def refused(src, dst):
        raise PermissionError(13, "in use", str(dst))
    with monkeypatch.context() as m:
        m.setattr(config.os, "replace", refused)
        m.setattr(config.time, "sleep", lambda s: None)
        with caplog.at_level(logging.INFO, logger="radar.config"), pytest.raises(PermissionError):
            start(path)
    assert path.read_text(encoding="utf-8") == left_by_1015
    assert moved_lines(caplog) == []                                    # (not said: the file does not hold it)
    with caplog.at_level(logging.INFO, logger="radar.config"):
        start(path)
    assert overlap(file(path)) == 90 and len(moved_lines(caplog)) == 1


def test_the_live_map_reading_the_file_changes_nothing_in_it(tmp_path, left_by_1015):
    path = tmp_path / "config.json"
    path.write_text(left_by_1015, encoding="utf-8")
    reader = ConfigManager(path, read_only=True)
    assert reader.get(*AUDIT) == 30 and path.read_text(encoding="utf-8") == left_by_1015


# ---------------------------------------------- the sign-in check reads the sign-ins by hand two hours back (1.0.16)
def by_hand(data):
    return data["plugins"]["signin_threats"]["settings"]["interactive_overlap_minutes"]


def hand_written_with(left, value):
    data = json.loads(left)
    data["plugins"]["signin_threats"]["settings"]["interactive_overlap_minutes"] = value
    return json.dumps(data, indent=2)


def test_the_by_hand_re_read_moves_to_the_default_the_sign_in_check_declares():
    from radar.plugins.signin_threats import SignInThreatsPlugin

    assert ("1.0.16", HAND, 60, 120) in config.MOVED_DEFAULTS
    assert SignInThreatsPlugin.default_settings["interactive_overlap_minutes"] == 120


def test_the_release_before_wrote_its_by_hand_re_read_into_the_file(left_by_1015):
    assert by_hand(json.loads(left_by_1015)) == 60


def test_the_old_by_hand_re_read_becomes_two_hours_once_and_is_said_in_one_line(tmp_path, caplog, left_by_1015):
    path = tmp_path / "config.json"
    path.write_text(left_by_1015, encoding="utf-8")
    with caplog.at_level(logging.INFO, logger="radar.config"):
        _cfg, pm = start(path)
    assert by_hand(file(path)) == 120
    assert pm.build_context("signin_threats").settings["interactive_overlap_minutes"] == 120
    lines = moved_lines(caplog, HAND_MARK)
    assert len(lines) == 1 and lines[0].levelno == logging.INFO, [r.getMessage() for r in lines]
    assert "60" in lines[0].getMessage() and "120" in lines[0].getMessage()
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="radar.config"):
        start(path)                                                    # the next start: nothing more
    assert by_hand(file(path)) == 120 and moved_lines(caplog, HAND_MARK) == []


@pytest.mark.parametrize("value", [45, "60", 60.0, 90, 0, None], ids=["45", "text 60", "60.0", "90", "0", "null"])
def test_a_by_hand_re_read_other_than_the_plain_old_default_is_the_users_and_stays(tmp_path, caplog, left_by_1015,
                                                                                  value):
    path = tmp_path / "config.json"
    path.write_text(hand_written_with(left_by_1015, value), encoding="utf-8")
    with caplog.at_level(logging.INFO, logger="radar.config"):
        _cfg, pm = start(path)
        start(path)
    assert moved_lines(caplog, HAND_MARK) == []
    assert by_hand(file(path)) == value
    assert pm.build_context("signin_threats").settings["interactive_overlap_minutes"] == value


def test_the_old_by_hand_re_read_set_again_after_the_update_stays_after_a_restart(tmp_path, caplog, left_by_1015):
    path = tmp_path / "config.json"
    path.write_text(left_by_1015, encoding="utf-8")
    cfg, _pm = start(path)
    cfg.set(*HAND, value=60)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="radar.config"):
        _cfg, pm = start(path)
        start(path)
    assert by_hand(file(path)) == 60 and moved_lines(caplog, HAND_MARK) == []
    assert pm.build_context("signin_threats").settings["interactive_overlap_minutes"] == 60


def test_a_new_installation_reads_the_sign_ins_by_hand_two_hours_back_and_no_line_says_so(tmp_path, caplog):
    path = tmp_path / "config.json"
    with caplog.at_level(logging.INFO, logger="radar.config"):
        start(path)
    assert by_hand(file(path)) == 120 and moved_lines(caplog, HAND_MARK) == []
