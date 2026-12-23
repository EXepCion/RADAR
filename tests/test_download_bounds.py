"""Reading the sign-ins faster, and within a time.

- A scan reads its time range in equal time slices at once: each slice is a chain of requests of its own, fetched by a
  thread of its own; the threads only fetch - the history and the plugin's state are only ever touched by the scan's
  own thread. One stream asks exactly what was asked before.
- "Too many requests" once: the rest goes on one stream at a time. An error or a stop in one stream ends the download
  as before - no thread is left fetching, the bookmark does not move past what was not read.
- The reading of one scan has a time (download_seconds_per_scan): when it is used up no further page is asked for, and
  what was not read is owed - read by the scans after it, the newest first, while they have time.
- Sign-ins owed for longer than behind_warn_hours: the user is told once, until everything is read.

Every test fakes Microsoft Graph, and the clock the reading is timed with is a fake too: no test waits for real. Each
scan runs in a thread of its own that is given a few seconds - a broken download fails a test, it never hangs one."""
import logging
import math
import random
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from radar import timefmt
from radar.config import ConfigManager
from radar.graph import GraphClient, GraphError
from radar.plugin_api import OperationCancelled, PluginState
from radar.plugin_manager import PluginManager
from radar.plugins.signin_threats import SignInThreatsPlugin, setting
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.models import SignIn, graph_time, parse_time
from radar.store import Store
from test_main_window import app  # noqa: F401  (a real App on an empty data folder)
from test_ui import root  # noqa: F401  (the Tk fixture)

PLUGIN = "signin_threats"
HAND, BG = "interactiveUser", "nonInteractiveUser"
NOW = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=1)
USER = "11111111-2222-4333-8444-555555555555"


# ------------------------------------------------------------------------------------------------ the sign-in log
def row(i, when, kind=BG):
    return {"id": f"{kind[:3]}-{i:04d}", "createdDateTime": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z",
            "userId": USER, "userPrincipalName": "alice@contoso.com", "ipAddress": "203.0.113.10",
            "status": {"errorCode": 0}, "location": {"countryOrRegion": "CA", "city": "Toronto"},
            "clientAppUsed": "Mobile Apps and Desktop clients", "isInteractive": kind == HAND,
            "appDisplayName": "Office 365", "signInEventTypes": [kind]}


class Resp:
    def __init__(self, body, status=200, headers=None):
        self.status_code, self._body, self.headers, self.url, self.text = status, body, headers or {}, "", ""

    def json(self):
        return self._body


def _when(flt, op):
    found = re.search(rf"createdDateTime {op} (\S+)", flt)
    return parse_time(found.group(1)) if found else None


def kind_of(flt):
    found = re.search(r"t eq '(\w+)'", flt)
    return found.group(1) if found else ""


class Server:
    """Microsoft Graph's sign-in log as the real GraphClient sees it - safe to be asked from several threads at once:
    what a filter asks for (the time range: ge, le, lt; the kind of sign-in), newest first, ``size`` to a page, with a
    link to the next page while there is more. Anything else Graph is asked has nothing. Every request is recorded
    (address, parameters, thread); ``hook`` (filter, page number) may hold an answer back, move a clock, or give an
    answer of its own instead."""

    def __init__(self, rows, size=2):
        self.rows, self.size = list(rows), size
        self.lock = threading.Lock()
        self.queries = []       # (filter, what it found)
        self.requests = []      # (address, parameters or None, thread id)
        self.done = []          # (filter, page number, status) of each answered request
        self.hook = None
        self.inflight = 0

    def get(self, url, params=None, timeout=None, headers=None):
        with self.lock:
            self.requests.append((url, dict(params) if params is not None else None, threading.get_ident()))
            self.inflight += 1
        answer, flt, n = Resp({"value": []}), "", -1
        try:
            answer, flt, n = self._answer(url, params)
            return answer
        finally:
            with self.lock:
                self.inflight -= 1
                self.done.append((flt, n, answer.status_code))

    def _answer(self, url, params):
        if "auditLogs/signIns" not in url:
            return Resp({"value": []}), "", -1
        if params is not None:
            flt = params.get("$filter", "")
            lo, le, lt, kind = _when(flt, "ge"), _when(flt, "le"), _when(flt, "lt"), kind_of(flt)
            hits = sorted((r for r in self.rows if (not kind or kind in r["signInEventTypes"])
                           and (lo is None or parse_time(r["createdDateTime"]) >= lo)
                           and (le is None or parse_time(r["createdDateTime"]) <= le)
                           and (lt is None or parse_time(r["createdDateTime"]) < lt)),
                          key=lambda r: r["createdDateTime"], reverse=True)
            with self.lock:
                token = len(self.queries)
                self.queries.append((flt, hits))
            n = 0
        else:
            token, n = map(int, re.search(r"q=(\d+)&page=(\d+)", url).groups())
        flt, hits = self.queries[token]
        if self.hook is not None:
            instead = self.hook(flt, n)
            if instead is not None:
                return instead, flt, n
        body = {"value": hits[n * self.size:(n + 1) * self.size]}
        if (n + 1) * self.size < len(hits):
            body["@odata.nextLink"] = f"https://graph.microsoft.com/beta/auditLogs/signIns?q={token}&page={n + 1}"
        return Resp(body), flt, n

    def reading(self, kind=BG):
        """The questions a download of ``kind`` asked (the ones with $top: the reading itself), oldest slice first."""
        return sorted((flt for flt, _hits in self.queries if kind_of(flt) == kind and "userId" not in flt
                       and "id eq" not in flt), key=lambda flt: _when(flt, "ge"))


def client(server, stop):
    graph = GraphClient(SimpleNamespace(get_token=lambda force_refresh=False: "token"), stop)
    graph._session = server
    graph._sleep = lambda seconds: None
    return graph


class Clock:
    """time.monotonic as the reading sees it: it moves only when a test moves it."""

    def __init__(self):
        self.now, self.lock = 0.0, threading.Lock()

    def __call__(self):
        with self.lock:
            return self.now

    def move(self, seconds):
        with self.lock:
            self.now += seconds


def within(fn, seconds=10.0):
    """Run ``fn`` in a thread of its own, the way the scheduler runs a scan, and give it ``seconds``: a test fails, it
    never hangs. Returns what it returned, raises what it raised."""
    out = {}

    def run():
        try:
            out["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            out["error"] = exc

    thread = threading.Thread(target=run, name="test-scan", daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), f"still running after {seconds} s"
    if "error" in out:
        raise out["error"]
    return out.get("value")


class Radar:
    """RADAR's sign-in plugin with its settings and its state, reading from ``server`` (background sign-ins only,
    unless the settings say otherwise)."""

    def __init__(self, tmp_path, server, **settings):
        self.cfg = ConfigManager(tmp_path / "config.json")
        self.stop = threading.Event()
        self.server = server
        self.graphs = []
        self.pm = PluginManager(self.cfg, Store(":memory:"), graph_factory=self._graph, user_dir=tmp_path / "none",
                                stop_event=self.stop)
        self.pm.discover()
        self.set(**{"event_types": [BG], **settings})

    def _graph(self):
        self.graphs.append(client(self.server, self.stop))
        return self.graphs[-1]

    def set(self, **settings):
        for name, value in settings.items():
            self.cfg.set("plugins", PLUGIN, "settings", name, value=value)

    @property
    def state(self):
        return PluginState(self.pm._store, PLUGIN)

    def download(self, now, clock=None):
        """What a scan reads (the new sign-ins, then what is owed), as the scan's own thread does it: (the context,
        how many were fetched, the new ones)."""
        ctx = self.pm.build_context(PLUGIN)
        plugin = SignInThreatsPlugin()
        if clock is not None:
            plugin.clock = clock

        def work():
            history = SignInHistory(ctx.data_dir / "signins.db")
            try:
                return plugin._download(ctx, history, now)
            finally:
                history.close()

        fetched, new = within(work)
        return ctx, fetched, new

    def scan(self):
        """A whole scan, as the app runs it (its findings are delivered at once)."""
        ctx = self.pm.build_context(PLUGIN)
        within(lambda: SignInThreatsPlugin().run(ctx))
        return ctx

    def stored(self):
        h = SignInHistory(self.pm.build_context(PLUGIN).data_dir / "signins.db")
        try:
            return {s.id for s in h.query()}, h.count(), h.pending()[0]
        finally:
            h.close()

    def owed(self, kind=BG):
        return [(parse_time(p[0]), parse_time(p[1])) for p in self.state.get(f"backlog:{kind}") or []]


def no_thread_left(before):
    """No thread that was not there before the download is still alive."""
    left = [t for t in threading.enumerate() if t not in before and t.is_alive()]
    assert not left, [t.name for t in left]


def per_page(clock, seconds, kind=BG):
    """A hook: each page of ``kind`` takes ``seconds`` on the clock."""
    def hook(flt, n):
        if kind_of(flt) == kind:
            clock.move(seconds)
    return hook


def spread(first, count, kind=BG, start=None, step=55):
    """``count`` sign-ins from ``start`` on, ``step`` seconds apart (ids from ``first`` on)."""
    return [row(first + j, start + timedelta(seconds=30 + step * j), kind) for j in range(count)]


# ================================================================================================ the settings
def test_the_settings_and_their_defaults():
    s = SignInThreatsPlugin.default_settings
    assert (s["download_streams"], s["download_seconds_per_scan"], s["behind_warn_hours"]) == (3, 240, 6)


# ================================================================================================ one stream
def test_one_stream_asks_exactly_what_was_asked_before(tmp_path):
    """download_streams 1: the requests of before, the same and in the same order - the old way of asking (one listing
    per kind of sign-in, followed page by page up to the page limit) is played against a server of its own and
    compared."""
    rows = [row(i, NOW - timedelta(minutes=3 * i + 1), kind) for i in range(12) for kind in (HAND, BG)]
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server, event_types=[HAND, BG], download_streams=1, max_pages_per_run=4)
    checkpoint = NOW - timedelta(minutes=30)
    for kind in (HAND, BG):
        radar.state.set(f"checkpoint:{kind}", checkpoint.isoformat())
    radar.scan()

    def reading(srv):
        out = []
        for url, params, _thread in srv.requests:
            if "auditLogs/signIns" not in url:
                continue
            flt = params["$filter"] if params else srv.queries[int(re.search(r"q=(\d+)", url).group(1))][0]
            if kind_of(flt) in (HAND, BG) and "userId" not in flt and "id eq" not in flt:
                out.append((url, params))
        return out

    old = Server(rows, size=2)
    graph = client(old, threading.Event())
    # (what each kind is read again for: the defaults - sign-ins by hand two hours since 1.0.16, one hour before)
    defaults = SignInThreatsPlugin.default_settings
    for kind, overlap in ((HAND, defaults["interactive_overlap_minutes"]), (BG, defaults["overlap_minutes"])):
        flt = (f"createdDateTime ge {graph_time(checkpoint - timedelta(minutes=overlap))} and "
               f"signInEventTypes/any(t: t eq '{kind}')")
        list(graph.get_pages("/beta/auditLogs/signIns", {"$filter": flt, "$top": "1000"}, max_pages=4))
    assert reading(server) == reading(old) and len(reading(old)) == 8      # (four pages of each: the limit)


# ================================================================================================ three streams
class Interleave:
    """A hook that answers the pages of the slices of a download in an order of its own - mixed between them, and the
    same every time: it waits until each slice was asked for, then answers one page at a time, in a shuffled order of
    all their pages."""

    def __init__(self, server, slices=3, seed=7):
        self.server, self.slices, self.rng = server, slices, random.Random(seed)
        self.cond = threading.Condition()
        self.order, self.pos, self.answered = None, 0, []

    def __call__(self, flt, n):
        with self.cond:
            if not self.cond.wait_for(lambda: len(self.server.reading()) >= self.slices, timeout=5):
                raise AssertionError("the slices were not asked for at the same time")
            if self.order is None:
                hits = {f: h for f, h in self.server.queries}
                order = [k for k, f in enumerate(self.server.reading())
                         for _page in range(max(1, math.ceil(len(hits[f]) / self.server.size)))]
                self.rng.shuffle(order)
                self.order = order
            self.cond.notify_all()
            k = self.server.reading().index(flt)
            if not self.cond.wait_for(lambda: self.order[self.pos] == k, timeout=5):
                raise AssertionError(f"slice {k} was not asked for its page in turn")
            self.pos += 1
            self.answered.append(k)
            self.cond.notify_all()
        return None


def test_three_streams_read_what_one_reads_whatever_order_the_pages_come_in(tmp_path, caplog, monkeypatch):
    since = NOW - timedelta(minutes=60)                               # a bookmark 40 minutes ago, 20 read again
    edges = [NOW - timedelta(minutes=40), NOW - timedelta(minutes=20)]   # (the hour in three)
    rows = [row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)]
    rows += [row(100 + k, edge) for k, edge in enumerate(edges)]      # exactly where one slice ends, the next begins
    rows += [row(200, since - timedelta(minutes=5))]                  # before what is asked for: never read
    results = []
    for streams in (1, 3):
        monkeypatch.setenv("RADAR_HOME", str(tmp_path / str(streams) / "home"))   # (a data folder each)
        server = Server(rows, size=3)
        radar = Radar(tmp_path / str(streams), server, download_streams=streams)
        radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
        if streams == 3:
            server.hook = mixed = Interleave(server)
        caplog.clear()
        with caplog.at_level(logging.INFO):
            ctx, fetched, new = radar.download(NOW)
        said = [r.getMessage() for r in caplog.records if "fetched" in r.getMessage()]
        results.append((radar.stored()[0], {s.id for s in new}, fetched, radar.state.get(f"checkpoint:{BG}"), said))
        if streams == 3:
            questions = server.reading()
            assert len(questions) == 3
            bounds = [(_when(f, "ge"), _when(f, "le") or _when(f, "lt")) for f in questions]
            assert bounds[0][0] == parse_time(graph_time(since))       # from where one stream reads ...
            assert bounds[0][1] == bounds[1][0] == edges[0] and bounds[1][1] == bounds[2][0] == edges[1]
            assert bounds[2][1] is None                                 # ... to whatever arrives meanwhile
            assert mixed.answered != sorted(mixed.answered) and len(set(mixed.answered[:4])) > 1   # (mixed indeed)
    assert results[0] == results[1]
    ids, fresh, fetched, checkpoint, said = results[1]
    assert len(ids) == len(fresh) == fetched == 42 and "bac-0200" not in ids   # each of those on an edge once
    assert parse_time(checkpoint) == NOW - timedelta(seconds=5) and len(said) == 1


def test_the_threads_only_fetch_the_history_and_the_state_are_the_scans_own(tmp_path, monkeypatch):
    touched = []

    def mark(name, fn):
        def wrapper(*args, **kw):
            touched.append((name, threading.get_ident()))
            return fn(*args, **kw)
        return wrapper

    monkeypatch.setattr(SignInHistory, "add", mark("history", SignInHistory.add))
    monkeypatch.setattr(SignIn, "from_graph", classmethod(mark("from_graph", SignIn.from_graph.__func__)))
    monkeypatch.setattr(PluginState, "get", mark("state", PluginState.get))
    monkeypatch.setattr(PluginState, "set", mark("state", PluginState.set))
    server = Server([row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)], size=3)
    server.hook = Interleave(server)        # (all three on their way at once: no stream gets to read two slices)
    radar = Radar(tmp_path, server)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
    scan_thread = []
    plugin = SignInThreatsPlugin()
    ctx = radar.pm.build_context(PLUGIN)
    touched.clear()

    def work():
        scan_thread.append(threading.get_ident())
        history = SignInHistory(ctx.data_dir / "signins.db")
        try:
            return plugin._download(ctx, history, NOW)
        finally:
            history.close()

    fetched, _new = within(work)
    assert fetched == 40 and {name for name, _t in touched} == {"history", "from_graph", "state"}
    assert {t for _name, t in touched} == set(scan_thread)              # all of it on the scan's thread
    fetchers = {t for _url, _p, t in server.requests}
    assert len(fetchers) == 3 and not fetchers & set(scan_thread)       # three threads fetched, and only fetched


def test_a_short_range_is_not_cut_into_slices(tmp_path):
    for minutes, slices in ((3, 1), (9, 1), (12, 2), (70, 3)):
        server = Server([row(i, NOW - timedelta(seconds=40 * i + 5)) for i in range(5)])
        radar = Radar(tmp_path / str(minutes), server, overlap_minutes=0)
        radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=minutes)).isoformat())
        radar.download(NOW)
        questions = server.reading()
        assert len(questions) == slices, (minutes, questions)
        assert "le " not in questions[-1] and "lt " not in questions[-1]   # the newest: open


def test_the_page_limit_is_shared_by_the_slices_and_what_each_leaves_is_read_afterwards(tmp_path, caplog):
    edges = [NOW - timedelta(minutes=60), NOW - timedelta(minutes=40), NOW - timedelta(minutes=20)]
    slices = [spread(20 * k, 20, start=edge) for k, edge in enumerate(edges)]   # 10 pages each
    rows = [r for part in slices for r in part]
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server, max_pages_per_run=7)               # three slices: three pages each
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
    with caplog.at_level(logging.INFO):
        _ctx, fetched, _new = radar.download(NOW)
    assert fetched == 18 and len(server.reading()) == 3
    expected = []
    for edge, part in zip(edges, slices):
        read = sorted(part, key=lambda r: r["createdDateTime"], reverse=True)[:6]
        expected.append((edge, parse_time(read[-1]["createdDateTime"]) + timedelta(seconds=1)))
    assert radar.owed() == expected                                     # of each slice what lies before what was read
    assert sum("more than one scan reads at once" in r.getMessage() for r in caplog.records) == 3
    server.size = 1000
    radar.download(NOW + timedelta(minutes=10))
    ids, count, _waiting = radar.stored()
    assert radar.owed() == [] and ids == {r["id"] for r in rows} and count == len(rows)   # all of it, once


def test_more_streams_than_four_are_never_used(tmp_path):
    server = Server([row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)], size=3)
    radar = Radar(tmp_path, server, download_streams=9)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=60)).isoformat())
    _ctx, fetched, _new = radar.download(NOW)
    assert len(server.reading()) == 4 and fetched == 40


@pytest.fixture
def unsaid(monkeypatch):
    """What the settings that are no usable number said in the log so far is forgotten (it is said once a run)."""
    monkeypatch.setattr(setting, "_said", set())


def unusable(caplog, name):
    """The log lines that say the setting ``name`` is no usable number."""
    return [r.getMessage() for r in caplog.records
            if r.levelno == logging.WARNING and f"the setting {name} is " in r.getMessage()]


@pytest.mark.parametrize("streams", [float("inf"), "abc", None, float("nan"), [3]])
def test_a_number_of_streams_that_is_no_usable_number_counts_as_the_default_and_is_said_once(tmp_path, caplog,
                                                                                              unsaid, streams):
    # (json reads 1e400 in the settings file as infinity: it does not end the scan - it reads in 3 streams, as by
    # default, and the log says so: once, not every scan. A whole number of 309 digits or more is one too large for a
    # float - a whole number all the same: see test_no_large_number_in_the_settings_ends_a_scan_and_none_is_said)
    server = Server([row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)], size=3)
    radar = Radar(tmp_path, server, download_streams=streams)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=60)).isoformat())
    with caplog.at_level(logging.WARNING):
        _ctx, fetched, _new = radar.download(NOW)
        assert len(server.reading()) == 3 and fetched == 40
        radar.download(NOW + timedelta(minutes=10))
    (said,) = unusable(caplog, "download_streams")
    assert "not a whole number - the default, 3, is used" in said and len(said) < 300


@pytest.mark.parametrize("streams, used", [(True, 1), (False, 1), (-2, 1), (0, 1), (2.5, 2), ("2", 2), (" 2 ", 2),
                                           (4.9, 4), (99, 4)])
def test_a_number_of_streams_is_read_as_it_always_was(tmp_path, caplog, unsaid, streams, used):
    # (1 to 4, the number cut to a whole one: true is 1, 2.5 is 2 - nothing to say about any of them)
    server = Server([row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)], size=3)
    radar = Radar(tmp_path, server, download_streams=streams)
    with caplog.at_level(logging.WARNING):
        assert SignInThreatsPlugin._streams(radar.pm.build_context(PLUGIN).settings) == used
    assert unusable(caplog, "download_streams") == []


@pytest.mark.parametrize("seconds", ["abc", None, [240], {}])
def test_a_time_for_reading_that_is_no_number_does_not_end_the_reading(tmp_path, caplog, unsaid, seconds):
    # (download_seconds_per_scan: what the pauses for the pace count in. One that is no number counts as the default,
    # 240 s)
    server = Server([row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)], size=3)
    radar = Radar(tmp_path, server, download_seconds_per_scan=seconds)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=60)).isoformat())
    with caplog.at_level(logging.WARNING):
        _ctx, fetched, _new = radar.download(NOW)
    assert fetched == 40
    (said,) = unusable(caplog, "download_seconds_per_scan")
    assert said.endswith("not a number - the default, 240, is used")


@pytest.mark.parametrize("seconds, limit", [(float("inf"), math.inf), (float("nan"), 0.0), (-5, 0.0), (False, 0.0),
                                            ("-5", 0.0), (True, 1.0), ("90", 90.0), (0, 0.0)])
def test_a_time_for_reading_is_read_as_it_always_was(tmp_path, monkeypatch, caplog, unsaid, seconds, limit):
    # (below 0 - and false, and nan - is 0: no limit; infinity no limit either; true is 1 s. Nothing to say)
    made = []

    class Made(Exception):
        pass

    class Reading:
        def __init__(self, graph, streams=1, seconds=0.0, **kw):
            made.append(seconds)
            raise Made()

    monkeypatch.setattr("radar.plugins.signin_threats.plugin.Downloader", Reading)
    radar = Radar(tmp_path, Server([]), download_seconds_per_scan=seconds)
    with caplog.at_level(logging.WARNING), pytest.raises(Made):
        radar.download(NOW)
    assert made == [limit]
    assert unusable(caplog, "download_seconds_per_scan") == []


@pytest.mark.parametrize("hours", [False, -1, "-1", -0.5, float("nan")])
def test_a_reminder_after_false_or_hours_below_0_is_off_as_0_is(tmp_path, hours):
    # (0: never - and so are false, a number below 0 and nan: they always counted as 0)
    radar = Radar(tmp_path, Server([]), backlog_pages_per_run=1, behind_warn_hours=hours)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=5)).isoformat())
    owed_for(radar, 70)
    ctx, _fetched, _new = radar.download(NOW)
    assert ctx.behind == []


# every setting of the plug-in that is a number - those it has by default, at the top and in each section, and those
# it reads with a default of its own
EXTRA = {"refresh_incomplete_hours": 6, "refresh_incomplete_max": 10, "app_initial_hours": 24,
         "scoring": {"familiar_after_hours": 12, "unvouched_after_days": 14},
         "mfa_change": {"baseline_gap_hours": 12}, "new_country_background": {"watch_hours": 48}}


def every_number(bad):
    """The plug-in's settings with each of its numbers set to ``bad`` (the sections keep what is no number)."""
    out = {}
    for key, value in SignInThreatsPlugin.default_settings.items():
        if isinstance(value, dict):
            out[key] = {**value, **EXTRA.get(key, {})}
            out[key] = {k: bad if isinstance(v, (int, float)) and not isinstance(v, bool) else v
                        for k, v in out[key].items()}
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            out[key] = bad
    return {**out, **{k: bad for k, v in EXTRA.items() if not isinstance(v, dict)}}


@pytest.mark.parametrize("bad", ["abc", None, [5], {}])
def test_no_number_in_the_settings_ends_a_scan_each_counts_as_its_default_and_is_said_once(tmp_path, caplog, unsaid,
                                                                                            bad):
    rows = [row(i, NOW - timedelta(minutes=3 * i + 1), kind) for i in range(30) for kind in (HAND, BG)]
    server = Server(rows, size=5)
    radar = Radar(tmp_path, server, **every_number(bad), event_types=[HAND, BG])
    with caplog.at_level(logging.WARNING):
        first = radar.scan()                           # the very first scan: its baseline
        assert not first.incomplete and not first.failing
        radar.state.set(f"backlog:{BG}", [[(NOW - timedelta(hours=3)).isoformat(),
                                           (NOW - timedelta(hours=2)).isoformat(), NOW.isoformat()]])
        later = radar.scan()                           # a later one: from its bookmarks, and what is owed
        assert not later.incomplete and not later.failing
    assert radar.stored()[1] == len(rows)              # all of it read
    for name in ("download_streams", "download_seconds_per_scan", "max_pages_per_run", "retention_days",
                 "backlog_pages_per_run", "baseline_days", "judge_per_scan", "rule_timeout_seconds"):
        assert len(unusable(caplog, name)) == 1, name  # each said once - not again by the second scan
    told = [r.getMessage() for r in caplog.records if "Sign-in threat detection: the setting " in r.getMessage()]
    assert len(told) == len(set(told))                 # none said twice


@pytest.mark.parametrize("odd", [True, False, -5, "-5", 0.5, float("inf"), float("nan")])
def test_a_number_read_as_it_always_was_ends_no_scan_either(tmp_path, caplog, unsaid, odd):
    # (true is 1, false 0, below 0 is kept where it always was - or 0 where 0 is "off" or "no limit"; infinity is no
    # limit where it always was, and nan 0 - the rest of what is no number counts as the default: whatever each comes
    # to, every scan ends, none fails a step, and nothing is said twice)
    rows = [row(i, NOW - timedelta(minutes=3 * i + 1), kind) for i in range(30) for kind in (HAND, BG)]
    radar = Radar(tmp_path, Server(rows, size=5), **every_number(odd), event_types=[HAND, BG])
    with caplog.at_level(logging.WARNING):
        for _ in range(2):
            ctx = radar.scan()
            assert not ctx.incomplete and not ctx.failing
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == []
    told = [r.getMessage() for r in caplog.records if "Sign-in threat detection: the setting " in r.getMessage()]
    assert len(told) == len(set(told))


@pytest.mark.parametrize("large", [2 ** 63, 10 ** 19, 1e19, 10 ** 30, 1e300, 10 ** 400])
def test_no_large_number_in_the_settings_ends_a_scan_and_none_is_said(tmp_path, caplog, unsaid, large):
    # a whole number of 2 ** 63 or more is more than the sign-in history (SQLite) holds - as a LIMIT, or compared with
    # a count, it would end the check or the scan that asks. It counts as the largest the history holds: a threshold
    # that large is never reached, a limit that large is no limit - what was written, so the log has nothing to say
    rows = [row(i, NOW - timedelta(minutes=3 * i + 1), kind) for i in range(30) for kind in (HAND, BG)]
    server = Server(rows, size=5)
    radar = Radar(tmp_path, server, **every_number(large), event_types=[HAND, BG])
    with caplog.at_level(logging.WARNING):
        first = radar.scan()
        assert not first.incomplete and not first.failing
        radar.state.set(f"backlog:{BG}", [[(NOW - timedelta(hours=3)).isoformat(),
                                           (NOW - timedelta(hours=2)).isoformat(), NOW.isoformat()]])
        later = radar.scan()
        assert not later.incomplete and not later.failing
    assert radar.stored()[1] == len(rows)
    assert not [r for r in caplog.records if "Sign-in threat detection: the setting " in r.getMessage()]


# ================================================================================================ too many requests
class TooMany:
    """A hook: the oldest slice's first request is answered "too many requests", once - when all three slices were
    asked for; the other two first pages are answered only once the client has counted it. From the moment those
    three first pages are in, it checks that never two requests are on their way at once."""

    def __init__(self, server, graph):
        self.server, self.graph = server, graph
        self.cond = threading.Condition()
        self.said, self.after, self.overlaps = False, 0, []

    def __call__(self, flt, n):
        with self.cond:
            if not self.cond.wait_for(lambda: len(self.server.reading()) >= 3, timeout=5):
                raise AssertionError("the slices were not asked for at the same time")
            self.cond.notify_all()
        k = self.server.reading().index(flt)
        with self.server.lock:
            firsts = sum(1 for f, page, status in self.server.done if page == 0 and status == 200 and kind_of(f) == BG)
            if firsts >= 3:
                self.after += 1
                if self.server.inflight != 1:
                    self.overlaps.append((k, n, self.server.inflight))
        if k == 0 and n == 0 and not self.said:
            self.said = True
            return Resp({"error": {"code": "TooManyRequests", "message": "slow down"}}, 429, {"Retry-After": "1"})
        if n == 0 and k:
            deadline = time.monotonic() + 5
            while self.graph().throttled < 1:
                assert time.monotonic() < deadline, "the client never counted the 'too many requests'"
                time.sleep(0.002)
        return None


def test_too_many_requests_once_and_the_rest_goes_one_stream_at_a_time(tmp_path, caplog):
    rows = [row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)]
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
    server.hook = hook = TooMany(server, lambda: radar.graphs[-1])
    with caplog.at_level(logging.INFO):
        ctx, fetched, _new = radar.download(NOW)
    assert fetched == 40 and radar.stored()[0] == {r["id"] for r in rows}          # all of it read
    assert hook.after >= 8 and hook.overlaps == []                      # ... the rest of it one request at a time
    told = [r for r in caplog.records if "one stream at a time" in r.getMessage()]
    assert len(told) == 1                                               # said once
    graph = ctx.graph
    assert graph.throttled == 1 and sum(graph.asked.values()) == len(server.requests)   # the usage line stays right
    assert "1 of them answered with 'too many requests'" in graph.usage()


# ================================================================================================ an error, a stop
def test_an_error_in_one_stream_fails_the_scan_and_the_next_scan_reads_all_of_it_once(tmp_path):
    rows = [row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)]
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server)
    checkpoint = (NOW - timedelta(minutes=40)).isoformat()
    radar.state.set(f"checkpoint:{BG}", checkpoint)

    def broken(flt, n):
        if kind_of(flt) == BG and server.reading().index(flt) == 1 and n == 2:
            return Resp({"error": {"code": "BadRequest", "message": "example failure"}}, 400)
        return None

    server.hook = broken
    before = threading.enumerate()
    with pytest.raises(GraphError) as caught:
        radar.scan()
    assert caught.value.status == 400
    no_thread_left(before)                                              # every stream ended with the scan
    assert radar.state.get(f"checkpoint:{BG}") == checkpoint            # the bookmark did not move
    ids, _count, waiting = radar.stored()
    assert ids and len(waiting) == len(ids)                             # what was read waits to be judged
    server.hook = None
    radar.scan()
    ids, count, waiting = radar.stored()
    assert ids == {r["id"] for r in rows} and count == len(rows) and waiting == []   # all of it, once, judged
    assert parse_time(radar.state.get(f"checkpoint:{BG}")) == NOW - timedelta(seconds=5)


def test_a_stop_ends_a_download_promptly_and_leaves_no_thread(tmp_path):
    server = Server([row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)], size=2)
    radar = Radar(tmp_path, server)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
    asked = []

    def stop(flt, n):
        if kind_of(flt) == BG and n == 1 and not radar.stop.is_set():
            radar.stop.set()                                            # (RADAR is quitting)
            asked.append(len(server.requests))
        return None

    server.hook = stop
    before = threading.enumerate()
    started = time.monotonic()
    with pytest.raises(OperationCancelled):
        radar.scan()
    assert time.monotonic() - started < 3
    no_thread_left(before)
    assert len(server.requests) <= asked[0] + 2                        # (only what was on its way already)


# ================================================================================================ the time for reading
def lockstep(clock, seconds=10.0):
    """A hook: the three slices are answered page by page together - each round waits for a request of each, and a
    round takes ``seconds`` on the clock. So each stream finds the same time on the clock before its next request."""
    barrier = threading.Barrier(3, action=lambda: clock.move(seconds), timeout=5)

    def hook(flt, n):
        if kind_of(flt) == BG:
            barrier.wait()
        return None
    return hook


def test_the_time_for_reading_stops_the_download_and_what_was_not_read_is_owed(tmp_path, caplog):
    edges = [NOW - timedelta(minutes=60), NOW - timedelta(minutes=40), NOW - timedelta(minutes=20)]
    slices = [spread(20 * k, 20, start=edge) for k, edge in enumerate(edges)]   # 10 pages each
    rows = [r for part in slices for r in part]
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server, download_seconds_per_scan=45)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
    clock = Clock()
    server.hook = lockstep(clock)
    with caplog.at_level(logging.INFO):
        _ctx, fetched, _new = radar.download(NOW, clock)
    assert fetched == 30 and clock() == 50                              # five rounds: then the 45 s were up
    expected = []
    for edge, part in zip(edges, slices):
        read = sorted(part, key=lambda r: r["createdDateTime"], reverse=True)[:10]
        expected.append((edge, parse_time(read[-1]["createdDateTime"]) + timedelta(seconds=1)))
    assert radar.owed() == expected                                     # of each slice what lies before what was read
    assert all(p[2] == NOW.isoformat() for p in radar.state.get(f"backlog:{BG}"))   # (and when that was noted)
    assert parse_time(radar.state.get(f"checkpoint:{BG}")) == parse_time(slices[2][-1]["createdDateTime"])
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Reading sign-ins took")]
    assert len(said) == 1 and "50 s" in said[0] and "30 sign-ins" in said[0] and "3 streams" in said[0]
    assert "the rest is read by the scans after this one" in said[0]
    assert sum("the scan's time for reading was used up" in r.getMessage() for r in caplog.records) == 3

    # the scans after it: what is owed is read, the newest first, while each has time - in the end all of it, once
    server.hook, server.size = None, 1000
    for scan, minutes in ((1, 10), (2, 20)):
        clock = Clock()
        server.hook = per_page(clock, 10)
        caplog.clear()
        with caplog.at_level(logging.INFO):
            radar.download(NOW + timedelta(minutes=minutes), clock)
        if scan == 1:                                                   # three slices (30 s), two owed periods (50 s)
            assert radar.owed() == expected[:1]
    assert radar.owed() == []
    ids, count, _waiting = radar.stored()
    assert ids == {r["id"] for r in rows} and count == len(rows)


def test_one_time_for_both_kinds_and_what_is_owed(tmp_path, caplog):
    hand = [row(i, NOW - timedelta(minutes=2 * i + 1), HAND) for i in range(3)]          # two pages: 20 s
    background = [row(i, NOW - timedelta(minutes=2 * i + 1)) for i in range(6)]
    older = [row(50 + i, NOW - timedelta(hours=5, minutes=-i)) for i in range(4)]
    server = Server(hand + background + older, size=2)
    radar = Radar(tmp_path, server, event_types=[HAND, BG], download_streams=1, download_seconds_per_scan=25)
    for kind in (HAND, BG):
        radar.state.set(f"checkpoint:{kind}", (NOW - timedelta(minutes=5)).isoformat())
    owed_before = [(NOW - timedelta(hours=5, minutes=10)).isoformat(), (NOW - timedelta(hours=4)).isoformat(),
                   (NOW - timedelta(hours=1)).isoformat()]
    radar.state.set(f"backlog:{BG}", [owed_before])
    clock = Clock()

    def hook(flt, n):
        clock.move(10)

    server.hook = hook
    with caplog.at_level(logging.INFO):
        radar.download(NOW, clock)
    assert radar.state.get(f"backlog:{HAND}") in (None, [])            # by hand: read (20 s)
    owed = radar.state.get(f"backlog:{BG}")
    assert owed[0] == owed_before and len(owed) == 2                    # background: one page (30 s), the rest owed
    newest_read = parse_time(background[1]["createdDateTime"])
    assert parse_time(owed[1][1]) == newest_read + timedelta(seconds=1)
    assert not any(_when(f, "le") for f, _h in server.queries)          # the backlog was not asked for at all ...
    assert any("no time left" in r.getMessage() and BG in r.getMessage() for r in caplog.records)   # ... and it says so


@pytest.mark.parametrize("seconds, pages", [(25, 2), (11, 1)])
def test_what_is_owed_is_read_while_there_is_time(tmp_path, seconds, pages):
    background = [row(i, NOW - timedelta(minutes=2 * i + 1)) for i in range(2)]          # one page: 10 s
    older = [row(50 + i, NOW - timedelta(hours=5, minutes=-i)) for i in range(6)]       # three pages
    server = Server(background + older, size=2)
    radar = Radar(tmp_path, server, download_streams=1, download_seconds_per_scan=seconds)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=5)).isoformat())
    noted = (NOW - timedelta(hours=1)).isoformat()
    start = NOW - timedelta(hours=5, minutes=10)
    radar.state.set(f"backlog:{BG}", [[start.isoformat(), (NOW - timedelta(hours=4)).isoformat(), noted]])
    clock = Clock()
    server.hook = per_page(clock, 10)
    _ctx, fetched, _new = radar.download(NOW, clock)
    assert fetched == 2 + 2 * pages                                     # at least one page of it, however little time
    (owed,) = radar.state.get(f"backlog:{BG}")
    oldest_read = parse_time(sorted(r["createdDateTime"] for r in older)[-2 * pages])
    assert (parse_time(owed[0]), parse_time(owed[1]), owed[2]) == (start, oldest_read + timedelta(seconds=1), noted)


def test_no_time_limit_reads_everything(tmp_path, caplog):
    rows = [row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(40)]
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server, download_seconds_per_scan=0)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
    clock = Clock()
    server.hook = per_page(clock, 1000)
    with caplog.at_level(logging.INFO):
        _ctx, fetched, _new = radar.download(NOW, clock)
    assert fetched == 40 and radar.owed() == []
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Reading sign-ins took")]
    assert len(said) == 1 and "the rest is read" not in said[0]         # long (so it says how long), not cut


def test_a_quick_reading_is_not_logged_as_long(tmp_path, caplog):
    server = Server([row(i, NOW - timedelta(seconds=85 * i + 5)) for i in range(10)], size=2)
    radar = Radar(tmp_path, server, download_streams=1)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=40)).isoformat())
    clock = Clock()
    server.hook = per_page(clock, 5)                                    # five pages: 25 s
    with caplog.at_level(logging.INFO):
        radar.download(NOW, clock)
    assert not any(r.getMessage().startswith("Reading sign-ins took")
                   for r in caplog.records if r.levelno >= logging.INFO)
    server.hook = per_page(clock, 7)                                    # 35 s
    with caplog.at_level(logging.INFO):
        radar.download(NOW, clock)
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Reading sign-ins took")]
    assert said == ["Reading sign-ins took 35 s: 10 sign-ins, with one stream"]


# ================================================================================================ behind
def owed_for(radar, hours_ago_noted, pages=3, noted=True):
    """An owed period of background sign-ins (``pages`` pages of two) noted ``hours_ago_noted`` before NOW."""
    start, end = NOW - timedelta(hours=9), NOW - timedelta(hours=8)
    radar.server.rows += [row(500 + i, start + timedelta(minutes=5 * i + 1)) for i in range(2 * pages)]
    entry = [start.isoformat(), end.isoformat()]
    if noted:
        entry.append((NOW - timedelta(hours=hours_ago_noted)).isoformat())
    radar.state.set(f"backlog:{BG}", [entry])
    return start, end


def test_owed_for_longer_than_the_hours_the_user_is_told_what_and_since_when(tmp_path):
    radar = Radar(tmp_path, Server([]), backlog_pages_per_run=1)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=5)).isoformat())
    start, _end = owed_for(radar, 7)
    ctx, _fetched, _new = radar.download(NOW)
    ((left_start, left_end),) = radar.owed()                           # one page read, the rest still owed
    text = " ".join(ctx.behind)
    assert left_start == start and "background sign-ins" in text.lower()
    assert timefmt.stamp(left_start) in text and timefmt.stamp(left_end) in text   # from when to when, with the zone
    assert timefmt.stamp(NOW - timedelta(hours=7)) in text             # since when RADAR is behind
    assert "reported late" in text and "download_seconds_per_scan" in text and "backlog_pages_per_run" in text
    assert timefmt.unzoned(text) == []


@pytest.mark.parametrize("hours, noted, behind", [(8, 7, False), (0, 70, False), (6, 5, False), (6, 6.5, True),
                                                  (1e-12, 0.001, True)])   # (shorter than a timedelta holds: not 0)
def test_owed_for_less_than_the_hours_or_with_the_reminder_off_nothing_is_said(tmp_path, hours, noted, behind):
    radar = Radar(tmp_path, Server([]), backlog_pages_per_run=1, behind_warn_hours=hours)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=5)).isoformat())
    owed_for(radar, noted)
    ctx, _fetched, _new = radar.download(NOW)
    assert bool(ctx.behind) is behind


def test_nothing_owed_nothing_said(tmp_path):
    radar = Radar(tmp_path, Server([]))
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=5)).isoformat())
    owed_for(radar, 7, pages=1)                                         # one page: read at once
    ctx, _fetched, _new = radar.download(NOW)
    assert radar.owed() == [] and ctx.behind == []


def test_what_was_owed_before_this_version_is_read_and_counted_from_now(tmp_path):
    radar = Radar(tmp_path, Server([]), backlog_pages_per_run=1)
    radar.state.set(f"checkpoint:{BG}", (NOW - timedelta(minutes=5)).isoformat())
    start, _end = owed_for(radar, 0, noted=False)                       # [start, end]: as RADAR kept it until now
    ctx, fetched, _new = radar.download(NOW)
    assert fetched == 2 and ctx.behind == []                            # read as before
    ((kept_start, _kept_end, noted),) = radar.state.get(f"backlog:{BG}")
    assert parse_time(kept_start) == start and noted == NOW.isoformat()   # when it was first seen: from now on
    radar.set(non_interactive_max_catchup_hours=24)
    ctx, _fetched, _new = radar.download(NOW + timedelta(hours=7))
    assert ctx.behind                                                   # seven hours later: behind


def test_the_user_is_told_once_that_reading_is_behind_and_the_reminder_goes_when_all_is_read(app):  # noqa: F811
    shown = []
    app.ui_call = lambda fn, *args: fn(*args)
    app.reminders = SimpleNamespace(visible=False, show=lambda attention=False: shown.append(attention),
                                    refresh=lambda: None)
    ctx = app.plugins.build_context(PLUGIN)
    app.plugins.run = lambda plugin_id, defer=False: []
    for text in ("Background sign-ins from A to B are not read yet.",
                 "Background sign-ins from C to D are not read yet."):
        ctx.behind[:] = [text]
        app.plugins._contexts[PLUGIN] = ctx
        assert app.run_plugin(PLUGIN) is True
    told = [a for a in app.alerts.active() if a.is_system]
    assert len(told) == 1 and shown == [True]                           # once - not again with the next scan ...
    assert told[0].title == "Sign-in threat detection: reading is behind"
    assert told[0].summary.startswith("Background sign-ins from A to B")   # ... and as it was said
    assert app.last_error is None                                       # (the scans themselves work)
    ctx.behind.clear()
    app.plugins._contexts[PLUGIN] = ctx
    assert app.run_plugin(PLUGIN) is True
    assert not [a for a in app.alerts.active() if a.is_system]          # everything read: the reminder goes
