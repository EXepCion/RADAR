"""Requests to Microsoft's sign-in and audit logs keep to a pace: at most so many within any 10 seconds, from all of
RADAR together (Microsoft allows 5 for each application and tenant; RADAR asks 4 at most - log_requests_per_10_seconds).

- The pace counts every request to the logs: from one stream or several, from one GraphClient or the next (one is
  made for every scan), retries included. A "too many requests" that says how long to wait holds back every thread;
  one that names no usable wait holds back none (the request answered waits its own pause), and never ends it.
- Requests anywhere else (groups, devices, users ...) are never slowed.
- A stop request ends a pause at once; a download whose time is up, or that was ended, does not sit in one. A stop
  request that comes as a download ends is a stop: the reading is cancelled, never taken for "time used up".
- 0: no pace. A GraphClient without a pace asks as it always did.
- A look-up a person waits for (a window opens an entry, the set-up check) goes first: it gets the next slot that
  opens, before any scan - the limit stays as it is, and a look-up that ends without its turn leaves no claim behind.
- The time waited that the log names is how long requests waited - not a sum over the streams that waited at once -,
  and a wait that ended without its request counts too, and is said; for "too many requests" only the waits after
  that answer count - a hold-back by one counts there, not as a wait for the pace: no second counts in both. A time
  that would read "0 s" is not said. A wait after "too many requests" ends with a download's time.
- A setting that cannot be read (the settings file locked by another program) keeps the value read last; one that is
  neither 0 nor a whole number of 1 or more (nor one too large for a float) counts as the default (said once, and
  shortly) - it never switches the pace off, and no request fails on it.

The pace's clock and its waiting are the test's own: no test waits for real (a wait moves the clock on), and none
depends on how fast the machine is. Whatever may wait runs with a limit (LIMIT): a test that breaks fails, it never
hangs."""
import contextlib
import json
import logging
import os
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from radar.config import CORE_DEFAULTS, ConfigManager, count_or_off, shown
from radar.graph import (MAX_RETRIES, PACE, Chain, Downloader, GraphClient, GraphError, Page, Pace, PauseEnded,
                         _retry_after, paced)
from radar.plugin_api import OperationCancelled

# what a test gives a thread that may wait, in real seconds - far more than any of them takes, also on a busy machine:
# the times the tests check are those of their own clocks. A test that breaks fails after it; it never hangs
LIMIT = 60.0
SIGNINS, AUDITS = "/beta/auditLogs/signIns", "/v1.0/auditLogs/directoryAudits"
OTHERS = ("/v1.0/groups", "/v1.0/devices", "/v1.0/users")
ID, OTHER = "11111111-2222-4333-8444-555555555555", "22222222-3333-4444-8555-666666666666"
LOOK = f"{SIGNINS}/{ID}"   # one sign-in, opened from a window


class Time:
    """The pace's clock and its way of waiting, as the tests have them: the clock moves only when someone waits - by
    what they wait. A stop request ends a wait at once (and it says so). ``frozen``: a wait does not move the clock -
    the test does (move_to); ``sleepers``: the names of the threads that waited; ``fails``: a thread of that name
    fails in its wait."""

    def __init__(self, frozen=False):
        self.now, self.lock, self.waited = 0.0, threading.Lock(), []
        self.frozen, self.sleepers, self.fails = frozen, set(), ""

    def __call__(self):
        with self.lock:
            return self.now

    def move_to(self, now):
        with self.lock:
            self.now = now

    def wait(self, seconds, stop):
        name = threading.current_thread().name
        with self.lock:
            self.sleepers.add(name)
        if name == self.fails:
            raise RuntimeError("example failure")
        if stop.is_set():
            return True
        if self.frozen:
            time.sleep(0.001)
            return stop.is_set()
        with self.lock:
            self.now += seconds
            self.waited.append(seconds)
            others = len(self.sleepers) > 1
        if others:   # (other threads that wait on this clock get their turn; a thread alone on it waits on - on a
            time.sleep(0)   # busy machine each turn given away takes long, and a pause of two minutes is 480 slices)
        return stop.is_set()

    def until(self, test, seconds=LIMIT):
        """Wait (for real, briefly) until ``test()`` holds - a test fails, it never hangs."""
        deadline = time.monotonic() + seconds
        while not test():
            assert time.monotonic() < deadline, "it never came to that"
            time.sleep(0.001)


class Resp:
    def __init__(self, body, status=200, headers=None):
        self.status_code, self._body, self.headers, self.url, self.text = status, body, headers or {}, "", ""

    def json(self):
        return self._body


class Graph:
    """Microsoft Graph as the client sees it - safe to be asked from several threads at once: every listing has
    ``pages`` pages, each with a link to the next while there is more. Each request is noted: (the time on the clock,
    its path, its thread). ``answers``: what the next requests get instead, one each - (status, headers)."""

    def __init__(self, clock, pages=4):
        self.clock, self.pages = clock, pages
        self.lock = threading.Lock()
        self.asked, self.answers = [], []

    def get(self, url, params=None, timeout=None, headers=None):
        parts = urlsplit(url)
        with self.lock:
            self.asked.append((self.clock(), parts.path, threading.get_ident()))
            instead = self.answers.pop(0) if self.answers else None
        if instead is not None:
            status, head = instead
            return Resp({"error": {"code": "TooManyRequests", "message": "slow down"}}, status, head)
        n = int(parse_qs(parts.query).get("page", ["0"])[0])
        body = {"value": [{"id": f"{parts.path}-{n}", "createdDateTime": f"2026-12-01T10:{59 - n:02d}:00.0000000Z"}]}
        if n + 1 < self.pages:
            body["@odata.nextLink"] = f"https://graph.microsoft.com{parts.path}?page={n + 1}"
        return Resp(body)

    def times(self, logs=True):
        """When the requests to the logs (``logs``) - or to anything else - came in, by the clock."""
        return [at for at, path, _thread in self.asked if paced(path) == logs]


def client(server, pace=None, stop=None):
    graph = GraphClient(SimpleNamespace(get_token=lambda force_refresh=False: "token"), stop or threading.Event(),
                        pace=pace)
    graph._session = server
    graph._sleep = lambda seconds: None
    return graph


def most_within(times, span=10.0):
    """The most of ``times`` within any ``span`` seconds (one that comes ``span`` after another is not within it)."""
    times = sorted(times)
    return max((sum(1 for u in times if t <= u < t + span) for t in times), default=0)


def within(fn, seconds=LIMIT):
    """Run ``fn`` in a thread of its own and give it ``seconds``: a test fails, it never hangs. Returns what it
    returned, raises what it raised."""
    out = {}

    def run():
        try:
            out["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            out["error"] = exc

    thread = threading.Thread(target=run, name="test-reading", daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), f"still running after {seconds} s"
    if "error" in out:
        raise out["error"]
    return out.get("value")


def read_all(reading, chains):
    with contextlib.closing(reading.pages(chains)) as pages:
        return list(pages)


def no_thread_left(before):
    left = [t for t in threading.enumerate() if t not in before and t.is_alive()]
    assert not left, [t.name for t in left]


class Quitting:
    """Graph as a download sees it (get_pages): one page with more to come - then the next one's pause ends as RADAR
    quits: ``stop`` is set as PauseEnded comes out."""

    def __init__(self, stop):
        self.stop = stop

    def get_pages(self, path, params=None, max_pages=None):
        page = Page([{"id": "1", "createdDateTime": "2026-12-01T10:59:00.0000000Z"}])
        page.more = True
        yield page
        self.stop.set()
        raise PauseEnded()


# ================================================================================================ 1. four within ten
@pytest.mark.parametrize("streams", [1, 3])
def test_sixteen_requests_to_the_two_logs_never_go_out_more_than_four_within_ten_seconds(streams):
    clock = Time()
    server = Graph(clock, pages=4)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    chains = [Chain(path, {"$top": "1000"}) for path in (SIGNINS, AUDITS) for _ in range(2)]   # four listings of four pages
    reading = Downloader(graph, streams=streams)
    got = within(lambda: read_all(reading, chains))
    assert len(got) == 16 and len(server.asked) == 16 and all(c.ended for c in chains)        # all of it read
    assert most_within(graph._paced) == 4 and max(graph._paced) >= 30                         # four at 0, 10, 20, 30
    assert "; to the sign-in and audit logs at most 4 within 10 seconds (" in graph.usage()
    if streams == 1:   # (one thread: the clock moves only when it waits - what the server saw is what the pace let go)
        assert sorted(server.times()) == [0.0] * 4 + [10.0] * 4 + [20.0] * 4 + [30.0] * 4
    else:
        assert reading.most == 3 and len({thread for _at, _path, thread in server.asked}) == 3   # at once indeed


def test_a_turn_at_the_very_end_of_the_span_is_not_a_fifth_within_it():
    # (as floats 6.4 + 10 == 16.4, yet 16.4 - 6.4 < 10: the pace lets a request go and drops one from the span by one
    # way of reckoning - so does the count the log names)
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    clock.move_to(6.4)
    within(lambda: [graph.get(SIGNINS) for _ in range(4)])
    clock.move_to(16.4)                                # (6.4 + 10, as a float)
    clock.frozen = False                               # (should one wait, the clock moves on)
    within(lambda: [graph.get(AUDITS) for _ in range(5)])
    times = server.times()                             # the four before are no longer within the span: four go
    assert times[:8] == [6.4] * 4 + [16.4] * 4 and times[8] == pytest.approx(26.4)   # - and four only
    assert graph.busiest(logs=True) == 4 and most_within(graph._paced) == 4
    assert graph.usage().endswith("; to the sign-in and audit logs at most 4 within 10 seconds (10 s waited to keep "
                                  "to the pace)")


def test_a_pause_that_ends_between_two_slices_is_not_overslept():
    # the turn is free at 10. From 0.125 on the pause goes in slices of 0.25 - the last one is the 0.125 that is left,
    # not a whole slice: the request goes at 10, not at 10.125
    clock = Time()
    server = Graph(clock, pages=1)
    graph = client(server, Pace(1, clock=clock, wait=clock.wait))
    within(lambda: graph.get(SIGNINS))                 # the turn is taken until 10
    clock.move_to(0.125)
    within(lambda: graph.get(AUDITS))
    assert server.times() == [0.0, 10.0]
    assert clock.waited == [0.25] * 39 + [0.125]


def test_requests_of_many_threads_that_ask_at_the_same_moment_keep_to_the_pace():
    # every count of what went lets the other threads run: two that count at the same moment must not both see a turn
    # free and both go - never more than four within ten seconds
    import collections

    class Slow(collections.deque):
        def __len__(self):
            time.sleep(0.002)   # (another thread runs meanwhile)
            return super().__len__()

    t = Time()
    stop = threading.Event()
    pace = Pace(most=4, span=10.0, clock=t, wait=t.wait, step=1.0)
    pace._sent = Slow()
    went, errors = [], []

    def ask():
        try:
            went.append(pace.take(stop)[0])
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=ask, daemon=True) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(LIMIT)
    stop.set()
    assert not errors and len(went) == 12
    went.sort()
    assert all(went[i + 4] - went[i] >= 10.0 for i in range(len(went) - 4)), went


# ================================================================================================ 2. one pace for all
def test_the_pace_carries_over_from_one_client_to_the_next():
    clock = Time()
    server = Graph(clock, pages=1)
    pace = Pace(4, clock=clock, wait=clock.wait)
    first = client(server, pace)                       # one scan ...
    within(lambda: [first.get(AUDITS) for _ in range(4)])
    second = client(server, pace)                      # ... and the next: a client of its own, the same pace
    within(lambda: second.get(SIGNINS))
    assert server.times() == [0.0, 0.0, 0.0, 0.0, 10.0]
    assert (first.paced_wait, second.paced_wait) == (0.0, 10.0)
    assert second.usage() == ("1 request to Microsoft Graph (auditLogs/signIns 1); to the sign-in and audit logs at "
                              "most 1 within 10 seconds (10 s waited to keep to the pace)")
    assert first.usage().endswith("; to the sign-in and audit logs at most 4 within 10 seconds")   # (no wait: not said)


# ================================================================================================ 3. too many requests
def test_a_retry_after_too_many_requests_keeps_to_the_pace():
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {})] * 5                  # (no Retry-After: the client's own pause - none here - then the pace)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    within(lambda: graph.get(SIGNINS))
    assert server.times() == [0.0, 0.0, 0.0, 0.0, 10.0, 10.0] and graph.throttled == 5


def answered_then_other(first, second):
    """``first`` asks the sign-in log and is answered as the server's ``answers`` say; while it waits its own pause to
    ask again, ``second`` asks the audit log on another thread. Returns the pauses ``first`` waited (each lasts until
    the other one has asked - it does not move the clock)."""
    held, done, pauses = threading.Event(), threading.Event(), []

    def own_pause(seconds):
        pauses.append(seconds)
        held.set()
        done.wait(LIMIT)

    first._sleep = own_pause

    def other():
        held.wait(LIMIT)
        try:
            second.get(AUDITS)
        finally:
            done.set()

    thread = threading.Thread(target=other, name="test-other", daemon=True)
    thread.start()
    within(lambda: first.get(SIGNINS))
    thread.join(LIMIT)
    assert not thread.is_alive(), "the other thread still waits"
    return pauses


def test_a_retry_after_holds_back_every_thread():
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": "30"})]
    pace = Pace(4, clock=clock, wait=clock.wait)
    first, second = client(server, pace), client(server, pace)
    assert answered_then_other(first, second) == [30.0]   # another thread, another client: held back as well
    assert [(at, path) for at, path, _thread in server.asked] == [(0.0, SIGNINS), (30.0, AUDITS), (30.0, SIGNINS)]
    # its 30 s count as a wait after "too many requests", not as one to keep to the pace (the limit had turns free)
    assert (second.waited, second.paced_wait, second.throttled) == (30.0, 0.0, 0)
    assert second.usage() == ("1 request to Microsoft Graph (auditLogs/directoryAudits 1); to the sign-in and audit "
                              "logs at most 1 within 10 seconds (30 s held back after another request was answered "
                              "'too many requests')")


def test_a_shorter_retry_after_does_not_cut_a_longer_hold_back_short():
    clock = Time()
    server = Graph(clock, pages=1)
    pace = Pace(4, clock=clock, wait=clock.wait)
    graph = client(server, pace)
    pace.hold_back(60)                                 # Graph said: wait a minute ...
    clock.move_to(10.0)
    pace.hold_back(5)                                  # ... and a later answer, 5 s: the minute still stands
    pace.hold_back(0)
    within(lambda: graph.get(SIGNINS))
    assert server.times() == [60.0]
    pace.hold_back(5)                                  # (one that ends later than the one that runs does count)
    within(lambda: graph.get(AUDITS))
    assert server.times() == [60.0, 65.0]


def slowed(clock):
    """``clock``, and a switch (``slow[0]``) that makes it slow: each reading lets the other threads run before it is
    returned - two that note something at the same moment meet in the middle of it, as they may on a busy machine."""
    slow = [True]

    def reading():
        now = clock()
        if slow[0]:
            time.sleep(0.001)
        return now

    return reading, slow


def test_hold_backs_noted_by_many_threads_at_the_same_moment_keep_the_longest():
    # twelve streams answered "too many requests" at once, each told another wait: none of them is lost - the longest
    # holds back every request
    clock = Time()
    reading, slow = slowed(clock)
    pace = Pace(4, clock=reading, wait=clock.wait)
    together = threading.Barrier(12, timeout=LIMIT)
    threads = [threading.Thread(target=lambda s=s: (together.wait(), pace.hold_back(s)), daemon=True)
               for s in (12.0, *range(1, 12))]           # (the longest first: one after it must not cut it short)
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(LIMIT)
    assert not any(thread.is_alive() for thread in threads)
    slow[0] = False
    server = Graph(clock, pages=1)
    within(lambda: client(server, pace).get(SIGNINS))
    assert server.times() == [12.0]


def test_a_hold_back_that_names_no_wait_holds_nothing_back():
    clock = Time()
    server = Graph(clock, pages=1)
    pace = Pace(4, clock=clock, wait=clock.wait)
    graph = client(server, pace)
    for seconds in (0, -30, float("nan"), float("inf")):   # (inf: never for ever)
        pace.hold_back(seconds)
    within(lambda: graph.get(SIGNINS))
    assert server.times() == [0.0] and clock.waited == []


def test_a_retry_after_that_names_no_wait_holds_back_no_other_request():
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": "soon"})]
    pace = Pace(4, clock=clock, wait=clock.wait)
    first, second = client(server, pace), client(server, pace)
    assert answered_then_other(first, second) == [2.0]    # the one answered waits its own pause ...
    assert [(at, path) for at, path, _thread in server.asked] == [(0.0, SIGNINS), (0.0, AUDITS), (0.0, SIGNINS)]
    assert (second.waited, second.paced_wait) == (0.0, 0.0)   # ... the other one is not held back


@pytest.mark.parametrize("header", ["0", "-5", "0.0", "Wed, 21 Oct 2015 07:28:00 GMT"])
def test_a_retry_after_of_no_time_holds_back_no_other_request_and_the_one_answered_waits_its_own_pause(header):
    # (0 or less, a date that has passed: no wait is named - as with none, the request waits its own growing pause, and
    # no thread is held back for it; a wait named of less than a second still holds every thread back a second)
    assert _retry_after(Resp({}, 429, {"Retry-After": header}), 1) == 2.0
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": header})]
    pace = Pace(4, clock=clock, wait=clock.wait)
    first, second = client(server, pace), client(server, pace)
    assert answered_then_other(first, second) == [2.0]
    assert [(at, path) for at, path, _thread in server.asked] == [(0.0, SIGNINS), (0.0, AUDITS), (0.0, SIGNINS)]
    assert (second.waited, second.paced_wait, pace._until) == (0.0, 0.0, 0.0)
    assert _retry_after(Resp({}, 429, {"Retry-After": "0.2"}), 1) == 1.0


def test_a_retry_after_that_names_no_usable_wait_never_ends_the_request():
    huge = "Wed, 21 Oct 99999999999 07:28:00 GMT"               # (a year no datetime holds: OverflowError)
    for header in (huge, "soon"):
        assert _retry_after(Resp({}, 429, {"Retry-After": header}), 1) == 2.0, header   # the pause of its own
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": huge})]
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    assert within(lambda: graph.get(SIGNINS))["value"] and graph.throttled == 1 and len(server.asked) == 2
    server.answers = [(429, {"Retry-After": huge})] * (MAX_RETRIES + 1)   # (and on the last attempt: Graph's answer)
    with pytest.raises(GraphError) as failed:
        within(lambda: graph.get(AUDITS))
    assert failed.value.status == 429


@pytest.mark.parametrize("header, seconds", [("inf", 120.0), ("Infinity", 120.0), ("1e400", 120.0), ("9" * 400, 120.0),
                                             ("nan", 1.0)])
def test_a_retry_after_too_long_to_be_a_number_is_the_longest_wait_and_nan_the_shortest(header, seconds):
    # (as they always were: a wait of "inf" seconds - or one too large for a float - is two minutes, "nan" one second;
    # either is a wait named: every thread is held back as long, and the request still gets its answer)
    for attempt in (1, 4):
        assert _retry_after(Resp({}, 429, {"Retry-After": header}), attempt) == seconds
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": header})]
    pace = Pace(4, clock=clock, wait=clock.wait)
    first, second = client(server, pace), client(server, pace)
    assert answered_then_other(first, second) == [seconds]
    assert [(at, path) for at, path, _thread in server.asked] == [(0.0, SIGNINS), (seconds, AUDITS), (seconds, SIGNINS)]


def test_one_too_many_requests_held_the_scan_up_once_not_also_as_a_wait_for_the_pace():
    # one scan, two streams: one is answered "too many requests, wait 30 s", the other asks meanwhile and is held back
    # as long - while the limit had turns free: 30 s after "too many requests", none to keep to the pace
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": "30"})]
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    assert answered_then_other(graph, graph) == [30.0]
    assert clock() == 30.0 and graph.throttled == 1
    assert (graph.waited, graph.paced_wait) == (30.0, 0.0)
    assert graph.usage().endswith(", 1 of them answered with 'too many requests' (30 s waited); to the sign-in and "
                                  "audit logs at most 2 within 10 seconds")


def test_a_second_in_which_one_stream_waits_after_too_many_requests_and_another_for_the_pace_counts_once():
    # one turn within 10 s. Stream 1 is answered "too many requests" without a wait named: its own pause, while stream
    # 2 waits for the next turn (10); then stream 1 waits for the one after (20). 0-10: after "too many requests" -
    # not for the pace as well -, 10-20: for the pace. 20 s in all, as long as it took
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {})]
    graph = client(server, Pace(1, clock=clock, wait=clock.wait))
    assert answered_then_other(graph, graph) == [2.0]
    assert server.times() == [0.0, 10.0, 20.0] and clock() == 20.0
    assert (graph.waited, graph.paced_wait) == (10.0, 10.0)


def test_a_wait_held_back_and_then_kept_to_the_pace_counts_each_part_once():
    # one turn within 10 s; Graph said "wait 30 s" and two requests wait - the limit has a turn free meanwhile. At 30
    # one goes, the other waits for the next turn, at 40: 30 s held back, 10 s for the pace - 40 s, as long as it took
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    pace = Pace(1, clock=clock, wait=clock.wait)
    graph = client(server, pace)
    pace.hold_back(30)
    names = ("test-stream-1", "test-stream-2")
    streams = [Worker(name, lambda path=path: graph.get(path)) for name, path in zip(names, (SIGNINS, AUDITS))]
    clock.until(lambda: set(names) <= clock.sleepers)
    clock.move_to(30.0)                                # one goes - the other one waits for the limit now
    clock.until(lambda: len(server.asked) == 1 and graph._waiting == {"waited": 0, "paced_wait": 1})
    clock.move_to(40.0)
    assert all(stream.done().error is None for stream in streams)
    assert server.times() == [30.0, 40.0]
    assert (graph.waited, graph.paced_wait) == (30.0, 10.0)
    assert graph.usage().endswith("; to the sign-in and audit logs at most 1 within 10 seconds (30 s held back after "
                                  "another request was answered 'too many requests', 10 s waited to keep to the pace)")


@pytest.mark.parametrize("paced_too", [True, False])
def test_a_wait_after_too_many_requests_ends_with_the_downloads_time(paced_too):
    clock = Time()
    server = Graph(clock, pages=20)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait) if paced_too else None)
    graph._sleep = lambda seconds: clock.wait(seconds, threading.Event())   # (its own pause moves the clock as well)
    graph._clock = clock                               # (what it waited is measured by that clock - with no pace too)
    # the ninth request - at 20 with the pace, at 0 without - is answered "too many requests: wait two minutes"
    server.answers = [None] * 8 + [(429, {"Retry-After": "120"})]
    reading = Downloader(graph, seconds=25, clock=clock)
    chain = Chain(SIGNINS, {"$top": "1000"})
    got = within(lambda: read_all(reading, [chain]))
    assert len(got) == 8 and len(server.asked) == 9    # it was not asked again: its time was up meanwhile
    assert reading.timed_out and chain.stopped == "time" and chain.pages == 8
    assert clock() == 25.0                             # the wait ended with the time - not two minutes on
    assert graph.throttled == 1 and graph.waited == (5.0 if paced_too else 25.0)   # what was waited, not 120


def test_a_download_whose_time_is_up_as_the_last_slice_of_a_wait_to_ask_again_ends_does_not_ask_again():
    clock = Time()
    server = Graph(clock, pages=20)
    server.answers = [(429, {"Retry-After": "5"})]
    graph = client(server)
    graph._sleep = lambda seconds: clock.wait(seconds, threading.Event())   # (its own pause moves the clock)
    graph._clock = clock
    reading = Downloader(graph, seconds=5, clock=clock)   # (its time is up as the 5 s end)
    chain = Chain(SIGNINS, {"$top": "1000"})
    assert within(lambda: read_all(reading, [chain])) == []
    assert len(server.asked) == 1 and clock() == 5.0      # given up right before it went again
    assert reading.timed_out and chain.stopped == "time" and chain.pages == 0
    assert graph.waited == 5.0


def test_after_too_many_requests_a_download_goes_on_one_stream_at_a_time_and_keeps_to_the_pace():
    clock = Time()
    server = Graph(clock, pages=4)
    server.answers = [(429, {"Retry-After": "5"})]
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    chains = [Chain(path, {"$top": "1000"}) for path in (SIGNINS, AUDITS) for _ in range(2)]
    reading = Downloader(graph, streams=3)
    got = within(lambda: read_all(reading, chains))
    assert len(got) == 16 and len(server.asked) == 17 and all(c.ended for c in chains)
    assert reading.one_at_a_time and graph.throttled == 1
    assert most_within(graph._paced) <= 4


@pytest.mark.parametrize("header", ["200", "121", "Fri, 01 Jan 2100 00:00:00 GMT"])
def test_a_retry_after_longer_than_two_minutes_is_two_minutes_and_holds_back_every_thread_as_long(header):
    # (a wait longer than 2 minutes - Retry-After: 200, or a date far ahead - is held to 120 s: for the request
    # answered and for every other one)
    for attempt in (1, 4):
        assert _retry_after(Resp({}, 429, {"Retry-After": header}), attempt) == 120.0
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": header})]
    pace = Pace(4, clock=clock, wait=clock.wait)
    within(lambda: client(server, pace).get(SIGNINS))          # answered "too many requests", asked again
    within(lambda: client(server, pace).get(AUDITS))           # another client: held back as long
    assert server.times() == [0.0, 120.0, 120.0]


# ================================================================================================ 4. elsewhere
def test_requests_elsewhere_are_never_slowed():
    clock = Time()
    server = Graph(clock, pages=1)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    within(lambda: [graph.get(SIGNINS) for _ in range(4)])                   # the pace for the logs is used up ...
    within(lambda: [graph.get(f"{path}/{ID}") for path in OTHERS * 5])       # ... and fifteen go out elsewhere at once
    assert server.times(logs=False) == [0.0] * 15 and clock.waited == []
    within(lambda: graph.get(AUDITS))                  # the logs wait their turn
    assert server.times()[-1] == 10.0 and graph.paced_wait == 10.0


@pytest.mark.parametrize("url, logs", [
    ("/v1.0/auditLogs/signIns", True), (SIGNINS, True), (AUDITS, True), ("/beta/auditlogs/provisioning", True),
    ("https://graph.microsoft.com/beta/auditLogs/signIns?$skiptoken=abc", True),
    (f"https://graph.microsoft.com/v1.0/auditLogs/directoryAudits/{ID}", True),
    ("/v1.0/users", False), (f"/v1.0/groups/{ID}", False), ("/v1.0/devices", False),
    ("/v1.0/identity/conditionalAccess/namedLocations", False), ("/beta/reports/credentialUserRegistrationDetails", False),
    (f"/v1.0/users/{ID}/auditLogs", False),
])
def test_which_requests_are_paced(url, logs):
    assert paced(url) is logs


# ================================================================================================ 5. a stop, an end
def test_a_stop_request_ends_a_pause_at_once():
    stop, pausing, ended = threading.Event(), threading.Event(), []

    def frozen():                                      # (the clock stands still: the pause would never end by itself)
        return 0.0

    def wait(seconds, stop_event):                     # a real wait on the stop request, as RADAR's own
        pausing.set()
        ended.append(stop_event.wait(seconds))         # (True: the stop request ended it - not the slice)
        return ended[-1]

    server = Graph(frozen, pages=1)
    graph = client(server, Pace(4, clock=frozen, wait=wait, step=3600), stop)   # (one slice: an hour)
    within(lambda: [graph.get(SIGNINS) for _ in range(4)])
    out = {}

    def fifth():
        try:
            graph.get(AUDITS)
        except BaseException as exc:  # noqa: BLE001
            out["error"] = exc

    thread = threading.Thread(target=fifth, name="test-fifth", daemon=True)
    thread.start()
    assert pausing.wait(LIMIT)
    stop.set()                                         # (RADAR is quitting)
    thread.join(LIMIT)                                 # (the slice would last an hour: only the stop ends it in time)
    assert not thread.is_alive() and ended == [True]
    assert isinstance(out.get("error"), OperationCancelled) and len(server.asked) == 4   # it was never sent


@pytest.mark.parametrize("streams", [1, 3])
def test_a_download_whose_time_is_up_does_not_sit_in_a_pause(streams):
    clock = Time()
    server = Graph(clock, pages=20)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    chains = [Chain(SIGNINS, {"$top": "1000"}) for _ in range(3)]
    reading = Downloader(graph, streams=streams, seconds=25, clock=clock)   # (its time: by the same clock)
    got = within(lambda: read_all(reading, chains))
    assert len(got) == len(server.asked) == 12         # four at 0, 10 and 20 - the next turn (30) is after its time
    assert reading.timed_out and all(c.stopped == "time" for c in chains)
    assert clock() < 30                                # nobody waited for that turn
    assert sum(c.pages for c in chains) == 12


def test_an_ended_download_does_not_leave_a_stream_in_a_pause():
    def frozen():                                      # (the clock stands still: a pause would last for ever)
        return 0.0

    def wait(seconds, stop):
        time.sleep(0.001)
        return stop.is_set()

    server = Graph(frozen, pages=20)
    graph = client(server, Pace(4, clock=frozen, wait=wait))
    reading = Downloader(graph, streams=3)
    chains = [Chain(SIGNINS, {"$top": "1000"}) for _ in range(3)]
    before = threading.enumerate()

    def first_pages():
        with contextlib.closing(reading.pages(chains)) as pages:
            return [next(pages) for _ in range(4)]     # what the pace lets through - then the caller has what it wants

    got = within(first_pages)
    assert len(got) == len(server.asked) == 4
    no_thread_left(before)                             # the streams in a pause ended with the download


def test_a_download_its_caller_ended_is_not_taken_for_one_whose_time_was_up():
    clock = Time(frozen=True)                          # (the clock stands still: a pause would last for ever)
    server = Graph(clock, pages=20)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    reading = Downloader(graph, streams=3)
    chains = [Chain(SIGNINS, {"$top": "1000"}) for _ in range(3)]
    names = {"graph-stream-1", "graph-stream-2", "graph-stream-3"}

    def first_pages():
        with contextlib.closing(reading.pages(chains)) as pages:
            got = [next(pages) for _ in range(4)]      # what the pace lets through ...
            clock.until(lambda: names <= clock.sleepers)   # ... and every stream waits for its next turn
            return got                                 # - then the caller has what it wants

    assert len(within(first_pages)) == 4
    assert not reading.timed_out and all(c.stopped == "" and not c.ended for c in chains)


def test_a_chain_whose_first_page_waited_past_the_downloads_time_was_never_started():
    clock = Time()
    server = Graph(clock, pages=4)
    pace = Pace(1, clock=clock, wait=clock.wait)
    within(lambda: client(server, pace).get(SIGNINS))      # (another scan took the turn until 10)
    graph = client(server, pace)
    reading = Downloader(graph, seconds=5, clock=clock)
    chain = Chain(AUDITS, {"$top": "1000"})
    assert within(lambda: read_all(reading, [chain])) == []
    assert len(server.asked) == 1 and clock() == 5.0       # it waited until the time was up - and was not sent
    assert reading.timed_out and chain.stopped == "time" and chain.pages == 0
    assert graph.paced_wait == 5.0


def test_a_stop_request_wins_over_a_pause_for_the_pace_that_is_given_up_too():
    clock = Time(frozen=True)
    pace = Pace(1, clock=clock, wait=clock.wait)
    stop = threading.Event()
    pace.take(stop)                                    # the slot is taken until 10
    stop.set()                                         # RADAR is quitting - and the download is ended as well
    with pytest.raises(OperationCancelled):            # a stop, not "time used up"
        pace.take(stop, give_up=lambda: True)


def test_a_stop_request_wins_over_a_wait_to_ask_again_that_is_given_up_too():
    stop = threading.Event()

    class Busy(Graph):                                 # (RADAR quits while the request is on its way)
        def get(self, url, params=None, timeout=None, headers=None):
            stop.set()
            return super().get(url, params, timeout, headers)

    server = Busy(Time(), pages=1)
    server.answers = [(429, {"Retry-After": "30"})]
    graph = client(server, stop=stop)

    def ask():
        with graph.pauses_end(lambda: True):           # (the download it is for is ended as well)
            return graph.get(SIGNINS)

    with pytest.raises(OperationCancelled):            # a stop, not "time used up"
        within(ask)
    assert len(server.asked) == 1                      # (not asked again)


def test_a_pause_that_ends_as_radar_quits_cancels_the_download():
    stop = threading.Event()
    reading = Downloader(Quitting(stop), stop=stop)
    chain = Chain(SIGNINS, {"$top": "1000"})
    with pytest.raises(OperationCancelled):
        within(lambda: read_all(reading, [chain]))
    assert not reading.timed_out and chain.stopped == "" and chain.pages == 1   # (its time was not used up)


def test_a_pause_ends_as_the_innermost_pauses_end_says_then_as_the_one_around_it_says():
    clock = Time()
    server = Graph(clock, pages=1)
    graph = client(server, Pace(1, clock=clock, wait=clock.wait))

    def ask():
        graph.get(SIGNINS)                             # the slot is taken until 10
        with graph.pauses_end(lambda: True):           # (a download that is ended ...)
            with graph.pauses_end(lambda: False):      # (... and within it one that goes on)
                graph.get(SIGNINS)                     # it waits for its turn, at 10
            with pytest.raises(PauseEnded):            # the one around it counts again
                graph.get(SIGNINS)
        graph.get(SIGNINS)                             # and after that one, none: it waits for its turn, at 20

    within(ask)
    assert server.times() == [0.0, 10.0, 20.0]


# ================================================================================================ 6. off, or none
def test_at_zero_nothing_is_paced_and_a_change_counts_from_the_next_request_on():
    clock = Time()
    server = Graph(clock, pages=1)
    setting = [0]
    graph = client(server, Pace(lambda: setting[0], clock=clock, wait=clock.wait))
    within(lambda: [graph.get((SIGNINS, AUDITS)[k % 2]) for k in range(16)])
    assert server.times() == [0.0] * 16 and clock.waited == [] and graph.paced_wait == 0.0
    setting[0] = 2                                     # switched on: what went out meanwhile counts
    within(lambda: [graph.get(SIGNINS) for _ in range(3)])
    assert server.times()[16:] == [10.0, 10.0, 20.0]


def test_without_a_pace_nothing_changes():
    clock = Time()
    server = Graph(clock, pages=1)
    graph = client(server)                             # (as every client a test made before there was a pace)
    within(lambda: [graph.get((SIGNINS, AUDITS)[k % 2]) for k in range(16)])
    assert server.times() == [0.0] * 16 and graph.paced_wait == 0.0
    assert graph.usage() == ("16 requests to Microsoft Graph (auditLogs/signIns 8, auditLogs/directoryAudits 8); "
                             "at most 16 within 10 seconds")
    assert GraphClient(SimpleNamespace(get_token=lambda force_refresh=False: "token"))._pace is None


def test_the_setting_its_default_and_a_change_in_the_settings_file(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    assert CORE_DEFAULTS["general"]["log_requests_per_10_seconds"] == 4
    app = App(demo=True)
    try:
        assert app.cfg.get("general", "log_requests_per_10_seconds") == 4 and app.pace.most() == 4
        # 0 switches it off - and only 0: what is not a whole number of 1 or more counts as the default
        for value, most in ((0, 0), ("0", 0), (0.0, 0), (2, 2), ("6", 6), (3.0, 3), (2.7, 4), (0.5, 4), (-3, 4),
                            (-0.5, 4), ("many", 4), (None, 4), (True, 4), (False, 4), ([2], 4), (float("nan"), 4),
                            (float("inf"), 4), (10 ** 400, 4)):
            app.cfg.set("general", "log_requests_per_10_seconds", value=value)
            assert app.pace.most() == most, value
        # changed in the settings file by hand: it counts from the next request on, without a restart
        path = app.cfg.path
        data = json.loads(path.read_text(encoding="utf-8"))
        data["general"]["log_requests_per_10_seconds"] = 1
        path.write_text(json.dumps(data), encoding="utf-8")
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))
        assert app.pace.most() == 1
    finally:
        app.store.close()


def test_a_setting_that_is_neither_0_nor_a_whole_number_is_said_once(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    app = App(demo=True)
    try:
        app.cfg.set("general", "log_requests_per_10_seconds", value=0.5)
        with caplog.at_level(logging.WARNING):
            assert [app.pace.most() for _ in range(5)] == [4] * 5      # asked before every request: said once
            app.cfg.set("general", "log_requests_per_10_seconds", value=-2)
            assert app.pace.most() == app.pace.most() == 4             # another value: said once more
            app.cfg.set("general", "log_requests_per_10_seconds", value=0)
            assert app.pace.most() == 0                                # 0: off, as it says - nothing to say
        said = [r.getMessage() for r in caplog.records if "log_requests_per_10_seconds" in r.getMessage()]
        assert len(said) == 2 and "0.5" in said[0] and "-2" in said[1], said
        assert all(r.levelno == logging.WARNING for r in caplog.records if r.getMessage() in said)
    finally:
        app.store.close()


@pytest.mark.parametrize("value, most", [(1, 1), (2, 2), (10, 10), ("6", 6), (0, 0), (2.5, PACE), ("abc", PACE),
                                         (None, PACE)])
def test_a_whole_number_of_1_or_more_is_kept_to_as_written_0_is_off_anything_else_counts_as_4(value, most):
    clock = Time()
    server = Graph(clock, pages=1)
    graph = client(server, Pace(lambda: value, clock=clock, wait=clock.wait))
    within(lambda: [graph.get(SIGNINS) for _ in range(12)])
    assert server.times() == ([0.0] * 12 if most == 0 else [10.0 * (k // most) for k in range(12)])


def test_a_pace_given_a_value_that_is_neither_0_nor_a_whole_number_keeps_to_the_default():
    for value, most in ((0, 0), (1, 1), (6, 6), ("6", 6), (0.5, PACE), (-3, PACE), (2.7, PACE), ("many", PACE),
                        (None, PACE), (True, PACE), (float("inf"), PACE), (10 ** 400, PACE), (10 ** 5000, PACE)):
        assert Pace(lambda: value).most() == most, value
    assert Pace(0).most() == 0 and Pace(-1).most() == PACE


def test_a_whole_number_of_more_than_4300_digits_is_said_by_its_size_never_whole(tmp_path, caplog):
    # (Python refuses the repr of such a number - the pace keeps to the default, the log says how large it was)
    with caplog.at_level(logging.WARNING, logger="radar.graph"):
        assert Pace(lambda: 10 ** 5000).most() == PACE
    (said,) = [r.getMessage() for r in caplog.records]
    assert "a whole number of about 5,001 digits" in said and len(said) < 300
    assert shown(10 ** 5000) == "a whole number of about 5,001 digits" and shown(0.5) == "0.5"
    assert shown("x" * 1000).endswith("... (1,002 characters)") and len(shown("x" * 1000)) <= 80
    cfg = ConfigManager(tmp_path / "config.json")      # (not from the file - json reads no such number - but set)
    cfg._data["general"]["log_requests_per_10_seconds"] = 10 ** 5000
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        assert [cfg.get("general", "log_requests_per_10_seconds") for _ in range(2)] == [4, 4]
    said = [r.getMessage() for r in caplog.records if "log_requests_per_10_seconds" in r.getMessage()]
    assert len(said) == 1 and "a whole number of about 5,001 digits" in said[0]


def test_a_whole_number_too_large_for_a_float_counts_as_the_default_and_no_request_fails_on_it(tmp_path, caplog):
    # (json reads a number of 309 digits or more in the settings file as such a whole number: float() of it fails)
    assert count_or_off(10 ** 400) is None and count_or_off(10 ** 20) == 10 ** 20
    path = tmp_path / "config.json"
    path.write_text('{"general": {"log_requests_per_10_seconds": 1' + "0" * 400 + "}}", encoding="utf-8")
    cfg = ConfigManager(path)
    with caplog.at_level(logging.WARNING):
        assert [cfg.get("general", "log_requests_per_10_seconds") for _ in range(3)] == [4] * 3
    said = [r.getMessage() for r in caplog.records if "log_requests_per_10_seconds" in r.getMessage()]
    assert len(said) == 1, said                        # the default, said once
    clock = Time()
    server = Graph(clock, pages=1)
    pace = Pace(lambda: 10 ** 400, clock=clock, wait=clock.wait)
    graph = client(server, pace)
    within(lambda: [graph.get(SIGNINS) for _ in range(5)])      # not one of them fails ...
    assert pace.most() == PACE and server.times() == [0.0] * 4 + [10.0]   # ... and they keep to the default


def test_a_fraction_too_close_to_0_for_a_float_is_no_0_and_does_not_switch_the_pace_off(tmp_path, caplog):
    # json reads 1e-400 in the settings file as 0.0 (it underflows) - yet it was written as a fraction, and only 0 says
    # off: it counts as the default, 4, said once. As text, "1e-400", the same. 0 written as 0.0 or "0" is still off.
    assert count_or_off("1e-400") is None and count_or_off("-1e-400") is None
    assert (count_or_off(0), count_or_off(0.0), count_or_off("0"), count_or_off("0.0"), count_or_off("0e5")) == (0,) * 5
    path = tmp_path / "config.json"
    path.write_text('{"general": {"log_requests_per_10_seconds": 1e-400}}', encoding="utf-8")
    cfg = ConfigManager(path)
    with caplog.at_level(logging.WARNING):
        assert [Pace(lambda: cfg.get("general", "log_requests_per_10_seconds")).most() for _ in range(3)] == [PACE] * 3
    said = [r.getMessage() for r in caplog.records if "log_requests_per_10_seconds" in r.getMessage()]
    assert len(said) == 1 and " 1e-400," in said[0], said
    assert cfg._data["general"]["log_requests_per_10_seconds"] == 0.0   # (to whatever calculates with it: 0.0)
    cfg.set("general", "tick_seconds", value=5)    # written back as it was written - the next start reads it the same
    assert json.loads(path.read_text(encoding="utf-8"))["general"]["log_requests_per_10_seconds"] == 0.0
    assert '"log_requests_per_10_seconds": 1e-400' in path.read_text(encoding="utf-8")
    assert Pace(lambda: ConfigManager(path).get("general", "log_requests_per_10_seconds")).most() == PACE
    path.write_text('{"general": {"log_requests_per_10_seconds": 0.0}}', encoding="utf-8")
    assert Pace(lambda: ConfigManager(path).get("general", "log_requests_per_10_seconds")).most() == 0


def test_a_setting_that_cannot_be_read_again_later_is_said_again(caplog):
    setting = [None]

    def read():                                        # (None: the settings file is locked by another program)
        if setting[0] is None:
            raise PermissionError(13, "The process cannot access the file", "config.json")
        return setting[0]

    pace = Pace(read)
    with caplog.at_level(logging.WARNING, logger="radar.graph"):
        for value in (None, None, 2, 2, None, None):   # locked, read, locked again
            setting[0] = value
            pace.most()
    said = [r for r in caplog.records if "could not be read" in r.getMessage()]
    assert len(said) == 2                              # once each time it could not be read - not for each request


def test_a_setting_that_cannot_be_read_keeps_the_value_read_last(caplog):
    clock = Time()
    server = Graph(clock, pages=1)
    setting = [2]

    def read():                                        # (None: the settings file is locked by another program)
        if setting[0] is None:
            raise PermissionError(13, "The process cannot access the file", "config.json")
        return setting[0]

    graph = client(server, Pace(read, clock=clock, wait=clock.wait))
    within(lambda: [graph.get(SIGNINS) for _ in range(2)])
    setting[0] = None
    with caplog.at_level(logging.WARNING, logger="radar.graph"):
        within(lambda: [graph.get(AUDITS) for _ in range(3)])      # not one of them fails ...
    assert server.times() == [0.0, 0.0, 10.0, 10.0, 20.0]       # ... and they keep to the 2 read last
    assert len([r for r in caplog.records if "could not be read" in r.getMessage()]) == 1   # said once
    setting[0] = 3                                     # it can be read again: it counts from the next request on
    within(lambda: [graph.get(SIGNINS) for _ in range(2)])
    assert server.times()[5:] == [20.0, 20.0]
    setting[0] = None
    assert Pace(read).most() == PACE                   # (nothing read yet: the default)


def test_radar_keeps_its_pace_while_the_settings_file_is_locked(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    app = App(demo=True)
    try:
        app.cfg.set("general", "log_requests_per_10_seconds", value=2)
        assert app.pace.most() == 2

        def locked(*path, default=None):
            raise PermissionError(13, "The process cannot access the file", str(app.cfg.path))

        monkeypatch.setattr(app.cfg, "get", locked)
        assert app.pace.most() == 2                    # the value read last - never an error for the request
    finally:
        app.store.close()


# ================================================================================================ 7. one for RADAR
def test_radar_hands_its_one_pace_to_every_client_it_makes(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import setup_check
    from radar.app import App

    app = App(demo=True)
    try:
        assert isinstance(app.pace, Pace)
        made = [app.plugins._graph_factory(),                      # a scan
                app.plugins.build_context("signin_threats").graph,  # a look-up of one entry ("view entry")
                app.resolver.graph]                                 # the links in a detail view
        probed = []
        monkeypatch.setattr(setup_check, "sign_in", lambda auth, kind: setup_check.Check(
            setup_check.SIGN_IN, "Sign in", True, True, "signed in as admin@contoso.com"))
        monkeypatch.setattr(setup_check, "probe", lambda graph, *a, **k: probed.append(graph) or [])
        app.ui_call = lambda fn, *args: None
        app._background = lambda fn, *args, name="": fn(*args)
        app.run_setup_check(SimpleNamespace(step_done=lambda check: None))   # the set-up check
        made += probed
        assert len(made) == 4 and len({id(g) for g in made}) == 4    # a client of its own each time ...
        assert all(isinstance(g, GraphClient) and g._pace is app.pace for g in made)   # ... and one pace for all
    finally:
        app.store.close()


# ================================================================================================ 8. a person waits
class Worker(threading.Thread):
    """``fn`` in a thread of its own, by that name, started at once: what it returned or raised is kept."""

    def __init__(self, name, fn):
        super().__init__(name=name, daemon=True)
        self.fn, self.value, self.error = fn, None, None
        self.start()

    def run(self):
        try:
            self.value = self.fn()
        except BaseException as exc:  # noqa: BLE001
            self.error = exc

    def done(self, seconds=LIMIT):
        self.join(seconds)
        assert not self.is_alive(), f"{self.name} still running after {seconds} s"
        return self


def look_up(pace, graph, path):
    """A look-up a person waits for (a window opened an entry): its requests go first."""
    def ask():
        with pace.at_once():
            return graph.get(path)
    return ask


def test_a_look_up_gets_the_very_next_slot_while_three_streams_ask():
    clock = Time(frozen=True)
    server = Graph(clock, pages=6)
    pace = Pace(1, clock=clock, wait=clock.wait)              # (one at a time: each slot opens on its own)
    scan, person = client(server, pace), client(server, pace)
    reading = Downloader(scan, streams=3)
    chains = [Chain(SIGNINS, {"$top": "1000"}) for _ in range(3)]   # three listings of six pages
    scanning = Worker("test-scan", lambda: read_all(reading, chains))
    clock.until(lambda: {"graph-stream-1", "graph-stream-2", "graph-stream-3"} <= clock.sleepers)
    looking = Worker("test-look-up", look_up(pace, person, LOOK))   # one went at 0, three streams wait - and a person
    clock.until(lambda: "test-look-up" in clock.sleepers)
    clock.move_to(10.0)                                       # the next slot opens ...
    looking.done()
    assert [(at, path) for at, path, _t in server.asked] == [(0.0, SIGNINS), (10.0, LOOK)]   # ... it is the look-up's
    assert looking.error is None and person.paced_wait == 10.0
    clock.frozen = False                                      # time goes on: the streams read all of it
    scanning.done()
    assert scanning.error is None and len(scanning.value) == 18 and len(server.asked) == 19
    assert all(c.ended for c in chains) and most_within(scan._paced + person._paced) == 1   # the limit as it was


def test_two_look_ups_are_served_in_the_order_they_came_before_a_scan_that_came_first():
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    pace = Pace(1, clock=clock, wait=clock.wait)
    scan = client(server, pace)
    within(lambda: scan.get(SIGNINS))                         # the slot is taken until 10
    asking = Worker("test-scan", lambda: scan.get(AUDITS))    # a scan asks again ...
    clock.until(lambda: "test-scan" in clock.sleepers)
    first = Worker("test-look-up-1", look_up(pace, client(server, pace), LOOK))   # ... then two people
    clock.until(lambda: "test-look-up-1" in clock.sleepers)
    second = Worker("test-look-up-2", look_up(pace, client(server, pace), f"{AUDITS}/{OTHER}"))
    clock.until(lambda: "test-look-up-2" in clock.sleepers)
    for now, worker in ((10.0, first), (20.0, second), (30.0, asking)):
        clock.move_to(now)
        assert worker.done().error is None
    assert [(at, path) for at, path, _t in server.asked] == [
        (0.0, SIGNINS), (10.0, LOOK), (20.0, f"{AUDITS}/{OTHER}"), (30.0, AUDITS)]


@pytest.mark.parametrize("how, error", [("stop", OperationCancelled), ("give up", PauseEnded),
                                        ("its thread fails", RuntimeError)])
def test_a_look_up_that_ends_without_its_turn_leaves_no_claim_behind(how, error):
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    pace = Pace(1, clock=clock, wait=clock.wait)
    scan = client(server, pace)
    within(lambda: scan.get(SIGNINS))                         # the slot is taken until 10
    stop, given_up = threading.Event(), threading.Event()
    person = client(server, pace, stop)
    if how == "its thread fails":
        clock.fails = "test-look-up"

    def look():
        with person.pauses_end(given_up.is_set):
            return look_up(pace, person, LOOK)()

    looking = Worker("test-look-up", look)
    clock.until(lambda: "test-look-up" in clock.sleepers)     # it waits for the next slot, claimed
    if how == "stop":
        stop.set()
    elif how == "give up":
        given_up.set()
    assert isinstance(looking.done().error, error)
    asking = Worker("test-scan", lambda: scan.get(AUDITS))
    clock.until(lambda: "test-scan" in clock.sleepers)
    clock.move_to(10.0)
    assert asking.done().error is None                        # the claim went with it: the scan has its turn
    assert [(at, path) for at, path, _t in server.asked] == [(0.0, SIGNINS), (10.0, AUDITS)]


def test_a_hold_back_holds_back_a_look_up_too():
    clock = Time()
    server = Graph(clock, pages=1)
    pace = Pace(4, clock=clock, wait=clock.wait)
    person = client(server, pace)
    pace.hold_back(30)                                        # (Graph answered "too many requests": wait 30 s)
    within(look_up(pace, person, LOOK))
    assert server.times() == [30.0] and (person.waited, person.paced_wait) == (30.0, 0.0)


def noting(clock):
    """The test's way of waiting, noting who waited when (by the clock): (the way of waiting, what it noted)."""
    noted = []

    def wait(seconds, stop):
        noted.append((threading.current_thread().name, clock()))
        return clock.wait(seconds, stop)

    return wait, noted


def test_a_look_up_answered_too_many_requests_still_goes_before_a_scan():
    # one turn within 10 s. The look-up is answered "too many requests, wait 30 s" at 0: every request is held back
    # until 30, and the look-up waits its own pause to ask again - which ends a moment after the hold-back. The scan
    # held back meanwhile does not take the turn that opens at 30: the look-up claims it while it waits to ask again
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    server.answers = [(429, {"Retry-After": "30"})]
    wait, noted = noting(clock)
    pace = Pace(1, clock=clock, wait=wait)
    scan, person = client(server, pace), client(server, pace)
    pausing, pause_over = threading.Event(), threading.Event()

    def own_pause(seconds):                            # (the look-up's own pause before it asks again)
        pausing.set()
        assert pause_over.wait(LIMIT)

    person._sleep = own_pause
    looking = Worker("test-look-up", look_up(pace, person, LOOK))   # at 0: "too many requests, wait 30 s"
    assert pausing.wait(LIMIT)
    asking = Worker("test-scan", lambda: scan.get(AUDITS))           # a scan asks meanwhile: held back until 30
    clock.until(lambda: "test-scan" in clock.sleepers)
    clock.move_to(30.0)                                # the hold-back ends - the scan sees the turn free, and waits on
    clock.until(lambda: sum(name == "test-scan" and at == 30.0 for name, at in noted) >= 3)
    assert len(server.asked) == 1
    pause_over.set()                                   # the look-up's own pause ends a moment later: the turn is its
    clock.until(lambda: len(server.asked) == 2)
    clock.move_to(40.0)
    assert looking.done().error is None and asking.done().error is None
    assert [(at, path) for at, path, _t in server.asked] == [(0.0, LOOK), (30.0, LOOK), (40.0, AUDITS)]


@pytest.mark.parametrize("trouble", ["Graph busy", "network error"])
def test_a_look_up_that_waits_to_ask_again_goes_before_a_scan(trouble):
    # four turns within 10 s, all of them free. The look-up is answered "Graph busy" (or not at all) and waits its own
    # pause to ask again: a scan that asks meanwhile takes no turn ahead of it - it goes once the look-up asked again
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    wait, noted = noting(clock)
    pace = Pace(4, clock=clock, wait=wait)
    scan, person = client(server, pace), client(server, pace)
    if trouble == "Graph busy":
        server.answers = [(503, {})]
    else:
        unanswered = [LOOK]

        def session_get(url, params=None, timeout=None, headers=None):
            answer = server.get(url, params, timeout, headers)   # (asked, as the server notes ...)
            if unanswered:
                unanswered.pop()
                raise requests.ConnectionError("unreachable")    # (... and never answered)
            return answer

        person._session = SimpleNamespace(get=session_get)
    pausing, pause_over = threading.Event(), threading.Event()

    def own_pause(seconds):
        pausing.set()
        assert pause_over.wait(LIMIT)

    person._sleep = own_pause
    looking = Worker("test-look-up", look_up(pace, person, LOOK))
    assert pausing.wait(LIMIT)
    asking = Worker("test-scan", lambda: scan.get(AUDITS))
    clock.until(lambda: sum(name == "test-scan" for name, _at in noted) >= 3)   # it waits, turns free or not
    assert len(server.asked) == 1
    pause_over.set()
    assert looking.done().error is None and asking.done().error is None
    assert [path for _at, path, _t in server.asked] == [LOOK, LOOK, AUDITS]


@pytest.mark.parametrize("how, error", [("stop", OperationCancelled), ("give up", PauseEnded),
                                        ("never answered", GraphError)])
def test_a_look_up_that_ends_while_it_waits_to_ask_again_leaves_no_claim_behind(how, error):
    clock = Time(frozen=True)                          # (the clock stands still: a scan behind a claim would wait for ever)
    server = Graph(clock, pages=1)
    server.answers = [(503, {})] * (MAX_RETRIES + 1)   # Graph busy, every time
    pace = Pace(10, clock=clock, wait=clock.wait)      # (a turn free for each attempt)
    stop, given_up = threading.Event(), threading.Event()
    person = client(server, pace, stop)

    def own_pause(seconds):                            # (its pause to ask again - stopped, given up, or over at once)
        if how == "stop":
            stop.set()
        elif how == "give up":
            given_up.set()

    person._sleep = own_pause

    def look():
        with person.pauses_end(given_up.is_set):
            return look_up(pace, person, LOOK)()

    assert isinstance(Worker("test-look-up", look).done().error, error)
    server.answers.clear()
    within(lambda: client(server, pace).get(AUDITS))      # the claim went with it: a scan has its turn at once
    assert server.asked[-1][1] == AUDITS


def test_a_look_up_on_its_way_holds_no_claim():
    # its claim is used up by its turn: while its request is on its way, a scan has the turns that are free
    clock = Time(frozen=True)
    on_its_way, answered = threading.Event(), threading.Event()

    class Slow(Graph):
        def get(self, url, params=None, timeout=None, headers=None):
            answer = super().get(url, params, timeout, headers)
            if urlsplit(url).path == LOOK:
                on_its_way.set()
                assert answered.wait(LIMIT)
            return answer

    server = Slow(clock, pages=1)
    pace = Pace(4, clock=clock, wait=clock.wait)
    looking = Worker("test-look-up", look_up(pace, client(server, pace), LOOK))
    assert on_its_way.wait(LIMIT)
    within(lambda: client(server, pace).get(AUDITS))      # while the look-up's answer is on its way
    answered.set()
    assert looking.done().error is None
    assert [path for _at, path, _t in server.asked] == [LOOK, AUDITS]


def test_at_zero_neither_a_look_up_nor_a_scan_waits():
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    setting = [1]
    pace = Pace(lambda: setting[0], clock=clock, wait=clock.wait)
    scan, person = client(server, pace), client(server, pace)
    within(lambda: scan.get(SIGNINS))                         # the slot is taken until 10
    looking = Worker("test-look-up", look_up(pace, person, LOOK))
    clock.until(lambda: "test-look-up" in clock.sleepers)
    setting[0] = 0                                            # switched off while a person waits: nobody waits
    assert looking.done().error is None

    def more():                                               # (the clock stands still: a wait would never end)
        for _ in range(4):
            scan.get(AUDITS)
            look_up(pace, person, f"{AUDITS}/{OTHER}")()
        pace.hold_back(30)
        scan.get(SIGNINS)
        look_up(pace, person, LOOK)()

    within(more)
    assert server.times() == [0.0] * 12


class Noted(Pace):
    """RADAR's pace with a test's clock, noting for each request it lets go whether a person waits for it."""

    def __init__(self, clock):
        super().__init__(4, clock=clock, wait=clock.wait)
        self.noted = []

    def take(self, stop, give_up=None, waits=None, claim=None):
        went = super().take(stop, give_up, waits, claim)
        self.noted.append(bool(getattr(self._local, "at_once", False)))
        return went


def test_radar_marks_the_look_ups_a_person_waits_for_and_never_a_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import graph as graph_module, setup_check
    from radar.app import App
    from radar.ui import entry

    clock = Time()
    server = Graph(clock, pages=1)

    class Session:   # (every client RADAR makes asks the fake Graph)
        def __init__(self):
            self.headers = {}

        def get(self, url, params=None, timeout=None, headers=None):
            return server.get(url, params)

    shown = []

    class Window:    # (the windows that show an entry: what they were told is noted)
        def __init__(self, *args, **kw):
            pass

        def __getattr__(self, name):
            return lambda *args, **kw: shown.append(name)

    monkeypatch.setattr(graph_module.requests, "Session", Session)
    monkeypatch.setattr(entry, "EntryWindow", Window)
    monkeypatch.setattr(entry, "AuditWindow", Window)
    monkeypatch.setattr(setup_check, "sign_in", lambda auth, kind: setup_check.Check(
        setup_check.SIGN_IN, "Sign in", True, True, "signed in as admin@contoso.com"))
    app = App(demo=True)
    try:
        app.pace = pace = Noted(clock)
        monkeypatch.setattr(app.auth, "get_token", lambda force_refresh=False: "token")
        app._background = lambda fn, *args, name="": fn(*args)   # (here and now, on this thread)
        runtime = app.plugins.runtimes["signin_threats"]
        monkeypatch.setattr(runtime.plugin, "run", lambda ctx: ctx.graph.get(SIGNINS) and [])

        def look_then_scan():                                    # (all of it on one thread, with a limit)
            app.ui_call = lambda fn, *args: fn(*args)
            app.view_entry(None, {"Sign-in ID": ID, "_created": "2026-12-01T10:59:00+00:00",
                                  "_event": "interactiveUser"})
            app.view_audit(audit_id=OTHER)                       # (through the Resolver's client)
            assert shown == ["show_record", "show_records"]
            app.ui_call = lambda fn, *args: None
            app.run_setup_check(Window())                        # sign-in log, audit log, accounts, policies ...
            looked = list(pace.noted)
            assert len(looked) == 4 and all(looked)              # every log request a person waited for went first
            app.plugins.run("signin_threats")                    # a scan - on the very thread the look-ups ran on
            assert pace.noted[len(looked):] == [False]

        within(look_then_scan)
    finally:
        app.store.close()


def test_a_look_up_within_a_look_up_leaves_the_one_around_it_a_look_up():
    clock = Time()
    pace = Noted(clock)
    graph = client(Graph(clock, pages=1), pace)

    def ask():
        with pace.at_once():
            with pace.at_once():
                graph.get(LOOK)
            graph.get(f"{AUDITS}/{OTHER}")             # (still within the one around it: a person waits for it)
        graph.get(SIGNINS)                             # (a scan's)

    within(ask)
    assert pace.noted == [True, True, False]


def test_a_scan_that_waits_behind_a_look_up_for_a_free_slot_waits_in_slices_never_in_a_busy_loop():
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    held, waits = threading.Event(), []

    def wait(seconds, stop):                           # (the look-up is held in its wait until the test lets it go)
        name = threading.current_thread().name
        waits.append((name, seconds))
        if name == "test-look-up":
            held.wait(LIMIT)
        else:
            time.sleep(0.001)
        return stop.is_set()

    pace = Pace(1, clock=clock, wait=wait)
    scan, person = client(server, pace), client(server, pace)
    within(lambda: scan.get(SIGNINS))                         # the slot is taken until 10
    looking = Worker("test-look-up", look_up(pace, person, LOOK))
    clock.until(lambda: ("test-look-up", pace.step) in waits)   # a person waits for the next slot, claimed
    clock.move_to(10.0)                                       # it is free - and the look-up's: the scan waits ...
    asking = Worker("test-scan", lambda: scan.get(AUDITS))
    clock.until(lambda: sum(name == "test-scan" for name, _s in waits) >= 3)
    held.set()
    assert looking.done().error is None
    clock.move_to(20.0)
    assert asking.done().error is None
    assert {seconds for name, seconds in waits if name == "test-scan"} == {pace.step}   # ... a slice each time, never 0
    assert [(at, path) for at, path, _t in server.asked] == [(0.0, SIGNINS), (10.0, LOOK), (20.0, AUDITS)]


def test_a_persons_request_given_up_while_it_waits_leaves_no_claim_and_a_claim_handed_in_stays_until_dropped():
    # a person's request that ends without its turn (window closed, pause given up) takes its own claim along - every
    # scan request after it would wait for a person who no longer waits; a claim handed in by its owner stays queued
    # until its owner drops it
    t = Time()
    pace = Pace(most=1, span=10.0, clock=t, wait=t.wait)
    stop = threading.Event()

    def scan_at(now):
        t.move_to(now)
        return within(lambda: pace.take(stop, give_up=lambda: True))   # (a scan that waits gives up at once)

    def persons():
        with pace.at_once():   # (per thread: the thread that asks)
            return pace.take(stop, give_up=lambda: True)

    assert scan_at(0.0)[0] == 0.0                                    # the one turn of the span
    with pytest.raises(PauseEnded):                                    # a person's request: the pace keeps it - the
        within(persons)                                                # person gives up waiting
    assert scan_at(20.0)[0] == 20.0                                 # nobody waits any more: the scan goes at once
    claim = object()                                                   # a request whose owner holds its claim
    pace.wait_first(claim)
    with pytest.raises(PauseEnded):
        within(lambda: pace.take(stop, give_up=lambda: True, claim=claim))
    with pytest.raises(PauseEnded):
        scan_at(40.0)                                                  # the claim still waits: its turn is not a scan's
    pace.drop(claim)
    assert scan_at(40.0)[0] == 40.0


# ================================================================================================ 9. what is owed
def test_reading_what_is_owed_does_not_sit_in_a_pause_after_its_time():
    from datetime import datetime, timedelta, timezone

    from radar.plugins.signin_threats import SignInThreatsPlugin

    clock = Time()
    server = Graph(clock, pages=20)
    graph = client(server, Pace(4, clock=clock, wait=clock.wait))
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    key = "backlog:nonInteractiveUser"
    state = {key: [[(now - timedelta(hours=3)).isoformat(), (now - timedelta(hours=1)).isoformat(), now.isoformat()]]}
    ctx = SimpleNamespace(settings={"backlog_pages_per_run": 30}, graph=graph,
                          state=SimpleNamespace(get=state.get, set=state.__setitem__),
                          set_status=lambda text: None, check_cancelled=lambda: None)
    reading = Downloader(graph, seconds=25, clock=clock)
    pages = within(lambda: list(SignInThreatsPlugin()._owed_pages(ctx, "nonInteractiveUser", now, reading=reading)))
    assert len(pages) == len(server.asked) == 12              # four at 0, 10 and 20 - the next turn is after its time
    assert reading.timed_out and clock() < 30                 # nobody waited for it
    ((start, end, noted),) = state[key]                       # what was not read stays owed
    assert (start, noted) == ((now - timedelta(hours=3)).isoformat(), now.isoformat())
    assert end == "2026-12-01T10:48:01+00:00"                 # (up to the oldest one read, its second asked again)


def owing(graph):
    """What a scan's reading of what is owed sees: (its context, its state - the background sign-ins of two hours are
    owed -, now)."""
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    state = {"backlog:nonInteractiveUser": [[(now - timedelta(hours=3)).isoformat(),
                                             (now - timedelta(hours=1)).isoformat(), now.isoformat()]]}
    ctx = SimpleNamespace(settings={"backlog_pages_per_run": 30}, graph=graph,
                          state=SimpleNamespace(get=state.get, set=state.__setitem__),
                          set_status=lambda text: None, check_cancelled=lambda: None)
    return ctx, state, now


def test_a_stop_while_an_owed_page_waits_to_be_asked_again_cancels_the_reading():
    from radar.plugins.signin_threats import SignInThreatsPlugin

    stop = threading.Event()

    class Busy(Graph):                                        # (RADAR quits while the request is on its way)
        def get(self, url, params=None, timeout=None, headers=None):
            stop.set()
            return super().get(url, params, timeout, headers)

    clock = Time()
    server = Busy(clock, pages=20)
    server.answers = [(429, {})]                              # ... and it is answered "too many requests"
    graph = client(server, Pace(4, clock=clock, wait=clock.wait), stop)
    ctx, state, now = owing(graph)
    owed = json.loads(json.dumps(state))
    reading = Downloader(graph, seconds=25, clock=Time(), stop=stop)   # (its time is never used up)
    with pytest.raises(OperationCancelled):
        within(lambda: list(SignInThreatsPlugin()._owed_pages(ctx, "nonInteractiveUser", now, reading=reading)))
    assert not reading.timed_out and state == owed            # not taken for "time used up": what is owed stays


def test_a_pause_that_ends_as_radar_quits_cancels_the_reading_of_what_is_owed():
    from radar.plugins.signin_threats import SignInThreatsPlugin

    stop = threading.Event()
    ctx, _state, now = owing(Quitting(stop))
    reading = Downloader(ctx.graph, seconds=25, clock=Time(), stop=stop)
    with pytest.raises(OperationCancelled):
        within(lambda: list(SignInThreatsPlugin()._owed_pages(ctx, "nonInteractiveUser", now, reading=reading)))
    assert not reading.timed_out


# ================================================================================================ 10. the time waited
def test_the_time_waited_for_the_pace_is_how_long_requests_waited_not_a_sum_over_the_streams():
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    graph = client(server, Pace(1, clock=clock, wait=clock.wait))
    within(lambda: graph.get(SIGNINS))                        # the slot is taken until 10
    names = ("test-stream-1", "test-stream-2", "test-stream-3")
    streams = [Worker(name, lambda: graph.get(AUDITS)) for name in names]   # three wait at once, from 0 on
    clock.until(lambda: set(names) <= clock.sleepers)
    for n, now in enumerate((10.0, 20.0, 30.0)):              # one goes at 10, the next at 20, the last at 30
        clock.move_to(now)
        clock.until(lambda n=n: len(server.asked) == n + 2)
    assert all(stream.done().error is None for stream in streams)
    assert server.times() == [0.0, 10.0, 20.0, 30.0]
    assert graph.paced_wait == 30.0                           # from 0 to 30 a request waited - not 10 + 20 + 30
    assert graph.usage().endswith("; to the sign-in and audit logs at most 1 within 10 seconds "
                                  "(30 s waited to keep to the pace)")


def test_waits_noted_by_many_streams_at_the_same_moment_count_no_second_twice():
    # eight streams begin and end waits over and over, each reading of the clock a second later than the one before:
    # every one is counted - none waits once they all ended - and no second counts twice (the time waited is never
    # more than the time that passed)
    ticks = iter(range(1, 10 ** 6))
    reading, _slow = slowed(lambda: float(next(ticks)))
    graph = client(Graph(reading, pages=1), Pace(4, clock=reading, wait=lambda seconds, stop: stop.is_set()))
    together = threading.Barrier(8, timeout=LIMIT)

    def stream(why):
        together.wait()
        for _ in range(20):
            graph._wait_changes(None, why)
            graph._wait_changes(why, None)

    threads = [threading.Thread(target=stream, args=(("waited", "paced_wait")[n % 2],), daemon=True) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(LIMIT)
    assert not any(thread.is_alive() for thread in threads)
    assert graph._waiting == {"waited": 0, "paced_wait": 0}
    passed = next(ticks) - 1
    assert graph.waited + graph.paced_wait <= passed, (graph.waited, graph.paced_wait, passed)
    before = graph.waited + graph.paced_wait
    graph._wait_changes(None, "waited")                       # one wait more, alone: its second counts - once
    graph._wait_changes("waited", None)
    assert graph.waited + graph.paced_wait == before + 1.0


@pytest.mark.parametrize("how, error", [("give up", PauseEnded), ("stop", OperationCancelled)])
def test_a_wait_for_the_pace_that_ends_without_its_request_is_counted_too(how, error):
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    stop, given_up = threading.Event(), threading.Event()
    graph = client(server, Pace(1, clock=clock, wait=clock.wait), stop)
    within(lambda: graph.get(SIGNINS))                        # the slot is taken until 10

    def ask():
        with graph.pauses_end(given_up.is_set):
            return graph.get(AUDITS)

    asking = Worker("test-scan", ask)
    clock.until(lambda: "test-scan" in clock.sleepers)
    clock.move_to(7.0)
    (stop if how == "stop" else given_up).set()               # it waited 7 s - and ends without its turn
    assert isinstance(asking.done().error, error) and len(server.asked) == 1
    assert graph.paced_wait == 7.0 and graph.usage().endswith("(7 s waited to keep to the pace)")


def test_a_clock_that_goes_back_never_makes_a_time_waited_shrink():
    # (the client's clock is the pace's: any clock but time.monotonic may be set back while a request waits)
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    graph = client(server, Pace(1, clock=clock, wait=clock.wait))
    within(lambda: graph.get(SIGNINS))                        # the turn is taken until 10
    given_up = threading.Event()

    def ask():
        with graph.pauses_end(given_up.is_set):
            return graph.get(AUDITS)

    clock.move_to(4.0)
    asking = Worker("test-scan", ask)
    clock.until(lambda: "test-scan" in clock.sleepers)        # it waits from 4 on ...
    clock.move_to(1.0)                                        # ... the clock is set back 3 s ...
    given_up.set()                                            # ... and its wait ends at 1
    assert isinstance(asking.done().error, PauseEnded)
    assert (graph.paced_wait, graph.waited) == (0.0, 0.0)     # not -3


@pytest.mark.parametrize("elsewhere", [True, False])
def test_a_wait_for_the_pace_is_said_also_when_no_request_to_the_logs_went_out(elsewhere):
    # a scan whose only request to the logs waited 7 s behind another scan's turn - and was given up
    clock = Time(frozen=True)
    server = Graph(clock, pages=1)
    pace = Pace(1, clock=clock, wait=clock.wait)
    within(lambda: client(server, pace).get(SIGNINS))      # (another scan took the turn until 10)
    scan = client(server, pace)
    if elsewhere:
        within(lambda: scan.get("/v1.0/users"))            # (the scan asked elsewhere: not paced)
    given_up = threading.Event()

    def ask():
        with scan.pauses_end(given_up.is_set):
            return scan.get(AUDITS)

    asking = Worker("test-scan", ask)
    clock.until(lambda: "test-scan" in clock.sleepers)
    clock.move_to(7.0)
    given_up.set()
    assert isinstance(asking.done().error, PauseEnded) and scan.paced_wait == 7.0
    assert scan.usage() == ("1 request to Microsoft Graph (users 1)" if elsewhere else "no request to Microsoft Graph") \
        + "; none to the sign-in and audit logs (7 s waited to keep to the pace)"


class SideBySide:
    """The client's clock and its pauses for ``streams`` streams that wait side by side: a slice of a pause ends when
    each of them has waited it, and the clock moves by it once - as a wall clock does, not by all of them added up."""

    def __init__(self, streams):
        self.now, self.lock = 0.0, threading.Lock()
        self.all = threading.Barrier(streams, timeout=LIMIT)

    def __call__(self):
        with self.lock:
            return self.now

    def sleep(self, seconds):
        if self.all.wait() == 0:
            with self.lock:
                self.now += seconds
        self.all.wait()


def test_streams_that_wait_after_too_many_requests_side_by_side_held_the_scan_up_once():
    # Microsoft throttles what is on its way: two streams of one download are answered "too many requests, wait 30 s"
    # at the same moment (only the requests after that go one stream at a time) and wait those 30 s side by side - the
    # scan was held up 30 s, not 60
    clock = SideBySide(2)
    both = threading.Barrier(2, timeout=LIMIT)

    class Together(Graph):                                    # (the first two requests are on their way together)
        def get(self, url, params=None, timeout=None, headers=None):
            with self.lock:
                first = len(self.asked) < 2
            if first:
                both.wait()
            return super().get(url, params, timeout, headers)

    server = Together(clock, pages=1)
    server.answers = [(429, {"Retry-After": "30"})] * 2
    graph = client(server)
    graph._clock, graph._sleep = clock, clock.sleep
    chains = [Chain(SIGNINS, {"$top": "1000"}) for _ in range(2)]
    got = within(lambda: read_all(Downloader(graph, streams=2), chains))
    assert len(got) == 2 and graph.throttled == 2 and clock() == 30.0
    assert graph.waited == 30.0
    assert graph.usage().endswith(", 2 of them answered with 'too many requests' (30 s waited)")


def test_a_wait_after_a_server_or_network_error_is_not_counted_as_one_after_too_many_requests():
    clock = Time()
    server = Graph(clock, pages=1)
    server.answers = [(503, {"Retry-After": "5"}), (500, {})]  # Graph busy - after a network error
    errors = [requests.ConnectionError("unreachable")]

    def session_get(url, params=None, timeout=None, headers=None):
        if errors:
            raise errors.pop()
        return server.get(url, params, timeout, headers)

    graph = client(SimpleNamespace(get=session_get))
    graph._clock, graph._sleep = clock, lambda seconds: clock.wait(seconds, threading.Event())
    within(lambda: read_all(Downloader(graph), [Chain(SIGNINS, {"$top": "1000"})]))      # (within a download)
    assert clock() == 2.0 + 5.0 + 8.0 and len(server.asked) == 3   # it waited after each of them ...
    assert graph.throttled == 0 and graph.waited == 0.0               # ... none of them "too many requests"
    assert "too many requests" not in graph.usage()
    server.answers = [(429, {"Retry-After": "5"})]
    within(lambda: read_all(Downloader(graph), [Chain(AUDITS, {"$top": "1000"})]))
    assert graph.throttled == 1 and graph.waited == 5.0               # (that one counts)


def test_a_wait_for_the_pace_that_would_read_0_s_is_not_said():
    for span, said in ((0.5, ""), (1.5, " (2 s waited to keep to the pace)")):   # (:.0f says 0.5 as 0, 1.5 as 2)
        clock = Time()
        graph = client(Graph(clock, pages=1), Pace(1, span=span, clock=clock, wait=clock.wait))
        within(lambda: [graph.get(SIGNINS) for _ in range(2)])
        assert graph.paced_wait == span
        assert graph.usage().endswith("; to the sign-in and audit logs at most 2 within 10 seconds" + said), span


def test_a_wait_for_the_pace_of_one_second_is_said():
    # ("A time waited is said whenever it reads 1 s or more")
    clock = Time()
    server = Graph(clock, pages=1)
    pace = Pace(1, clock=clock, wait=clock.wait)
    within(lambda: client(server, pace).get(SIGNINS))           # another client's request at 0: the slot is taken
    clock.move_to(9.0)
    graph = client(server, pace)
    within(lambda: graph.get(AUDITS))                           # waits from 9 to 10 for the next slot
    assert server.times() == [0.0, 10.0]
    assert graph.paced_wait == pytest.approx(1.0)
    assert "(1 s waited to keep to the pace)" in graph.usage()


def test_a_hold_back_of_one_second_by_another_clients_answer_is_said():
    clock = Time()
    server = Graph(clock, pages=1)
    pace = Pace(4, clock=clock, wait=clock.wait)
    pace.hold_back(1.0)                                         # another client was told: wait 1 s
    graph = client(server, pace)
    within(lambda: graph.get(SIGNINS))
    assert server.times() == [1.0]
    assert graph.throttled == 0 and graph.waited == pytest.approx(1.0)
    assert "(1 s held back after another request was answered 'too many requests')" in graph.usage()
