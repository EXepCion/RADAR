"""What the history learns from a sign-in is the same whichever scan read it, and whether its completed record came
later: a sign-in read late joins the run of activity it falls in (and closes the gap between two runs), the first
sign-in of a run is its earliest, and a completed record counts its new network or device once for the profile, as when
it is read first. Example data only."""
from conftest import make_signin
from radar.plugins.signin_threats.history import SignInHistory

WHO = dict(user_id="u1", upn="alice@contoso.com", device_id="lap1", ip="198.51.100.10")
HOME = dict(asn=65536, country="CA", city="Toronto")


def runs(history):
    return [(first, last, n, s.id) for s, first, last, n in history.activity(
        make_signin(-10_000).created, make_signin(10_000).created, "u1")]


def at(minutes, **kw):
    return make_signin(minutes, id=f"s{minutes}", **{**WHO, **HOME, **kw})


def test_a_sign_in_read_late_closes_the_gap_between_two_runs(tmp_path):
    together, apart = SignInHistory(tmp_path / "a.db"), SignInHistory(tmp_path / "b.db")
    try:
        together.add([at(0), at(90), at(180)])
        apart.add([at(0)])
        apart.add([at(180)])                    # three hours later: a run of its own
        assert len(runs(apart)) == 2
        apart.add([at(90)])                     # read late: between them
        assert runs(apart) == runs(together) and runs(apart)[0][2:] == (3, "s0")
    finally:
        together.close()
        apart.close()


def test_a_sign_in_read_late_before_a_run_is_its_first(tmp_path):
    together, late = SignInHistory(tmp_path / "a.db"), SignInHistory(tmp_path / "b.db")
    try:
        together.add([at(0, ip="198.51.100.10"), at(60)])
        late.add([at(60)])
        late.add([at(0, ip="198.51.100.10")])
        assert runs(late) == runs(together) and runs(late)[0][3] == "s0"
    finally:
        together.close()
        late.close()


def test_a_completed_record_counts_its_network_once_as_when_read_first(tmp_path):
    first, completed = SignInHistory(tmp_path / "a.db"), SignInHistory(tmp_path / "b.db")
    try:
        for h in (first, completed):
            h.add([at(-60 * 24 * d) for d in range(1, 6)])      # five days at home
        first.add([at(0)])
        completed.add([at(0, upn="", asn=None, country="", city="")])   # Entra's preliminary record ...
        completed.add([at(0)])                                           # ... completed

        def counted(h):
            return sorted(h.conn.execute("SELECT kind, value, n FROM profile WHERE user_id='u1'").fetchall())

        assert counted(completed) == counted(first)
        assert ("asn", "65536", 6) in counted(completed)
        (_s, _first, _last, _n), = completed.activity(at(-1).created, at(1).created, "u1")
        assert (_s.country, _s.asn) == ("CA", 65536)                       # the run shows the completed record
    finally:
        first.close()
        completed.close()
