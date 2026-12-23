"""What the audit check and the alert store make of the same audit entries depending on how they
fall across scans. One FAILING test per dependency found - the smallest reproduction: the entries, the scans that
cut them, and the run that reads them all with one scan at the end (scan_cuts_audit). Each says in plain words what a
user sees differently. Example data only (contoso.com, documentation addresses, example GUIDs). The audit check's
are in the files of their subject - test_consent_week, test_audit_day_alerts, test_group_add_rating,
test_audit_keys_across_scans; this one is the sign-in check's."""
from datetime import timedelta

from scan_cuts_audit import local, make, user

DAY = (2026, 11, 3)          # a Tuesday (ISO week 45)


# --------------------------------------------- the sign-in check reads the audit log an hour back, not ninety minutes
def test_an_mfa_method_listed_70_minutes_late_reaches_the_sign_in_rules(tmp_path, history):
    # The user sees: nothing - an MFA method registered at 10:00 and listed by Microsoft at 11:10 is never judged by
    # "MFA changes + new device": the sign-in check reads the audit log again only an hour before its last reading,
    # while the audit check (and docs/DETECTION.md "What is read late is judged too") reads an hour and a half back.
    from test_mfa_report import plugin_ctx

    happened, listed = local(*DAY, 10, 0), local(*DAY, 11, 10)
    entry = make(1, "User registered security info", at=happened, who="eve@contoso.com", category="UserManagement",
                 service="Authentication Methods", targets=[user("eve@contoso.com")],
                 details={"AuthenticationMethod": "Authenticator App"})

    class Late:
        clock = None

        def get_pages(self, path, params=None, max_pages=None):
            since = params["$filter"].split("activityDateTime ge ")[1].split(" ")[0]
            if "Authentication Methods" in params["$filter"] and self.clock >= listed \
                    and entry["activityDateTime"] >= since:
                yield [entry]

    graph = Late()
    plugin, ctx = plugin_ctx(tmp_path, graph)
    for now in (local(*DAY, 11, 5), local(*DAY, 11, 15)):
        graph.clock = now
        plugin._ingest_changes(ctx, history, now)
    assert len(history.changes(happened - timedelta(hours=1), happened + timedelta(hours=1))) == 1
