"""Correlation of weak "context signals" with other alerts about the same person.

A finding with ``signal`` set (e.g. a guest invitation) is stored but never pops up on its own. It becomes
an alert only when a partner exists for one of its subjects (UPNs) within a time window:
any regular alert of at least Medium severity, or a specific other signal (e.g. the account being disabled).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

SUBJECT_FIELDS = ("User", "Account", "Invited by", "Initiated by", "Member", "Guest")
_EMAIL = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ANY_ALERT = "*"
NOT_A_PARTNER_RULES = {"mfa_exposure_report", "health"}
SUMMARY_PLUGIN = "correlation"  # alerts that sum up other alerts (the attack-chain alerts of earlier versions, see radar.chains)
REPORT_SIGNAL = "report"        # a regular report: kept for RADAR > Reports, never a reminder


class Reason(str):
    """A correlation's reason: a text that may use {partner} and {days}. The days are given as a number and said with
    their word - "1 day", "10 days" (never "day(s)")."""

    def format(self, *args: object, **kwargs: object) -> str:
        days = kwargs.get("days")
        if isinstance(days, int) and not isinstance(days, bool):
            kwargs["days"] = f"{days:,} day" + ("" if days == 1 else "s")
        return super().format(*args, **kwargs)


@dataclass(frozen=True)
class Correlation:
    signal: str          # signal kind that gets escalated
    partner: str         # ANY_ALERT (regular alert >= Medium) or another signal kind
    days_before: int     # partner may occur this many days before the signal ...
    days_after: int      # ... or this many days after it
    points: int
    reason: str          # may use {partner} and {days} (a Reason: the days with their word)
    min_signal_score: int = 0
    exclude_partner_rules: frozenset[str] = frozenset()  # ANY_ALERT partners from these rules do not count


CORRELATIONS = [
    Correlation("guest_invite", ANY_ALERT, 7, 7, 15,
                "Inviter has other suspicious activity: {partner}"),
    Correlation("guest_invite", "account_disabled", 0, 30, 25,
                Reason("Inviter's account was disabled {days} after inviting a private mailbox (leaver taking data?)"),
                min_signal_score=50),
    # an admin consent is routine IT work - unless the admin (phished / compromised) or the app is involved in
    # something else suspicious. App onboarding itself (new secret + consent) is not a partner. The suspicion has
    # to come first (an attacker signs in, then consents - a day of slack for the logs); what somebody consented to
    # a week before anything else happened is not explained by it. Consents that only let an app sign people in
    # (score below 10) give nothing away and are left out.
    Correlation("app_consent", ANY_ALERT, 7, 1, 25,
                "The admin or app behind this consent has other suspicious activity: {partner}",
                min_signal_score=10, exclude_partner_rules=frozenset({"consent_grant", "app_credentials"})),
]
# how the reasons written by the correlations begin (to tell them from a signal's own factors)
REASON_PREFIXES = tuple(sorted({c.reason.split("{")[0] for c in CORRELATIONS}))


@dataclass(frozen=True)
class Response:
    """Something that was DONE about an account (seen in the audit log as a context signal). It is linked to the
    alerts about that account it came after, and lowers their risk: the alert stays true, but less is left to do."""
    signal: str    # the context signal that records the response
    points: int    # change of the alert's risk score (negative)
    days: int      # counts for alerts that began at most this many days before the response
    text: str      # may use {when} and {by}
    label: str     # short form for the alert's "Response" field
    rules: frozenset[str]   # the alerts it actually does something about
    undone_by: str = ""     # a later signal of this kind about the same account cancels the response
    # further rules for which it counts only when the alert's title says so (rule id -> words, any of them)
    rules_if: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # a field both must carry with the same value: the response is about that THING (a device), not about an account
    same: str = ""

    def answers(self, rule_id: str, title: str) -> bool:
        """Does this response do something about an alert of that rule (with that title)?"""
        if rule_id in self.rules:
            return True
        return any(word in title.lower() for word in self.rules_if.get(rule_id, ()))

    @property
    def effect(self) -> str:
        """What it does, in words (the end of ``text``: "the old password no longer works")."""
        return self.text.partition(" - ")[2]


RESPONSE_PREFIX = "Response: "
# A hidden field (see linkify.HIDDEN_PREFIX) of an alert about several accounts: the accounts a response must cover
# for it - comma-separated, lower case (a slow spray names every account it tried; what matters is the few that got
# past the password). An alert without it is answered by what was done about all of its accounts.
SECURE_FIELD = "_Accounts to secure"


def accounts_to_secure(fields: dict) -> set[str] | None:
    """The accounts a response must cover for the alert (SECURE_FIELD); None when the alert does not say."""
    if SECURE_FIELD not in fields:
        return None
    return {a.strip().lower() for a in str(fields[SECURE_FIELD] or "").split(",") if a.strip()}
# Alerts where a sign-in, session or token may be in the wrong hands: revoking the sessions ends that. It does
# nothing about password guessing from outside or a password that is known - those are not in the list.
_SESSION_RULES = frozenset({"unfamiliar_signin", "new_shared_ip", "session_theft", "aitm_replay", "hostile_reuse", "signin_wave", "risky_signin", "new_country", "new_country_background",
                            "impossible_travel", "device_code", "account_state", "pinned_accounts", "sensitive_app",
                            "legacy_auth", "mfa_exempt_watch"})
# A disabled account cannot sign in at all: that also takes the point out of attacks on its password.
_ACCOUNT_RULES = _SESSION_RULES | {"attack_tooling", "password_spray", "distributed_attack", "brute_force", "password_not_completed", "mfa_fatigue",
                                   "mfa_report"}
# Alerts where somebody knew or may have used the PASSWORD: a new password ends that. (Tokens that were already
# handed out live on until the sessions are revoked - that is the other response; after a reset Entra usually
# revokes them too, and then both are on record.) Not session theft: a stolen token does not need the password.
_PASSWORD_RULES = frozenset({"unfamiliar_signin", "new_shared_ip", "password_not_completed", "mfa_fatigue", "mfa_report", "hostile_reuse", "signin_wave",
                             "risky_signin", "new_country", "new_country_background",
                             "impossible_travel", "mfa_exempt_watch", "pinned_accounts", "legacy_auth"})
# A slow spray is about the campaign's many accounts; what was done about one of them answers it only where somebody got
# past the password (its accounts to secure, SECURE_FIELD) - a campaign that got nowhere goes on against the others
_SPRAY_GOT_IN = ("got past the password", "a sign-in to check")
RESPONSES = [
    # Password guessing from outside is only answered by a reset when the guessing got somewhere.
    Response("password_reset", -15, 30,
             "password reset {when} by {by} - the old password no longer works", "Password reset",
             rules=_PASSWORD_RULES,
             rules_if={"distributed_attack": ("got past the password", "break-in"), "brute_force": ("successful sign-in",),
                       "slow_spray": _SPRAY_GOT_IN}),
    Response("sessions_revoked", -15, 30,
             "sessions revoked {when} by {by} - sign-ins and tokens from before that no longer work", "Sessions revoked",
             rules=_SESSION_RULES),
    Response("account_disabled", -20, 30,
             "account disabled {when} by {by} - it cannot sign in any more", "Account disabled",
             rules=_ACCOUNT_RULES, undone_by="account_enabled",  # ... unless it was enabled again afterwards
             rules_if={"slow_spray": _SPRAY_GOT_IN}),
    # A device that was registered and has been removed again: its long-lived tokens are gone with it.
    Response("device_removed", -15, 30,
             "device removed {when} by {by} - the sign-in tokens it held are gone with it", "Device removed",
             rules=frozenset({"sensitive_app"}), same="_Device ID"),
]
RESPONSE_SIGNALS = {r.signal: r for r in RESPONSES}
RESPONSE_RELATED = set(RESPONSE_SIGNALS) | {r.undone_by for r in RESPONSES if r.undone_by}  # signals that change the picture
# The audit log and the sign-in log do not agree to the minute: a sign-in of the alert this little after a response
# does not count as one that came after it (it did not "fail to end it"). It does not stretch the other way: a
# response counts only from the moment the alert began - what was done before is no answer to it, often its cause.
RESPONSE_SLACK_MINUTES = 10
# Successful sign-ins of the alert AFTER a response: it did not end this. The response then counts for nothing and
# the risk goes up - the sessions were cut off and whoever is behind it is in again.
CONTINUED_MARK = "continued after the response"
CONTINUED_POINTS = 15


def subjects_from(fields: dict[str, str], explicit: list[str] | None = None) -> list[str]:
    """Lower-case UPNs/e-mails (or 'app:<name>') a finding is about: explicit list, else its well-known fields."""
    found = [s.strip().lower() for s in explicit or [] if s and ("@" in s or s.lower().startswith("app:"))]
    if not found:
        for key in SUBJECT_FIELDS:
            found.extend(m.lower() for m in _EMAIL.findall(str(fields.get(key, ""))))
    return sorted(set(found))
