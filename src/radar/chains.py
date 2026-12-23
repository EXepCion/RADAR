"""The stages of an account takeover, and what the rules' alerts stand for in them.

Rules are mapped to the stages of an account takeover, e.g.

    password guessing -> password known (MFA stopped it) -> new MFA method -> admin role

What follows on from what is worked out per alert by radar.ties (it uses :func:`stage_of` to say whether a later
step "goes further"). RADAR no longer raises attack-chain alerts of its own: those of earlier versions stay in the
history under ``CHAIN_PLUGIN`` (see AlertCenter.retire_chains).

Also here: what is no step of an attack (reactions and records, ``NOT_LINKS``), and the fields that name who did
something or a known attacker address.
"""
from __future__ import annotations

import re
from datetime import timedelta
from typing import Iterable

CHAIN_PLUGIN = "correlation"          # the plugin id of the attack-chain alerts earlier versions raised
ORDER_TOLERANCE = timedelta(hours=2)  # audit / sign-in log latencies may swap neighbouring events
MIN_LINK_SCORE = 25                   # at least Low on its own (Info = judged harmless / recovery)
MIN_WEAK_SCORE = 10                   # below Low but not nothing
ATTACKER_ADDRESS_FIELD = "Known attacker address"  # written by the sign-in checks (indicators.py)
ACTOR_FIELDS = ("Initiated by", "Invited by")

STAGE_NAMES = {1: "Targeted", 2: "Password known", 3: "Suspicious access", 4: "Persistence", 5: "Escalation"}
RULE_STAGES = {
    # 1 - someone is trying
    "distributed_attack": 1, "brute_force": 1, "password_spray": 1, "attack_tooling": 1, "mfa_exempt_watch": 1,
    "slow_spray": 1,
    "hostile_reuse": 1,  # tried from a known attacker address (3 when somebody got in, see stage_of)
    # 2 - the password is known
    "password_not_completed": 2, "mfa_fatigue": 2, "mfa_report": 2,
    # 3 - a sign-in that may not be the user
    "risky_signin": 3, "new_country": 3, "new_country_background": 3, "impossible_travel": 3, "session_theft": 3, "aitm_replay": 3, "signin_wave": 3,
    "unfamiliar_signin": 3,
    "device_code": 3, "new_shared_ip": 3, "account_state": 3, "pinned_accounts": 3, "legacy_auth": 3,
    # 4 - staying in / getting data out
    "mfa_change": 4, "sensitive_app": 4, "consent_grant": 4, "app_credentials": 4, "guest_invites": 4,
    "mfa_exclusion_change": 4, "device_registration": 4, "app_owner_change": 4,
    # 5 - more power / weaker defences / lateral movement
    "role_assignment": 5, "role_settings": 5, "conditional_access": 5, "domain_federation": 5, "elevate_access": 5, "sensitive_reads": 5,
    "role_activation": 5, "named_locations": 5, "auth_methods_policy": 5, "privileged_group": 5,
    "partner_access": 5, "cross_tenant_access": 5,
    "mass_deletion": 5,  # (what is done with the power: destroying what the account can reach)
    "tenant_changes": 4,  # a new domain, an inbound connector, an app's reply address: ways to stay
}
# signals that are reactions / records, not attacker steps
NOT_LINKS = {"account_disabled", "account_enabled", "support_case", "sessions_revoked", "password_reset",
             "device_removed"}
# what is done ABOUT an account never ties the one who did it to that account (a password reset can: an attacker
# in an admin's account resets passwords to get into other accounts)
NOT_ACTIONS = NOT_LINKS - {"password_reset"}


def stage_of(rule_id: str, factors: Iterable[tuple[int, str]] = ()) -> int | None:
    stage = RULE_STAGES.get(rule_id)
    if rule_id == "app_signins":
        # an application's own sign-ins: from a country it never used = somebody using what the application can do
        # (5); its secrets being tried from outside = targeting (1); a new credential or a failing one = operations
        text = " ".join(str(r) for p, r in factors if p > 0)
        return 5 if "a country it never used" in text else 1 if "outside its usual networks" in text else None
    if rule_id == "hostile_reuse":
        text = " ".join(str(r) for p, r in factors if p > 0)
        return 3 if "successful sign-in(s) from it" in text else 2 if "The password was right" in text else 1
    if stage == 1 and any(p > 0 and ("got past the password" in r or "successful sign-in(s) from" in r)
                          for p, r in factors):
        return 2  # a guessing campaign in which the password worked
    return stage


def _emails(text: str) -> list[str]:
    return [m.lower() for m in re.findall(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", str(text or ""))]


def attacker_addresses(alert) -> list[str]:
    return [part.split(" - ")[0].strip() for part in str((alert.fields or {}).get(ATTACKER_ADDRESS_FIELD) or "").split(";")
            if part.strip()]
