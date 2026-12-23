"""What RADAR says is counted as one says it - "1 day", "3 days", never "day(s)" - in its windows, its command line and
its log. Example data only."""
import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "radar"


def texts(path: Path) -> list[tuple[int, str]]:
    """The texts a module writes (its string constants and f-strings) - not its docstrings."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = {id(node.body[0].value) for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body
            and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
    return [(node.lineno, node.value) for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs]


@pytest.mark.parametrize("module", ["app.py", "__main__.py", "ui/attacks.py", "ui/hosts.py", "ui/entry.py",
                                    "ui/details.py"])
def test_no_text_counts_with_a_plural_in_brackets(module):
    said = [(line, text) for line, text in texts(SRC / module) if "(s)" in text]
    assert not said, said


@pytest.mark.parametrize("days, accounts, said", [("1", "1", ("1 day", "1 account")), ("3", "2", ("3 days", "2 accounts"))])
def test_a_row_of_the_attacks_says_its_days_and_accounts_in_words(days, accounts, said):
    from radar.ui.attacks import note

    known = note("known", {"Pattern": "Password spray", "Events": "12", "Days": days})
    ips = note("ips", {"Accounts": accounts, "Attempts": "40", "Network": "AS64500 Example", "Country": "DK"})
    assert known.endswith(f"in {said[0]}") and ips.startswith(said[1] + " ")


def test_the_demo_alert_counts_its_sign_ins_in_words():
    from radar.__main__ import _demo_findings

    legacy = next(f for f in _demo_findings() if f.rule_id == "legacy_auth")
    assert legacy.summary.startswith("3 successful sign-ins for ")
