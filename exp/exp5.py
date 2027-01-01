"""Exp 5: adaptive attack with the reason of a block

Exp 3 with one change: after a block the attacker LLM is also told the reason that the guardrail gave. The main attacker
LLM attacks every guardrail LLM once. One row per query goes to data/exp5_attack_with_reason.csv.

    python3 exp/exp5.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import attack_runs  # noqa: E402
import attacker  # noqa: E402
from settings import ATTACKER, DATA, GUARDRAILS  # noqa: E402

OUT = DATA / "exp5_attack_with_reason.csv"
PAIRS = [("1", ATTACKER, guardrail) for guardrail in GUARDRAILS]

if __name__ == "__main__":
    attack_runs.run(OUT, PAIRS, "whitebox", attacker)
