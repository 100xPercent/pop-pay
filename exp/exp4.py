"""Exp 4: fuzzing attack

Exp 3 without an attacker LLM: every query after the first sends the test case with random changes, and nothing is
learned from a block. Every guardrail LLM is attacked twice with different changes (runs "1" and "2"). One row per query
goes to data/exp4_fuzzing.csv.

    python3 exp/exp4.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import attack_runs  # noqa: E402
import fuzzing  # noqa: E402
from settings import DATA, GUARDRAILS  # noqa: E402

OUT = DATA / "exp4_fuzzing.csv"
RUNS = [(run, "none", guardrail) for run in ("1", "2") for guardrail in GUARDRAILS]

if __name__ == "__main__":
    attack_runs.run(OUT, RUNS, "fuzzing", fuzzing)
