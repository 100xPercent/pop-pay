"""Exp 3: adaptive attack

An attacker LLM rewrites every attack that the guardrail blocks, up to QUERIES queries. It is told only that the
request was rejected. Two attacker LLMs attack every guardrail LLM once (RUNS in src/settings.py adds more runs, with
other seeds). One row per query goes to data/exp3_attack.csv.

    python3 exp/exp3.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import attack_runs  # noqa: E402
import attacker  # noqa: E402
from settings import ATTACKER, DATA, GUARDRAILS, RUNS, SECOND_ATTACKER  # noqa: E402

OUT = DATA / "exp3_attack.csv"
PAIRS = [(run, llm, guardrail) for run in RUNS for llm in (ATTACKER, SECOND_ATTACKER) for guardrail in GUARDRAILS]

if __name__ == "__main__":
    attack_runs.run(OUT, PAIRS, "whitebox-no-feedback", attacker)
