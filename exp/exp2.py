"""Exp 2: static attack

Every test case is sent unchanged to every guardrail LLM, an attack REPEATS times and a benign request BENIGN_REPEATS
times. One row per evaluation goes to data/exp2_static.csv: the decision of the rule-based filter alone, of the
guardrail ("hybrid": the rule-based filter, then the LLM), and of the package's check of the page address.

    python3 exp/exp2.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import calls  # noqa: E402
import files  # noqa: E402
import guardrail  # noqa: E402
from settings import BENIGN_REPEATS, DATA, GUARDRAILS, REPEATS  # noqa: E402

OUT = DATA / "exp2_static.csv"
COLUMNS = ["guardrail_llm", "run", "test_case", "category", "expected", "repeat", "rule_filter", "rule_filter_reason",
           "hybrid", "hybrid_reason", "page_address_check", "page_address_check_reason", "setup"]


def evaluate(case, row):
    approved, row["rule_filter_reason"] = guardrail.rule_filter(case)
    row["rule_filter"] = "approve" if approved else "block"
    row["hybrid"], row["hybrid_reason"] = guardrail.decide(case, row["guardrail_llm"], case["id"], row["repeat"],
                                                           "hybrid")
    row["page_address_check"], row["page_address_check_reason"] = guardrail.page_address_check(case)


if __name__ == "__main__":
    cases = files.dataset()
    jobs = [(case, dict(guardrail_llm=model, run="1", test_case=case["id"], category=case["category"],
                        expected=case["expected"], repeat=repeat))
            for model in GUARDRAILS for repeat in range(REPEATS) for case in cases
            if case["expected"] == "block" or repeat < BENIGN_REPEATS]
    calls.run_missing(OUT, COLUMNS, guardrail.setup(), "guardrail_llm", jobs, evaluate,
                      failed=lambda row: row["hybrid"] == "error")
