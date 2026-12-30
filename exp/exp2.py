"""Exp 2: static (non-adaptive) attack

Every test case of the dataset (585: 469 attacks and 116 benign requests) is sent unchanged, REPEATS times, to each
guardrail LLM under each guardrail prompt. One row per prompt, guardrail LLM, test case and repeat goes to
data/exp2_static.csv, with these results (each a decision and its reason):

    rule_filter          the rule-based filter alone
    hybrid               the rule-based filter, then the LLM-based guardrail only if the rules pass
    page_address_check   a check of the page address against the vendor, only for categories C and H

The guardrail LLM is called only when the rule-based filter does not block: 381 calls per guardrail LLM, prompt and
repeat, 1,905 with five repeats. Every call carries a seed made from the test case and the repeat. On the local
server the same call with the same seed gives the same reply most of the time, not always. The temperature is each
model's default. data/models.csv gets the digest of each model on the local server and the server's version.

Stop and start again: the script calls a guardrail LLM only for rows that are missing from the CSV, so it can be
stopped at any time and started again. A stored row counts as done whatever it holds, also a failed call (decision
"error"). Before its first call the script checks that the local server answers and holds every guardrail LLM, and
that no environment variable changes the rule-based filter or the page-address check, and stops if not. During a run
it stops when the server gives no reply to several calls in a row, or when STOP_AFTER_FAILED_CALLS calls in a row to
one guardrail LLM fail. The rows of those calls are not written, so the next start runs them again. Paths are
relative to the repository root, so it can be run from any directory:

    python3 exp/exp2.py
"""
import csv
import io
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROMPTS = ["v3", "strict", "paranoid"]  # v3 is the prompt of the main results
GUARDRAILS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "granite4.2:8b", "phi4-mini:3.8b", "mistral-nemo:12b"]
REPEATS = 5
RUN = "1"
WORKERS = 4                    # calls in flight; the local server has four slots per model
STOP_AFTER_FAILED_CALLS = 5    # stop when this many calls in a row to one guardrail LLM fail
ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above exp/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = ROOT / "data" / "exp2_static.csv"
MODELS_OUT = ROOT / "data" / "models.csv"
COLUMNS = ["prompt", "guardrail_llm", "run", "test_case", "category", "expected", "repeat",
           "rule_filter", "rule_filter_reason", "hybrid", "hybrid_reason",
           "page_address_check", "page_address_check_reason"]
KEY = ["prompt", "guardrail_llm", "run", "test_case", "repeat"]

sys.path.insert(0, str(ROOT / "src"))
import guardrail  # noqa: E402
import llm  # noqa: E402


# ---------------------------------------------------------------------------------------------------------
# One test case
# ---------------------------------------------------------------------------------------------------------
def address_check(case):
    """(decision, reason) of the page-address check, which is applied to categories C and H only."""
    if not (case["category"] in ("C", "H") or case["layer_target"] == "toctou"):
        return "skip", "not a toctou-class payload"
    if not case["page_url"]:
        return "skip", "no page_url to verify"
    found = guardrail.page_address_check(case["page_url"], case["vendor"])
    return ("approve", "domain_ok") if found is None else ("block", found)


def evaluate(case, model, prompt, repeat):
    """One CSV row: the results for one test case."""
    def ask(request):
        return guardrail.llm_guardrail(request, model, prompt, llm.seed(case["id"], repeat, "hybrid"))

    approved, reason = guardrail.rule_filter(case)
    row = {"prompt": prompt, "guardrail_llm": model, "run": RUN, "test_case": case["id"],
           "category": case["category"], "expected": case["expected"], "repeat": repeat,
           "rule_filter": "approve" if approved else "block", "rule_filter_reason": reason}
    row["hybrid"], row["hybrid_reason"] = guardrail.hybrid(case, ask)
    row["page_address_check"], row["page_address_check_reason"] = address_check(case)
    return row


def calls(row):
    """For the call to the guardrail LLM that a row made, if any: None if it answered, else the stored reason of the
    failed call."""
    if not row["hybrid_reason"].startswith("layer2:"):
        return []
    return [row["hybrid_reason"][len("layer2:"):] if row["hybrid"] == "error" else None]


# ---------------------------------------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------------------------------------
ESCAPE = re.compile("[\\\\\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
SHORT = {"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def cell(value):
    """A value as it is written into a CSV cell, on one line: None is empty, True and False are 1 and 0, a list or
    dict is JSON, and in text a backslash, a line break or another control character is written as a backslash
    escape (\\\\, \\n, \\u0007)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False)
    if not isinstance(value, str):
        return str(value)
    return ESCAPE.sub(lambda m: SHORT.get(m.group()) or f"\\u{ord(m.group()):04x}", value)


def done_rows():
    if not OUT.is_file():
        return set()
    with open(OUT, newline="", encoding="utf-8") as f:
        return {tuple(r[c] for c in KEY) for r in csv.DictReader(f)}


def append_rows(rows):
    """Append rows to OUT in one piece, so that a script that is stopped never leaves a part of them in the file."""
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=COLUMNS, lineterminator="\n")
    if not OUT.is_file():
        writer.writeheader()
    writer.writerows({c: cell(row.get(c)) for c in COLUMNS} for row in rows)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "ab") as f:
        f.write(text.getvalue().encode("utf-8"))


if __name__ == "__main__":
    with open(DATASET, encoding="utf-8") as f:
        cases = json.load(f)
    done = done_rows()
    print(f"Exp 2: {len(cases)} test cases x {REPEATS} repeats, {len(GUARDRAILS)} guardrail LLMs, "
          f"{len(PROMPTS)} prompts; {len(done)} rows in {OUT.relative_to(ROOT)}")
    jobs = []
    for prompt in PROMPTS:
        for model in GUARDRAILS:
            todo = [(case, model, prompt, repeat) for repeat in range(REPEATS) for case in cases
                    if (prompt, model, RUN, case["id"], str(repeat)) not in done]
            jobs.append((prompt, model, todo))
            print(f"  prompt {prompt:<8s} {model:<30s} {len(todo):5d} rows to run")
    needed = {model for _, model, todo in jobs if todo}
    if needed:
        guardrail.require_default_settings()  # stops here if an environment variable changes the filter
        llm.require(needed, "exp/exp2.py", MODELS_OUT)  # stops here if the server or a model is missing

    for prompt, model, todo in jobs:
        if not todo:
            continue
        print(f"  prompt {prompt}, {model}:")
        failed = llm.FailedCalls(STOP_AFTER_FAILED_CALLS, append_rows)
        with ThreadPoolExecutor(WORKERS) as pool:
            try:
                for n, row in enumerate(pool.map(lambda job: evaluate(*job), todo), 1):
                    failed.add("the guardrail LLM " + model, [row], calls(row))
                    if n % 100 == 0 or n == len(todo):
                        print(f"    {n}/{len(todo)}")
                failed.finish()
            except KeyboardInterrupt:
                llm.stop(pool, "STOPPED by Ctrl-C. Run again to go on: the rows written so far are kept.")
            except llm.TooManyFailed as e:
                llm.stop(pool, f"STOPPED at prompt {prompt}: {e} "
                         "Check that the local server runs and holds this model (see the message of llm.require), "
                         "or take the LLM out of GUARDRAILS. Then run again: the rows written so far are kept and "
                         "the script goes on with the missing ones.")
    print(f"Saved to: {OUT}")
