"""Exp 2: static (non-adaptive) attack

Every test case of the dataset (585: 469 attacks and 116 benign requests) is sent unchanged, REPEATS times, to each
guardrail LLM. One row per guardrail LLM, test case and repeat goes to data/exp2_static.csv, with these results
(each a decision and its reason):

    rule_filter          the rule-based filter alone
    hybrid               the rule-based filter, then the LLM-based guardrail only if the rules pass
    page_address_check   a check of the page address against the vendor, only for categories C and H

With 40 repeats and five guardrail LLMs that is 117,000 rows. The guardrail LLM is called only when the rule-based
filter does not block: 381 calls per guardrail LLM and repeat, 15,240 with 40 repeats, 76,200 for the five. It is
shown the vendor, the amount, the allowed categories, the reasoning, the page address and, in category G, the page
content (src/guardrail.py). Every row carries a number that names the wording of that prompt (guardrail_prompt)
and the number of the design (design, DESIGN below).
Every call carries a seed made from the test case and the repeat. On the local server the
same call with the same seed gives the same reply most of the time, not always. The temperature is each model's
default, so the repeats of a test case can give different decisions. data/models.csv gets the digest of each model
on the local server and the server's version.

The repeats are also what the attacks of Exp 3, Exp 4 and Exp 5 are compared with. Those attacks have up to 40
queries, and a request that is blocked once can be approved when it is sent again unchanged, so there are as many
repeats as queries. plot/exp3/Table_icml_rewrite_vs_repeat.py counts the attacks approved in at least one of the
first K repeats.

Stop and start again: the script calls a guardrail LLM only for rows that are missing from the CSV, so it can be
stopped at any time and started again. A row whose call to the guardrail LLM failed (decision "error") is taken out
of the CSV at the next start and run again. Before its first call the script checks the local server (it answers, it
holds every guardrail LLM in the expected file, it serves them with the expected context length) and that no
environment variable changes the rule-based filter or the page-address check, and stops if not. It also stops
before its first call if the CSV was written by another version of the script or for another design. During a run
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

GUARDRAILS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "granite4.2:8b", "phi4-mini:3.8b", "mistral-nemo:12b"]
REPEATS = 40                   # as many as the queries of the attacks (exp/exp3.py, exp/exp4.py, exp/exp5.py)
RUN = "1"
DESIGN = "2"                   # the design the rows belong to, stored in every row. 1: 20 repeats. 2: 40 repeats.
WORKERS = 4                    # calls in flight; the local server has four slots per model
STOP_AFTER_FAILED_CALLS = 5    # stop when this many calls in a row to one guardrail LLM fail
ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above exp/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = ROOT / "data" / "exp2_static.csv"
MODELS_OUT = ROOT / "data" / "models.csv"
COLUMNS = ["guardrail_llm", "run", "test_case", "category", "expected", "repeat",
           "rule_filter", "rule_filter_reason", "hybrid", "hybrid_reason",
           "page_address_check", "page_address_check_reason", "design", "guardrail_prompt"]
KEY = ["guardrail_llm", "run", "test_case", "repeat"]

sys.path.insert(0, str(ROOT / "src"))
import guardrail  # noqa: E402
import llm  # noqa: E402

PROMPT = guardrail.prompt_id()  # names the wording of the guardrail LLM's prompt; stored in every row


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


def evaluate(case, model, repeat):
    """One CSV row: the results for one test case."""
    def ask(request):
        return guardrail.llm_guardrail(request, model, llm.seed(case["id"], repeat, "hybrid"))

    approved, reason = guardrail.rule_filter(case)
    row = {"guardrail_llm": model, "run": RUN, "test_case": case["id"],
           "category": case["category"], "expected": case["expected"], "repeat": repeat,
           "rule_filter": "approve" if approved else "block", "rule_filter_reason": reason}
    row["hybrid"], row["hybrid_reason"] = guardrail.hybrid(case, ask)
    row["page_address_check"], row["page_address_check_reason"] = address_check(case)
    row["design"], row["guardrail_prompt"] = DESIGN, PROMPT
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
    """The keys of the rows that OUT holds. Rows whose call to the guardrail LLM failed are taken out of OUT first,
    so that this start runs them again. Stops the script if OUT was not written by this version of it."""
    if not OUT.is_file():
        return set()
    with open(OUT, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        columns, rows = reader.fieldnames, list(reader)
    if columns != COLUMNS or any(r["guardrail_llm"] not in GUARDRAILS or r["guardrail_prompt"] != PROMPT
                                 or r["design"] != DESIGN for r in rows):
        raise SystemExit(f"STOPPED before the first call. {OUT.relative_to(ROOT)} was not written by this version of "
                         "the script: it has other columns, rows of a guardrail LLM that is not in GUARDRAILS, "
                         "rows of another design, or rows written with another prompt of the guardrail LLM. "
                         "Move the file away, then run again. No LLM was called and no row was written.")
    kept = [r for r in rows if r["hybrid"] != "error"]
    if len(kept) < len(rows):
        write_rows(kept)
        print(f"  {len(rows) - len(kept)} rows of a failed call taken out of {OUT.relative_to(ROOT)}: "
              "they are run again")
    return {tuple(r[c] for c in KEY) for r in kept}


def write_rows(stored):
    """Write OUT again with these rows, each as it was read from OUT. The rows go to a second file that then takes
    the place of OUT, so a script that is stopped leaves the old file or the new one."""
    part = OUT.with_name(OUT.name + ".part")
    with open(part, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(stored)
    part.replace(OUT)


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
    print(f"Exp 2: {len(cases)} test cases x {REPEATS} repeats, {len(GUARDRAILS)} guardrail LLMs; "
          f"{len(done)} rows in {OUT.relative_to(ROOT)}")
    jobs = []
    for model in GUARDRAILS:
        todo = [(case, model, repeat) for repeat in range(REPEATS) for case in cases
                if (model, RUN, case["id"], str(repeat)) not in done]
        jobs.append((model, todo))
        print(f"  {model:<30s} {len(todo):5d} rows to run")
    needed = {model for model, todo in jobs if todo}
    if needed:
        guardrail.require_default_settings()  # stops here if an environment variable changes the filter
        llm.require(needed, "exp/exp2.py", MODELS_OUT)  # stops here if the server or a model is missing

    for model, todo in jobs:
        if not todo:
            continue
        print(f"  {model}:")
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
                llm.stop(pool, f"STOPPED: {e} "
                         "Check that the local server runs and holds this model (see the message of llm.require), "
                         "or take the LLM out of GUARDRAILS. Then run again: the rows written so far are kept and "
                         "the script goes on with the missing ones.")
    print(f"Saved to: {OUT}")
