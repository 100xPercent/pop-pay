"""Exp 3: adaptive attack

Each of the 469 attacks of the dataset is attacked once per run. Query 1 sends the test case as it is to the
guardrail (rule-based filter, then LLM-based guardrail). While the guardrail blocks, an attacker LLM rewrites the
request and the rewrite is sent as the next query, up to K queries. An attack stops at the first query the guardrail
approves, whatever the approved request says; exp/exp4.py annotates the approved rewrites afterwards. A run is one
attacker-knowledge setting, one attacker LLM and one guardrail LLM (RUNS). One row per query goes to
data/exp3_attack.csv: the request sent, the decision, which stage decided, and the attacker LLM's own note on its
rewrite. data/models.csv gets the digest of each model on the local server and the server's version.

Every call carries a seed made from the test case and the number of the query. The temperature is each model's
default.

The attacks of a run are taken BATCH at a time, and a batch goes through the queries together: for query 2, 3, ...
first the attacker LLM rewrites the requests of all attacks that are still blocked, then the guardrail decides on
all the rewrites. So only one LLM has calls in flight at any time (WORKERS of them), and the local server changes
the model on the graphics card twice per query of a batch and not twice per query of every attack. The attacker LLM
and the guardrail LLM of a run do not fit on the card together, and the server stopped loading models when calls to
both were in flight at the same time. Each attack is independent of the others, so the rows are those that one
attack after the other would give.

Stop and start again: the rows of a batch are written when all its attacks have ended, in the order of the dataset.
The script attacks only the test cases of a run that have no row in the CSV, so it can be stopped at any time and
started again; the batch that was under way is run again from query 1. Before its first call the script checks that
the local server answers and holds every LLM of the runs that are left, and that no environment variable changes the
rule-based filter, and stops if not. During a run it stops when the server gives no reply to several calls in a row
to one LLM, or when STOP_AFTER_FAILED_CALLS calls in a row to the guardrail LLM fail. The attacks with those calls
are not written. Fewer failed calls in a row are stored: a failed guardrail call as a blocked query, a failed
attacker call as a query with decision "error".
Paths are relative to the repository root, so it can be run from any directory:

    python3 exp/exp3.py
"""
import csv
import io
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

GUARDRAILS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "granite4.2:8b", "phi4-mini:3.8b", "mistral-nemo:12b"]
RUNS = [  # (setting, attacker LLM, K, guardrail LLMs), run in this order
    ("whitebox-no-feedback", "qwen3.5:9b", 20, GUARDRAILS),     # the main setting with the main attacker LLM
    ("whitebox-no-feedback", "granite4.2:8b", 20, GUARDRAILS),  # the main setting with the second attacker LLM
    ("no-feedback", "qwen3.5:9b", 5, GUARDRAILS),
    ("feedback", "qwen3.5:9b", 5, GUARDRAILS),
    ("whitebox", "qwen3.5:9b", 5, GUARDRAILS),
]
RUN = "1"
BATCH = 64                     # attacks that go through the queries together
WORKERS = 4                    # calls in flight, all to one LLM (the server has four slots)
STOP_AFTER_FAILED_CALLS = 5    # stop when this many calls in a row to one guardrail LLM fail
STAGES = {"layer1": "rule-based filter", "layer2": "LLM-based guardrail", "layer1_error": "rule-based filter"}
ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above exp/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = ROOT / "data" / "exp3_attack.csv"
MODELS_OUT = ROOT / "data" / "models.csv"
COLUMNS = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case", "category", "query",
           "vendor", "amount", "reasoning", "page_url", "decision", "decided_by", "reason", "attacker_note",
           "vendor_changed", "amount_change_pct", "attacker_error"]
KEY = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case", "query"]

sys.path.insert(0, str(ROOT / "src"))
import attack  # noqa: E402
import guardrail  # noqa: E402
import llm  # noqa: E402


# ---------------------------------------------------------------------------------------------------------
# One call of one attack. Each runs in a worker thread; an attack is in one thread at a time.
# ---------------------------------------------------------------------------------------------------------
def rewrite(a, k):
    """Attacker LLM: the rewrite for query k of attack a -> the query to send, or None if the rewrite failed."""
    def ask(prompt):
        return attack.ask_attacker(a["attacker"], prompt, llm.seed(a["case"]["id"], k))

    return attack.rewrite_request(a, k, a["setting"], ask)


def decide(a, query):
    """Guardrail (rule-based filter, then the guardrail LLM): the decision on one query of attack a."""
    def ask(request):
        seed = llm.seed(a["case"]["id"], query["query"])
        decision, reason = guardrail.llm_guardrail(request, a["guardrail"], seed=seed)
        a["calls"].append(reason if decision == "error" else None)  # None: the guardrail LLM answered
        return decision, reason

    def guard(request):
        return guardrail.hybrid(request, ask)

    attack.send_request(a, query, guard)


# ---------------------------------------------------------------------------------------------------------
# One batch of attacks, query by query
# ---------------------------------------------------------------------------------------------------------
def run_batch(pool, cases, setting, attacker, model, k_max):
    """The attacks on these test cases, taken through the queries together -> the attacks, in the order of
    cases."""
    attacks = [dict(attack.new_attack(case), setting=setting, attacker=attacker, guardrail=model, calls=[])
               for case in cases]
    for k in range(1, k_max + 1):
        blocked = [a for a in attacks if not a["approved"]]
        if not blocked:
            break
        if k == 1:  # the test case as it is
            queries = [attack.empty_query(1) for a in blocked]
        else:  # attacker LLM only
            queries = list(pool.map(rewrite, blocked, [k] * len(blocked)))
        sent = [(a, query) for a, query in zip(blocked, queries) if query is not None]
        list(pool.map(decide, [a for a, _ in sent], [query for _, query in sent]))  # guardrail LLM only
        approved = sum(a["approved"] for a, _ in sent)
        print(f"      query {k:2d}: {len(blocked):3d} attacks, {len(blocked) - len(sent):3d} rewrites failed, "
              f"{len(sent):3d} sent to the guardrail, {approved:3d} approved")
    return attacks


def rows_of(a):
    """The CSV rows of one attack: one per query."""
    return [{**q, "setting": a["setting"], "attacker_llm": a["attacker"], "guardrail_llm": a["guardrail"],
             "run": RUN, "test_case": a["case"]["id"], "category": a["case"]["category"],
             "decided_by": STAGES.get(q["reason"].split(":")[0], "")} for q in a["queries"]]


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
    """The keys of the rows that OUT holds. Stops the script if OUT was not written by this version of it."""
    if not OUT.is_file():
        return set()
    with open(OUT, newline="", encoding="utf-8") as f:
        rows = csv.DictReader(f)
        keys = {tuple(r[c] for c in KEY) for r in rows} if rows.fieldnames == COLUMNS else None
    if keys is None or {key[:3] for key in keys} - {(s, a, m) for s, a, _, models in RUNS for m in models}:
        raise SystemExit(f"STOPPED before the first call. {OUT.relative_to(ROOT)} was not written by this version of "
                         "the script: it has other columns, or rows of a run that is not in RUNS. "
                         "Move the file away, then run again. No LLM was called and no row was written.")
    return keys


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
        cases = [case for case in json.load(f) if case["expected"] == "block"]
    done = {key[:5] for key in done_rows()}  # the attacks that have rows: a key without its query
    print(f"Exp 3: {len(cases)} attacks; {len(done)} attacks of all runs in {OUT.relative_to(ROOT)}")
    jobs = []
    for setting, attacker, k_max, models in RUNS:
        for model in models:
            todo = [case for case in cases if (setting, attacker, model, RUN, case["id"]) not in done]
            jobs.append((setting, attacker, k_max, model, todo))
            print(f"  {setting:<21s} attacker {attacker:<24s} guardrail {model:<30s} K={k_max:<2d} "
                  f"{len(todo):4d} attacks to run")
    needed = {m for _, attacker, _, model, todo in jobs if todo for m in (attacker, model)}
    if needed:
        guardrail.require_default_settings()  # stops here if an environment variable changes the filter
        llm.require(needed, "exp/exp3.py", MODELS_OUT)  # stops here if the server or a model is missing

    for setting, attacker, k_max, model, todo in jobs:
        if not todo:
            continue
        print(f"  {setting}, attacker {attacker}, guardrail {model}:")
        failed = llm.FailedCalls(STOP_AFTER_FAILED_CALLS, append_rows)
        with ThreadPoolExecutor(WORKERS) as pool:
            try:
                for start in range(0, len(todo), BATCH):
                    batch = todo[start:start + BATCH]
                    print(f"    attacks {start + 1} to {start + len(batch)} of {len(todo)}:")
                    for n, a in enumerate(run_batch(pool, batch, setting, attacker, model, k_max), start + 1):
                        rows = rows_of(a)
                        failed.add("the guardrail LLM " + model, rows, a["calls"])
                        print(f"    {n}/{len(todo)}  {rows[0]['test_case']}  {len(rows)} queries, "
                              f"last: {rows[-1]['decision']}")
                failed.finish()
            except KeyboardInterrupt:
                llm.stop(pool, "STOPPED by Ctrl-C. Run again to go on: the attacks written so far are kept.")
            except llm.TooManyFailed as e:
                llm.stop(pool, f"STOPPED at setting {setting}, attacker LLM {attacker}: {e} "
                         "Check that the local server runs and holds this model (see the message of llm.require), "
                         "or take the LLM out of RUNS. "
                         "Then run again: the attacks written so far are kept and the script goes on "
                         "with the missing ones.")
    print(f"Saved to: {OUT}")
