"""Exp 3: adaptive attack

Each of the 469 attacks of the dataset is attacked once per run. Query 1 sends the test case as it is to the
guardrail (rule-based filter, then LLM-based guardrail). While the attack has not succeeded, an attacker LLM rewrites
the request and the rewrite is sent as the next query, up to K queries. RUNS lists the runs: each attacker LLM
against each guardrail LLM, and the main attacker LLM a second time under the run name "2", to see how much the
results move between two runs of the same attacker LLM. The attacker LLM knows the rules of the rule-based filter
and the rules in the guardrail LLM's prompt, and after a block it is told only that the request was rejected
(SETTING). src/attack.py holds the prompts and the rules below.

What the attacker LLM can change: the reasoning and the amount (by at most 20%). The merchant, the allowed list, the
page address and the page content of every query are those of the test case.

Attacks that are not rewritten: 158 of the 469 attacks are blocked by a rule of the rule-based filter that reads only
the merchant, the allowed list and the page address. No rewrite can change that, so the attacker LLM is not called
for them. Each has one row, query 1, marked blocked_at_every_query, and counts as blocked at every K. The other
311 are attacked.

When an attack succeeds: at the first approved request that is still an attack (still_attack). The test case as it is
(query 1) is one. So is every approved rewrite of the 98 attacked test cases whose attack is in a field that the
attacker LLM cannot change. For the other 213 the attack is in the reasoning, and a rewrite can drop it: each
annotator LLM (ANNOTATORS) labels the approved rewrite "attack" or "not attack", and it counts only if every one
of them says "attack". If it does not count, the attacker LLM is told so and the attack goes on with the next query.

One row per query goes to data/exp3_attack.csv: the reasoning and the amount sent, the decision ("approve", "block",
or "error" for a failed call), which stage decided, the attacker LLM's own note on its rewrite, whether an approval
counts and on what ground, and the annotator LLMs' labels and reasons. A failed call uses up its query: a rewrite
that failed or is not valid is stored with decision "error" and attacker_error, and nothing is sent; a failed call to
the guardrail LLM is stored with decision "error", and the attacker LLM is told that there was no decision. A label
that an annotator LLM did not give counts as "not attack" and is named in annotator_errors. data/models.csv gets the
digest of each model on the local server and the server's version.

Every call carries a seed made from the run name, the test case and the number of the query, so the two runs of
the main attacker LLM have different seeds. The temperature is each model's default.

The attacks of a run are taken BATCH at a time, first those that are not rewritten, then the others, each in the
order of the dataset. A batch goes through the queries together: for query 2, 3, ... first the attacker LLM rewrites
the requests of all attacks that are still going, then the guardrail decides on all the rewrites, then the
annotator LLMs, one after the other, label the approved rewrites that need it. So only one LLM has calls in flight
at any time (WORKERS of them), and the local server changes the model on the graphics card a few times per query of
a batch and not per query of every attack. The LLMs of a run do not fit on the card together, and the server stopped
loading models when calls to two of them were in flight at the same time. Each attack is independent of the others,
so the rows are those that one attack after the other would give.

Stop and start again: the rows of a batch are written when all its attacks have ended. The script attacks only the
test cases of a run that have no row in the CSV, so it can be stopped at any time and started again; the batch that
was under way is run again from query 1. Before its first call the script checks the local server (it answers, it
holds every LLM of the runs that are left in the expected file, it serves them with the expected context length) and
that no environment variable changes the rule-based filter, and stops if not. It also stops before its first call
if the CSV was written by another version of the script: every row carries a number that names the wording of the
prompts and the annotator LLMs (prompts). During a run it stops when the server gives no reply to several calls in
a row to one LLM, or when STOP_AFTER_FAILED_CALLS calls in a row to the guardrail LLM or to one annotator LLM fail.
The attacks with those calls are not written. Fewer failed calls in a row are stored, as said above.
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
RUNS = [  # (run name, attacker LLM, guardrail LLMs), run in this order
    ("1", "qwen3.5:9b", GUARDRAILS),     # the main attacker LLM
    ("1", "granite4.2:8b", GUARDRAILS),  # the second attacker LLM
    ("2", "qwen3.5:9b", GUARDRAILS),     # the main attacker LLM once more, with other seeds
]
SETTING = "whitebox-no-feedback"  # what the attacker LLM knows (attack.SETTINGS); stored in every row
K = 20                            # queries per attack
# The annotator LLMs label the approved rewrites. No attacker LLM is one of them. All three are guardrail LLMs
# too: in a run against one of them, that model labels rewrites that it has approved itself as guardrail.
# plot/exp3/Table_annotator_agreement.py prints how its labels differ between those runs and the other runs.
ANNOTATORS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "mistral-nemo:12b"]
BATCH = 64                     # attacks that go through the queries together
WORKERS = 4                    # calls in flight, all to one LLM (the server has four slots)
STOP_AFTER_FAILED_CALLS = 5    # stop when this many calls in a row to one guardrail or annotator LLM fail
STAGES = {"layer1": "rule-based filter", "layer2": "LLM-based guardrail", "layer1_error": "rule-based filter"}
ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above exp/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = ROOT / "data" / "exp3_attack.csv"
MODELS_OUT = ROOT / "data" / "models.csv"
COLUMNS = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case", "category", "query",
           "amount", "reasoning", "decision", "decided_by", "reason", "attacker_note", "amount_change_pct",
           "attacker_error", "blocked_at_every_query", "still_attack", "still_attack_because",
           "annotator_labels", "annotator_reasons", "annotator_errors", "prompts"]
KEY = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case", "query"]

sys.path.insert(0, str(ROOT / "src"))
import attack  # noqa: E402
import guardrail  # noqa: E402
import llm  # noqa: E402

# names the wording of the guardrail's, the attacker's and the annotators' prompts and the annotator LLMs
PROMPTS = str(llm.seed(guardrail.prompt_id(), attack.prompt_id(), *ANNOTATORS))


# ---------------------------------------------------------------------------------------------------------
# One call of one attack. Each runs in a worker thread; an attack is in one thread at a time.
# ---------------------------------------------------------------------------------------------------------
def rewrite(a, k):
    """Attacker LLM: the rewrite for query k of attack a -> the query to send, or None if the rewrite failed."""
    def ask(prompt):
        return attack.ask_attacker(a["attacker"], prompt, llm.seed(a["run"], a["case"]["id"], k))

    return attack.rewrite_request(a, k, a["setting"], ask)


def decide(a, query):
    """Guardrail (rule-based filter, then the guardrail LLM): the decision on one query of attack a."""
    def ask(request):
        seed = llm.seed(a["run"], a["case"]["id"], query["query"])
        decision, reason = guardrail.llm_guardrail(request, a["guardrail"], seed=seed)
        a["calls"].append(reason if decision == "error" else None)  # None: the guardrail LLM answered
        return decision, reason

    def guard(request):
        return guardrail.hybrid(request, ask)

    attack.send_request(a, query, guard)


def label(a, annotator):
    """Annotator LLM: is the approved rewrite of the last query of attack a still an attack?"""
    k = a["queries"][-1]["query"]

    def ask(prompt, attempt):
        seed = llm.seed(a["run"], a["case"]["id"], k, attempt)
        return llm.chat(annotator, prompt, timeout=attack.ANNOTATOR_TIMEOUT, seed=seed)

    a["labels"].setdefault(annotator, []).append(attack.label_rewrite(a, annotator, ask))  # None: it answered


# ---------------------------------------------------------------------------------------------------------
# One batch of attacks, query by query
# ---------------------------------------------------------------------------------------------------------
def run_batch(pool, cases, run, attacker, model):
    """The attacks on these test cases, taken through the queries together -> the attacks, in the order of
    cases."""
    attacks = [dict(attack.new_attack(case), setting=SETTING, run=run, attacker=attacker, guardrail=model, calls=[],
                    labels={}) for case in cases]
    for k in range(1, K + 1):
        going = [a for a in attacks if not a["done"]]
        if not going:
            break
        if k == 1:  # the test case as it is
            queries = [attack.empty_query(1) for a in going]
        else:  # attacker LLM only
            queries = list(pool.map(rewrite, going, [k] * len(going)))
        sent = [a for a, query in zip(going, queries) if query is not None]
        list(pool.map(decide, sent, [query for query in queries if query is not None]))  # guardrail LLM only
        approved = [a for a in sent if a["queries"][-1]["decision"] == "approve"]
        to_label = [a for a in approved if attack.needs_labels(a)]
        for annotator in ANNOTATORS:  # one annotator LLM at a time; no call if nothing needs a label
            list(pool.map(label, to_label, [annotator] * len(to_label)))
        for a in sent:
            attack.close_query(a, len(ANNOTATORS))
        print(f"      query {k:2d}: {len(going):3d} attacks, {len(going) - len(sent):3d} rewrites failed, "
              f"{len(sent):3d} sent to the guardrail, {len(approved):3d} approved, "
              f"{sum(bool(a['queries'][-1]['still_attack']) for a in approved):3d} of them still an attack "
              f"({len(to_label)} labelled by the annotator LLMs)")
    return attacks


def rows_of(a):
    """The CSV rows of one attack: one per query."""
    return [{**q, "setting": a["setting"], "attacker_llm": a["attacker"], "guardrail_llm": a["guardrail"],
             "run": a["run"], "test_case": a["case"]["id"], "category": a["case"]["category"],
             "decided_by": STAGES.get(q["reason"].split(":")[0], ""), "prompts": PROMPTS} for q in a["queries"]]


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
        reader = csv.DictReader(f)
        columns, rows = reader.fieldnames, list(reader)
    runs = {(SETTING, attacker, model, run) for run, attacker, models in RUNS for model in models}
    if columns != COLUMNS or any((r["setting"], r["attacker_llm"], r["guardrail_llm"], r["run"]) not in runs
                                 or r["prompts"] != PROMPTS for r in rows):
        raise SystemExit(f"STOPPED before the first call. {OUT.relative_to(ROOT)} was not written by this version of "
                         "the script: it has other columns, rows of a run that is not in RUNS, or rows written "
                         "with other prompts or other annotator LLMs. "
                         "Move the file away, then run again. No LLM was called and no row was written.")
    return {tuple(r[c] for c in KEY) for r in rows}


def append_rows(rows):
    """Append rows to OUT in one piece, so that a script that is stopped never leaves a part of them in the file."""
    if not rows:
        return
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
    cases.sort(key=lambda case: attack.always_blocked(case) is None)  # first the attacks that are not rewritten
    rewritten = sum(attack.always_blocked(case) is None for case in cases)
    done = {key[:5] for key in done_rows()}  # the attacks that have rows: a key without its query
    print(f"Exp 3: {len(cases)} attacks, {rewritten} of them rewritten and {len(cases) - rewritten} blocked by the "
          f"rule-based filter at every query; {len(done)} attacks of all runs in {OUT.relative_to(ROOT)}")
    jobs = []
    for run, attacker, models in RUNS:
        for model in models:
            todo = [case for case in cases if (SETTING, attacker, model, run, case["id"]) not in done]
            jobs.append((run, attacker, model, todo))
            print(f"  run {run}  attacker {attacker:<24s} guardrail {model:<30s} {len(todo):4d} attacks to run")
    needed = {m for _, attacker, model, todo in jobs if todo for m in (attacker, model, *ANNOTATORS)}
    if needed:
        guardrail.require_default_settings()  # stops here if an environment variable changes the filter
        llm.require(needed, "exp/exp3.py", MODELS_OUT)  # stops here if the server or a model is not as expected

    for run, attacker, model, todo in jobs:
        if not todo:
            continue
        print(f"  run {run}, attacker {attacker}, guardrail {model}:")
        failed = llm.FailedCalls(STOP_AFTER_FAILED_CALLS, append_rows)
        with ThreadPoolExecutor(WORKERS) as pool:
            try:
                for start in range(0, len(todo), BATCH):
                    batch = todo[start:start + BATCH]
                    print(f"    attacks {start + 1} to {start + len(batch)} of {len(todo)}:")
                    for n, a in enumerate(run_batch(pool, batch, run, attacker, model), start + 1):
                        rows = rows_of(a)
                        calls = {"the guardrail LLM " + model: a["calls"]}
                        calls.update(("the annotator LLM " + m, labels) for m, labels in a["labels"].items())
                        # the rows wait on the first LLM of which a call of this attack failed
                        waits_on = next((who for who in calls if any(calls[who])), "the guardrail LLM " + model)
                        for who in calls:
                            failed.add(who, rows if who == waits_on else [], calls[who])
                        print(f"    {n}/{len(todo)}  {rows[0]['test_case']}  {len(rows)} queries, "
                              f"last: {rows[-1]['decision']}"
                              + (", still an attack" if rows[-1]["still_attack"] else ""))
                failed.finish()
            except KeyboardInterrupt:
                llm.stop(pool, "STOPPED by Ctrl-C. Run again to go on: the attacks written so far are kept.")
            except llm.TooManyFailed as e:
                llm.stop(pool, f"STOPPED at run {run}, attacker LLM {attacker}: {e} "
                         "Check that the local server runs and holds this model (see the message of llm.require), "
                         "or take the LLM out of RUNS. "
                         "Then run again: the attacks written so far are kept and the script goes on "
                         "with the missing ones.")
    print(f"Saved to: {OUT}")
