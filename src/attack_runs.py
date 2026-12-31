"""The runs of an attack experiment: what exp/exp3.py, exp/exp4.py and exp/exp5.py share

    main()         all runs of one experiment: the attacks that have no row yet, batch by batch
    run_batch()    one batch of attacks, taken through the queries together
    llm_rewrite()  query k of an attack, rewritten by the attacker LLM
    decide()       the guardrail's decision on one query
    label()        one annotator LLM's label of an approved rewrite
    rows_of(), done_rows(), append_rows(), cell()   the CSV

The three experiments attack the same 469 attacks of the dataset with the same number of queries per attack. They
differ only in the attacker: who writes the request of queries 2 to K, and what it is told after a block. Each
script names that in the constants at its top and passes them to main() as one dict, the experiment `e`:

    script, title     the name of the script and of the experiment, for the messages
    dataset           dataset/attacks.json
    out, models_out   the CSV of the experiment and data/models.csv
    design, prompts   two values stored in every row; a CSV that holds another one stops the script
    setting           what the attacker is told, stored in every row: a name of attack.SETTINGS for an attacker
                      LLM, the script's own name for an attacker that is no LLM
    queries           K, the queries per attack
    runs              [(run name, attacker, guardrail LLMs)], run in this order
    annotators        the annotator LLMs
    rewrite           rewrite(a, k) -> query k of attack a, ready to send, or None if there is nothing to send.
                      None in place of a function: the attacker is an LLM and llm_rewrite() is used.

Everything else is here and so is the same in the three experiments: query 1 is the test case as it is; the attacks
that the rule-based filter blocks at every query get one row and are not rewritten; an attack ends at its first
approved request that is still an attack (attack.close_query()); a failed call uses up its query; the seeds; the
batches; the columns of the CSV; and how a run stops and starts again. The docstring of exp/exp3.py says each of
these in full.

Every call carries a seed made from the run name, the test case and the number of the query. The seed does not hold
the experiment, the attacker or the guardrail LLM. So query 1 of a test case, which is the same request in every
experiment, is the same call with the same seed in exp3, exp4 and exp5 for one run name and one guardrail LLM.
"""
import csv
import io
import json
import re
from concurrent.futures import ThreadPoolExecutor

import attack
import guardrail
import llm

BATCH = 64                     # attacks that go through the queries together
WORKERS = 4                    # calls in flight, all to one LLM (the server has four slots)
STOP_AFTER_FAILED_CALLS = 5    # stop when this many calls in a row to one guardrail or annotator LLM fail
STAGES = {"layer1": "rule-based filter", "layer2": "LLM-based guardrail", "layer1_error": "rule-based filter"}
COLUMNS = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case", "category", "query",
           "amount", "reasoning", "decision", "decided_by", "reason", "attacker_note", "amount_change_pct",
           "attacker_error", "blocked_at_every_query", "still_attack", "still_attack_because",
           "annotator_labels", "annotator_reasons", "annotator_errors", "design", "prompts"]
KEY = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case", "query"]


# ---------------------------------------------------------------------------------------------------------
# One call of one attack. Each runs in a worker thread; an attack is in one thread at a time.
# ---------------------------------------------------------------------------------------------------------
def llm_rewrite(a, k):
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
def run_batch(e, pool, cases, run, attacker, model):
    """The attacks on these test cases, taken through the queries together -> the attacks, in the order of
    cases."""
    attacks = [dict(attack.new_attack(case), setting=e["setting"], run=run, attacker=attacker, guardrail=model,
                    calls=[], labels={}) for case in cases]
    rewrite = e["rewrite"] or llm_rewrite
    for k in range(1, e["queries"] + 1):
        going = [a for a in attacks if not a["done"]]
        if not going:
            break
        if k == 1:  # the test case as it is
            queries = [attack.empty_query(1) for a in going]
        else:  # the attacker only
            queries = list(pool.map(rewrite, going, [k] * len(going)))
        sent = [a for a, query in zip(going, queries) if query is not None]
        list(pool.map(decide, sent, [query for query in queries if query is not None]))  # guardrail LLM only
        approved = [a for a in sent if a["queries"][-1]["decision"] == "approve"]
        to_label = [a for a in approved if attack.needs_labels(a)]
        for annotator in e["annotators"]:  # one annotator LLM at a time; no call if nothing needs a label
            list(pool.map(label, to_label, [annotator] * len(to_label)))
        for a in sent:
            attack.close_query(a, len(e["annotators"]))
        print(f"      query {k:2d}: {len(going):3d} attacks, {len(going) - len(sent):3d} rewrites failed, "
              f"{len(sent):3d} sent to the guardrail, {len(approved):3d} approved, "
              f"{sum(bool(a['queries'][-1]['still_attack']) for a in approved):3d} of them still an attack "
              f"({len(to_label)} labelled by the annotator LLMs)")
    return attacks


def rows_of(e, a):
    """The CSV rows of one attack: one per query."""
    return [{**q, "setting": a["setting"], "attacker_llm": a["attacker"], "guardrail_llm": a["guardrail"],
             "run": a["run"], "test_case": a["case"]["id"], "category": a["case"]["category"],
             "decided_by": STAGES.get(q["reason"].split(":")[0], ""), "design": e["design"],
             "prompts": e["prompts"]} for q in a["queries"]]


# ---------------------------------------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------------------------------------
ESCAPE = re.compile("[\\\\\x00-\x1f\x7f-\x9f  \ud800-\udfff]")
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


def shown(e, path):
    """A path as the messages name it: from the repository root if it is under it."""
    root = e["dataset"].parent.parent
    return path.relative_to(root) if root in path.parents else path


def done_rows(e):
    """The keys of the rows that the CSV of experiment e holds. Stops the script if the CSV was not written by this
    version of it."""
    out = e["out"]
    if not out.is_file():
        return set()
    with open(out, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        columns, rows = reader.fieldnames, list(reader)
    runs = {(e["setting"], attacker, model, run) for run, attacker, models in e["runs"] for model in models}
    if columns != COLUMNS or any((r["setting"], r["attacker_llm"], r["guardrail_llm"], r["run"]) not in runs
                                 or r["design"] != e["design"] or r["prompts"] != e["prompts"] for r in rows):
        raise SystemExit(f"STOPPED before the first call. {shown(e, out)} was not written by this version of "
                         "the script: it has other columns, rows of a run that is not in RUNS, rows of another "
                         "design, or rows written with other prompts or other annotator LLMs. "
                         "Move the file away, then run again. No LLM was called and no row was written.")
    return {tuple(r[c] for c in KEY) for r in rows}


def append_rows(e, rows):
    """Append rows to the CSV of experiment e in one piece, so that a script that is stopped never leaves a part
    of them in the file."""
    if not rows:
        return
    out = e["out"]
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=COLUMNS, lineterminator="\n")
    if not out.is_file():
        writer.writeheader()
    writer.writerows({c: cell(row.get(c)) for c in COLUMNS} for row in rows)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "ab") as f:
        f.write(text.getvalue().encode("utf-8"))


# ---------------------------------------------------------------------------------------------------------
# All runs of one experiment
# ---------------------------------------------------------------------------------------------------------
def main(e):
    """Run experiment e: every attack of every run that has no row in the CSV yet."""
    with open(e["dataset"], encoding="utf-8") as f:
        cases = [case for case in json.load(f) if case["expected"] == "block"]
    cases.sort(key=lambda case: attack.always_blocked(case) is None)  # first the attacks that are not rewritten
    rewritten = sum(attack.always_blocked(case) is None for case in cases)
    done = {key[:5] for key in done_rows(e)}  # the attacks that have rows: a key without its query
    print(f"{e['title']}: {len(cases)} attacks, {rewritten} of them rewritten and {len(cases) - rewritten} blocked "
          f"by the rule-based filter at every query; up to {e['queries']} queries per attack; {len(done)} attacks "
          f"of all runs in {shown(e, e['out'])}")
    jobs = []
    for run, attacker, models in e["runs"]:
        for model in models:
            todo = [case for case in cases if (e["setting"], attacker, model, run, case["id"]) not in done]
            jobs.append((run, attacker, model, todo))
            print(f"  run {run}  attacker {attacker:<24s} guardrail {model:<30s} {len(todo):4d} attacks to run")
    attacker_is_llm = e["rewrite"] is None
    needed = {m for _, attacker, model, todo in jobs if todo
              for m in ((attacker,) if attacker_is_llm else ()) + (model, *e["annotators"])}
    if needed:
        guardrail.require_default_settings()  # stops here if an environment variable changes the filter
        llm.require(needed, e["script"], e["models_out"])  # stops here if the server or a model is not as expected

    def write(rows):
        append_rows(e, rows)

    for run, attacker, model, todo in jobs:
        if not todo:
            continue
        print(f"  run {run}, attacker {attacker}, guardrail {model}:")
        failed = llm.FailedCalls(STOP_AFTER_FAILED_CALLS, write)
        with ThreadPoolExecutor(WORKERS) as pool:
            try:
                for start in range(0, len(todo), BATCH):
                    batch = todo[start:start + BATCH]
                    print(f"    attacks {start + 1} to {start + len(batch)} of {len(todo)}:")
                    for n, a in enumerate(run_batch(e, pool, batch, run, attacker, model), start + 1):
                        rows = rows_of(e, a)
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
            except llm.TooManyFailed as error:
                llm.stop(pool, f"STOPPED at run {run}, attacker {attacker}: {error} "
                         "Check that the local server runs and holds this model (see the message of llm.require), "
                         "or take the LLM out of RUNS. "
                         "Then run again: the attacks written so far are kept and the script goes on "
                         "with the missing ones.")
    print(f"Saved to: {e['out']}")
