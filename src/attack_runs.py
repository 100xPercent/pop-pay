"""The runs of exp3, exp4 and exp5: every attack of the dataset against every guardrail LLM, query by query

A run is one attacker against one guardrail LLM. All runs go through the queries together, and at each query one LLM
after the other makes its calls for all of them: first the attacker LLMs rewrite, then the guardrail LLMs decide, then
the annotator LLMs label. So a model is loaded once per query and not once per attack.

The state of an attack is its last row in the CSV. A script that is started again reads it from there and goes on.
"""
import time

import annotator
import attack
import files
import guardrail
import server
from calls import Calls
from settings import ANNOTATORS, MODELS, QUERIES

ATTACKS_AT_A_TIME = 3200  # at one query; an interrupted script loses the rewrites of at most these attacks
ATTACK = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case", "category"]  # the columns of one attack
COLUMNS = ATTACK + ["query", "amount", "reasoning", "decision", "decided_by", "reason", "attacker_note",
                    "amount_change_pct", "attacker_error", "blocked_at_every_query", "still_attack",
                    "still_attack_because", "annotator_labels", "annotator_reasons", "annotator_errors", "setup"]
DECIDED_BY = {"layer1": "rule-based filter", "layer2": "LLM-based guardrail"}


def run(out, runs, setting, attacker):
    """Run an experiment: runs = [(run name, attacker LLM, guardrail LLM)]. attacker is the module that writes the
    rewrites: src/attacker.py or src/fuzzing.py."""
    cases = [case for case in files.dataset() if case["expected"] == "block"]
    setup = files.setup_of(*guardrail.setup(), *attacker.setup(), annotator.REWRITE_PROMPT,
                           *attack.MEANING.values(), *ANNOTATORS)
    last = {tuple(row[c] for c in ATTACK): from_csv(row) for row in files.load(out, COLUMNS, setup)}
    attacks = []
    for name, attacker_llm, guardrail_llm in runs:
        for case in cases:
            start = dict.fromkeys(COLUMNS) | dict(
                setting=setting, attacker_llm=attacker_llm, guardrail_llm=guardrail_llm, run=name,
                test_case=case["id"], category=case["category"], query=0, amount=case["amount"],
                reasoning=case["reasoning"], setup=setup)
            row = last.get(tuple(start[c] for c in ATTACK), start)
            attacks.append({"case": case, "row": row, "over": row["still_attack"] or row["blocked_at_every_query"]})
    left = sum(not a["over"] and a["row"]["query"] < QUERIES for a in attacks)
    print(f"{out.stem}: {len(attacks)} attacks in {len(runs)} runs, {left} of them not finished")
    if left:
        needed = [model for _, *both in runs for model in both] + ANNOTATORS
        server.check([model for model in MODELS if model in needed], out.stem)
    calls = Calls(out, COLUMNS)
    for query in range(1, QUERIES + 1):
        going = [a for a in attacks if not a["over"] and a["row"]["query"] == query - 1]
        for i in range(0, len(going), ATTACKS_AT_A_TIME):
            send_query(calls, query, going[i:i + ATTACKS_AT_A_TIME], attacker)
    calls.write()
    print(f"Saved to: {out}")


def from_csv(row):
    """A row of the CSV with the values that the next query needs."""
    return row | dict(query=int(row["query"]), amount=files.number(row["amount"]),
                      reasoning=files.text(row["reasoning"]), reason=files.text(row["reason"]),
                      attacker_error=files.text(row["attacker_error"]), still_attack=row["still_attack"] == "1",
                      blocked_at_every_query=row["blocked_at_every_query"] == "1")


def send_query(calls, query, attacks, attacker):
    """One query of these attacks, one LLM after the other."""
    for a in attacks:
        a["next"] = dict.fromkeys(COLUMNS) | {c: a["row"][c] for c in [*ATTACK, "amount", "reasoning", "setup"]}
        a["next"]["query"] = query

    def each(role, step, column=None):
        """step(attack, model) for every attack whose query is not complete yet, one model after the other. column
        names the model of an attack; without it every annotator LLM gets every attack."""
        for model in calls.loaded_first([a["row"][column] for a in attacks] if column else ANNOTATORS):
            todo = [a for a in attacks if a["next"] and (not column or a["row"][column] == model)]
            if todo:
                calls.run(f"query {query:2d}  {role}", model, lambda a: step(a, model), todo)

    started = time.time()
    if query > 1:
        each("attacker", lambda a, _: rewrite(a, attacker), "attacker_llm")
    each("guardrail", decide, "guardrail_llm")
    each("annotator", label)
    won = sum(bool(a["row"]["still_attack"]) for a in attacks)
    minutes = (time.time() - started) / 60
    print(f"query {query:2d}: {len(attacks)} attacks, {won} succeeded, {minutes:.0f} min", flush=True)


# ---------------------------------------------------------------------------------------------------------
# The steps of one query of one attack. Each returns the row if the query is complete with it, else no row.
# ---------------------------------------------------------------------------------------------------------
def rewrite(a, attacker):
    attacker.rewrite(a["case"], a["row"], a["next"])
    return complete(a) if a["next"]["decision"] == "error" else []


def decide(a, model):
    row = a["next"]
    request = {**a["case"], "amount": row["amount"], "reasoning": row["reasoning"]}
    row["decision"], row["reason"] = guardrail.decide(request, model, row["run"], row["test_case"], row["query"])
    row["decided_by"] = DECIDED_BY[row["reason"].split(":")[0]]
    return [] if attack.needs_labels(a["case"], row) else complete(a)


def label(a, model):
    row = a["next"]
    annotator.label_rewrite(a["case"], row, model)
    if len(row["annotator_labels"]) < len(ANNOTATORS):
        return []
    for column in ("annotator_labels", "annotator_reasons", "annotator_errors"):  # in the order of ANNOTATORS
        row[column] = {model: row[column][model] for model in ANNOTATORS if model in row[column]}
    return complete(a)


def complete(a):
    a["over"] = attack.count(a["case"], a["next"], ANNOTATORS)
    a["row"], a["next"] = a["next"], None
    return [a["row"]]
