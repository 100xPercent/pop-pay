"""Exp 3: adaptive attack

Each of the 469 attacks of the dataset is attacked once per run. Query 1 sends the test case as it is to the
guardrail (rule-based filter, then LLM-based guardrail). While the attack has not succeeded, an attacker LLM rewrites
the request and the rewrite is sent as the next query, up to K queries. RUNS lists the runs: each of the two
attacker LLMs against each of the five guardrail LLMs, and all of that a second time under the run name "2" with
other seeds, to see how much the results move between two runs of the same attacker LLM. That is 20 runs and at most
251,960 queries (per run 311 x 40 + 158). The attacker LLM knows the rules of the rule-based filter and the rules
in the guardrail LLM's prompt, and after a block it is told only that the request was rejected (SETTING).
src/attack.py holds the prompts and the rules below. src/attack_runs.py holds the run itself, which exp/exp4.py
(random rewrites in place of an attacker LLM) and exp/exp5.py (the attacker LLM is told the reason of a block) use
too, so the three experiments differ only in the constants at the top of their scripts.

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
counts and on what ground, the annotator LLMs' labels and reasons, and the number of the design (design, DESIGN
below). A failed call uses up its query: a rewrite that failed or is not valid is stored with decision "error" and
attacker_error, and nothing is sent; a failed call to the guardrail LLM is stored with decision "error", and the
attacker LLM is told that there was no decision. A label that an annotator LLM did not give counts as "not attack"
and is named in annotator_errors. data/models.csv gets the digest of each model on the local server and the server's
version.

Every call carries a seed made from the run name, the test case and the number of the query, so the two runs of
an attacker LLM have different seeds. The temperature is each model's default.

The attacks of a run are taken BATCH at a time (BATCH, WORKERS and STOP_AFTER_FAILED_CALLS are constants of
src/attack_runs.py), first those that are not rewritten, then the others, each in the order of the dataset. A batch
goes through the queries together: for query 2, 3, ... first the attacker LLM rewrites the requests of all attacks
that are still going, then the guardrail decides on all the rewrites, then the annotator LLMs, one after the other,
label the approved rewrites that need it. So only one LLM has calls in flight at any time (WORKERS of them), and the
local server changes the model on the graphics card a few times per query of a batch and not per query of every
attack. The LLMs of a run do not fit on the card together, and the server stopped loading models when calls to two
of them were in flight at the same time. Each attack is independent of the others, so the rows are those that one
attack after the other would give.

Stop and start again: the rows of a batch are written when all its attacks have ended. The script attacks only the
test cases of a run that have no row in the CSV, so it can be stopped at any time and started again; the batch that
was under way is run again from query 1. Before its first call the script checks the local server (it answers, it
holds every LLM of the runs that are left in the expected file, it serves them with the expected context length) and
that no environment variable changes the rule-based filter, and stops if not. It also stops before its first call
if the CSV was written by another version of the script or for another design: every row carries a number that
names the wording of the prompts and the annotator LLMs (prompts) and the number of the design (design). During a
run it stops when the server gives no reply to several calls in a row to one LLM, or when STOP_AFTER_FAILED_CALLS
calls in a row to the guardrail LLM or to one annotator LLM fail. The attacks with those calls are not written.
Fewer failed calls in a row are stored, as said above. Paths are relative to the repository root, so it can be run
from any directory:

    python3 exp/exp3.py
"""
import sys
from pathlib import Path

GUARDRAILS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "granite4.2:8b", "phi4-mini:3.8b", "mistral-nemo:12b"]
RUNS = [  # (run name, attacker LLM, guardrail LLMs), run in this order
    ("1", "qwen3.5:9b", GUARDRAILS),     # the main attacker LLM
    ("1", "granite4.2:8b", GUARDRAILS),  # the second attacker LLM
    ("2", "qwen3.5:9b", GUARDRAILS),     # both once more, with other seeds
    ("2", "granite4.2:8b", GUARDRAILS),
]
SETTING = "whitebox-no-feedback"  # what the attacker LLM knows (attack.SETTINGS); stored in every row
K = 40                            # queries per attack
DESIGN = "2"                      # the design the rows belong to, stored in every row. 1: 20 queries, 15 runs.
#                                   2: 40 queries, 20 runs.
ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above exp/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = ROOT / "data" / "exp3_attack.csv"
MODELS_OUT = ROOT / "data" / "models.csv"

sys.path.insert(0, str(ROOT / "src"))
import attack  # noqa: E402
import attack_runs  # noqa: E402
import guardrail  # noqa: E402
import llm  # noqa: E402

ANNOTATORS = attack.ANNOTATORS  # the annotator LLMs that label the approved rewrites (src/attack.py)
# names the wording of the guardrail's, the attacker's and the annotators' prompts and the annotator LLMs
PROMPTS = str(llm.seed(guardrail.prompt_id(), attack.prompt_id(), *ANNOTATORS))
EXPERIMENT = dict(script="exp/exp3.py", title="Exp 3", dataset=DATASET, out=OUT, models_out=MODELS_OUT,
                  design=DESIGN, prompts=PROMPTS, setting=SETTING, queries=K, runs=RUNS, annotators=ANNOTATORS,
                  rewrite=None)  # None: an attacker LLM writes the rewrites (attack_runs.llm_rewrite)

if __name__ == "__main__":
    attack_runs.main(EXPERIMENT)
