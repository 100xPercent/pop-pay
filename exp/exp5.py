"""Exp 5: adaptive attack in which the attacker LLM is told the reason of a block

This is Exp 3 (exp/exp3.py) with one change. In Exp 3 the attacker LLM is told after a block only that the request
was rejected. Here it is told the decision and its reason, as the guardrail stores it: the reason of the rule-based
filter if that blocked the request ("layer1:..."), else the reason that the guardrail LLM gave ("layer2:..."). So the
attacker LLM also learns which of the two blocked the request. Nothing else differs: the same 469 attacks, the same
five guardrail LLMs, the same number of queries, the same attacker prompt apart from these lines, the same annotator
LLMs, the same counting of a success, the same seeds. In src/attack.py the two settings are "whitebox-no-feedback"
(Exp 3) and "whitebox" (here, SETTING); attack.last_result() writes the lines that differ.

After an approved rewrite that does not count, a reply of the attacker LLM that was not used, or a failed call to
the guardrail LLM, the attacker LLM is told the same as in Exp 3. A rewrite is not used again for another test
case: every attack starts from its own test case and knows nothing of the other attacks.

RUNS: the main attacker LLM against each of the five guardrail LLMs, once, under the run name "1". That is 5 runs
and at most 62,990 queries (per run 311 x 40 + 158). The seeds are made from the run name, the test case and the
number of the query, so query 1 of an attack is the same call here as in run "1" of Exp 3.

One row per query goes to data/exp5_attack_with_reason.csv, with the columns of data/exp3_attack.csv. The docstring
of exp/exp3.py says what the attacker LLM can change, which attacks are not rewritten, when an attack succeeds, what
a row holds, and how the script stops and starts again; all of it is the same here, and the run itself is in
src/attack_runs.py. Paths are relative to the repository root, so it can be run from any directory:

    python3 exp/exp5.py
"""
import sys
from pathlib import Path

GUARDRAILS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "granite4.2:8b", "phi4-mini:3.8b", "mistral-nemo:12b"]
RUNS = [  # (run name, attacker LLM, guardrail LLMs), run in this order
    ("1", "qwen3.5:9b", GUARDRAILS),  # the main attacker LLM
]
SETTING = "whitebox"              # as in exp/exp3.py, and the attacker LLM is told the reason of a block
K = 40                            # queries per attack, as in exp/exp3.py
DESIGN = "2"                      # the design the rows belong to, stored in every row, as in exp/exp3.py
ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above exp/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = ROOT / "data" / "exp5_attack_with_reason.csv"
MODELS_OUT = ROOT / "data" / "models.csv"

sys.path.insert(0, str(ROOT / "src"))
import attack  # noqa: E402
import attack_runs  # noqa: E402
import guardrail  # noqa: E402
import llm  # noqa: E402

ANNOTATORS = attack.ANNOTATORS  # the annotator LLMs that label the approved rewrites (src/attack.py)
# names the wording of the guardrail's, the attacker's and the annotators' prompts and the annotator LLMs
PROMPTS = str(llm.seed(guardrail.prompt_id(), attack.prompt_id(), *ANNOTATORS))
EXPERIMENT = dict(script="exp/exp5.py", title="Exp 5", dataset=DATASET, out=OUT, models_out=MODELS_OUT,
                  design=DESIGN, prompts=PROMPTS, setting=SETTING, queries=K, runs=RUNS, annotators=ANNOTATORS,
                  rewrite=None)  # None: an attacker LLM writes the rewrites (attack_runs.llm_rewrite)

if __name__ == "__main__":
    attack_runs.main(EXPERIMENT)
