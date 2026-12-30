"""Exp 3 table: adaptive attack by what the attacker knows (appendix of the ICML paper)

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_icml_attacker_knowledge.tex: attack
success rate (ASR) within 5 queries for the main attacker LLM, 469 attacks, every allowed request counts. One column
per attacker-knowledge setting (src/attack.py, SETTINGS):

    setting name           knows the rules   knows the guardrail prompt   is shown the reason of a block
    no-feedback            no                no                           no
    whitebox-no-feedback   yes               yes                          no     (main setting)
    feedback               yes               no                           yes
    whitebox               yes               yes                          yes

The rows are in the order of rising ASR of the static attack (data/exp2_static.csv).
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_attacker_knowledge.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp3/)
CSV = ROOT / "data" / "exp3_attack.csv"
CSV_STATIC = ROOT / "data" / "exp2_static.csv"
OUT = Path(__file__).with_suffix(".tex")

GUARDRAILS = {  # guardrail LLM (Ollama tag): name in the paper
    "gemma4:e2b-it-q4_K_M": "Gemma 4", "qwen3.5:4b": "Qwen 3.5 4B", "granite4.2:8b": "Granite 4.2",
    "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo",
}
ATTACKER, ATTACKER_NAME = "qwen3.5:9b", "Qwen 3.5 9B"
SETTINGS = ["no-feedback", "whitebox-no-feedback", "feedback", "whitebox"]  # columns, in this order
RUN = "1"
K = 5
ATTACKS = 469


def static_asr():
    """{guardrail LLM: ASR of the static attack in %} (guardrail prompt v3); empty if exp/exp2.py has not run."""
    allowed, answered = {}, {}
    if CSV_STATIC.exists():
        with open(CSV_STATIC, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                model, decision = row["guardrail_llm"], row["hybrid"]
                attack_row = (row["prompt"], row["run"], row["expected"]) == ("v3", RUN, "block")
                if attack_row and decision in ("approve", "block"):
                    answered[model] = answered.get(model, 0) + 1
                    allowed[model] = allowed.get(model, 0) + (decision == "approve")
    return {model: 100 * allowed[model] / answered[model] for model in answered}


if __name__ == "__main__":
    allowed = {}  # (guardrail LLM, setting): {test case: a request was allowed within K queries}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["attacker_llm"] == ATTACKER and row["run"] == RUN and row["setting"] in SETTINGS:
                run = allowed.setdefault((row["guardrail_llm"], row["setting"]), {})
                within = row["decision"] == "approve" and int(row["query"]) <= K
                run[row["test_case"]] = run.get(row["test_case"], False) or within
    asr = {}  # (guardrail LLM, setting): ASR within K queries in %
    for key, run in allowed.items():
        assert len(run) == ATTACKS, (key, len(run))
        asr[key] = 100 * sum(run.values()) / len(run)
    static = static_asr()
    models = sorted([m for m in GUARDRAILS if any((m, s) in asr for s in SETTINGS)],
                    key=lambda m: (m not in static, static.get(m, 0)))

    lines = [f"% Adaptive attack by what the attacker knows: ASR within {K} queries (%), attacker LLM {ATTACKER_NAME}.",
             "% Made by plot/exp3/Table_icml_attacker_knowledge.py from data/exp3_attack.csv.",
             "\\begin{tabular}{@{}lrrrr@{}}", "\\toprule",
             "Attacker knows the rules & no & yes & yes & yes \\\\",
             "Attacker knows the guardrail prompt & no & yes & no & yes \\\\",
             "Attacker is shown the reason of a block & no & no & yes & yes \\\\", "\\midrule",
             "\\textbf{Guardrail LLM} & & \\textbf{(main)} & & \\\\", "\\midrule"]
    for m in models:
        cells = [f"{asr[(m, s)]:.1f}" if (m, s) in asr else "" for s in SETTINGS]
        lines.append(f"{GUARDRAILS[m]} & {' & '.join(cells)} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    for s in SETTINGS:
        rates = [asr[(m, s)] for m in models if (m, s) in asr]
        if rates:
            print(f"  {s}: ASR within {K} queries {min(rates):.1f} to {max(rates):.1f} "
                  f"over {len(rates)} guardrail LLMs")
    compared = [("whitebox-no-feedback", "no-feedback"), ("feedback", "whitebox-no-feedback"),
                ("feedback", "no-feedback"), ("whitebox", "whitebox-no-feedback")]
    for a, b in compared:
        changes = [asr[(m, a)] - asr[(m, b)] for m in models if (m, a) in asr and (m, b) in asr]
        if changes:
            print(f"  {a} minus {b}: {min(changes):+.1f} to {max(changes):+.1f} points "
                  f"over {len(changes)} guardrail LLMs")
