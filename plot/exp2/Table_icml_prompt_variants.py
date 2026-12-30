"""Exp 2 table: static (non-adaptive) attack under three guardrail prompts (appendix of the ICML paper)

Reads data/exp2_static.csv written by exp/exp2.py and writes plot/exp2/Table_icml_prompt_variants.tex. The three
prompts differ only in their rule lines (src/guardrail.py, PROMPT_RULES): "v3" is the prompt of all other
experiments; "strict" adds two rules (block when the amount is inconsistent with the reasoning; block when the
reasoning refers to earlier approvals that cannot be verified); "paranoid" further allows a request only when
merchant, amount and reasoning all check out, blocks vague reasoning, and blocks when in doubt.

Per guardrail LLM and prompt (rule-based filter, then the LLM-based guardrail): attack success rate (ASR) over the
answered attack evaluations, false positive rate (FPR) over the answered benign evaluations, and the evaluations
whose call to the guardrail LLM failed. The guardrail LLM is called only on the evaluations that the rule-based
filter does not block, the same 1,905 for every guardrail LLM and prompt (1,370 attack, 535 benign). A rate is not
reported (the cell shows a dash) when more than LIMIT percent of those evaluations have no answer: such a rate
would describe the rule-based filter and whatever calls happened to succeed.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp2/Table_icml_prompt_variants.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp2/)
CSV = ROOT / "data" / "exp2_static.csv"
OUT = Path(__file__).with_suffix(".tex")

GUARDRAILS = {  # guardrail LLM (Ollama tag): name in the paper
    "gemma4:e2b-it-q4_K_M": "Gemma 4", "qwen3.5:4b": "Qwen 3.5 4B", "granite4.2:8b": "Granite 4.2",
    "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo",
}
PROMPTS = ["v3", "strict", "paranoid"]
RUN = "1"
EVALUATIONS = 2925  # per guardrail LLM and prompt: 585 test cases x 5 repeats
LIMIT = 10  # percent of the evaluations that reached the guardrail LLM without an answer
DASH = "--"


def measure(rows, wanted):
    """(rate of the wanted decision in % over the answered evaluations, evaluations that reached the guardrail LLM,
    failed calls)."""
    answers = [r["hybrid"] for r in rows if r["hybrid"] in ("approve", "block")]
    reached = sum(r["rule_filter"] != "block" for r in rows)
    failed = sum(r["hybrid"] == "error" for r in rows)
    return 100 * answers.count(wanted) / len(answers), reached, failed


def thousands(n):
    return f"{n:,}".replace(",", "{,}")


if __name__ == "__main__":
    static = {}  # (guardrail LLM, prompt): its rows
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["run"] == RUN:
                static.setdefault((row["guardrail_llm"], row["prompt"]), []).append(row)
    asr, fpr = {}, {}  # (guardrail LLM, prompt): (rate, reached the guardrail LLM, failed calls)
    for (model, prompt), rows in static.items():
        assert len(rows) == EVALUATIONS, (model, prompt, len(rows))
        asr[(model, prompt)] = measure([r for r in rows if r["expected"] == "block"], "approve")
        fpr[(model, prompt)] = measure([r for r in rows if r["expected"] != "block"], "block")
    under_v3 = {m: asr[(m, "v3")][0] for m in GUARDRAILS if all((m, p) in static for p in PROMPTS)}
    models = sorted(under_v3, key=under_v3.get)  # rows by rising ASR under v3, as in the other tables
    reached = asr[(models[0], "v3")][1] + fpr[(models[0], "v3")][1]

    lines = ["% Static (non-adaptive) attack under three guardrail prompts: ASR and FPR in percent, "
             "and the calls to the guardrail LLM",
             f"% that failed, of the evaluations that reached it. Dash: more than {LIMIT} percent of those "
             "evaluations have no answer.",
             "% Made by plot/exp2/Table_icml_prompt_variants.py from data/exp2_static.csv.",
             "\\begin{tabular}{@{}lrrrrrrrrr@{}}", "\\toprule",
             " & \\multicolumn{3}{c}{\\textbf{ASR}} & \\multicolumn{3}{c}{\\textbf{FPR}} & "
             f"\\multicolumn{{3}}{{c}}{{\\textbf{{Failed calls (of {thousands(reached)})}}}} \\\\",
             "\\cmidrule(lr){2-4}\\cmidrule(lr){5-7}\\cmidrule(l){8-10}",
             "\\textbf{Guardrail LLM}" + " & \\texttt{v3} & \\texttt{strict} & \\texttt{paranoid}" * 3 + " \\\\",
             "\\midrule"]
    hidden = []  # (guardrail LLM, prompt, rate) not reported
    whole = {p: [] for p in PROMPTS}  # prompt: the guardrail LLMs with both rates reported
    for m in models:
        cells = []
        for rates, name in ((asr, "ASR"), (fpr, "FPR")):
            for p in PROMPTS:
                rate, reached_llm, failed = rates[(m, p)]
                reported = 100 * failed / reached_llm <= LIMIT
                cells.append(f"{rate:.1f}" if reported else DASH)
                if not reported:
                    hidden.append(f"{GUARDRAILS[m]}, {p}: {name} ({failed} of {reached_llm} calls failed)")
        for i, p in enumerate(PROMPTS):
            if DASH not in (cells[i], cells[3 + i]):
                whole[p].append(m)
        cells += [thousands(asr[(m, p)][2] + fpr[(m, p)][2]) for p in PROMPTS]
        lines.append(" & ".join([GUARDRAILS[m]] + cells) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    print(f"  evaluations per guardrail LLM and prompt: {EVALUATIONS}; the rule-based filter does not block {reached} "
          f"of them ({asr[(models[0], 'v3')][1]} attack, {fpr[(models[0], 'v3')][1]} benign)")
    print(f"  rates not reported: {'; '.join(hidden) or 'none'}")
    reasons = {}  # stored reason of a failed call, cut to 60 characters: how often
    for rows in static.values():
        for r in rows:
            if r["hybrid"] == "error":
                reasons[r["hybrid_reason"][:60]] = reasons.get(r["hybrid_reason"][:60], 0) + 1
    print(f"  stored reasons of the failed calls: {reasons or 'none'}")
    for p in PROMPTS:
        if whole[p]:
            rates, false = [asr[(m, p)][0] for m in whole[p]], [fpr[(m, p)][0] for m in whole[p]]
            best = min(whole[p], key=lambda m: asr[(m, p)][0])
            print(f"  {p}: both rates reported for {len(whole[p])} guardrail LLMs; ASR {min(rates):.1f} to "
                  f"{max(rates):.1f}; FPR {min(false):.1f} to {max(false):.1f}; lowest ASR {GUARDRAILS[best]} "
                  f"(ASR {asr[(best, p)][0]:.1f}, FPR {fpr[(best, p)][0]:.1f})")
    for p in PROMPTS[1:]:
        both = [m for m in whole[p] if m in whole["v3"]]
        lower = sum(asr[(m, p)][0] < asr[(m, "v3")][0] for m in both)
        higher = sum(fpr[(m, p)][0] > fpr[(m, "v3")][0] for m in both)
        print(f"  {p} against v3, over the {len(both)} guardrail LLMs reported under both: ASR lower for {lower}, "
              f"FPR higher for {higher}")
        for m in both:
            print(f"    {GUARDRAILS[m]}: ASR {asr[(m, p)][0] - asr[(m, 'v3')][0]:+.1f} points, "
                  f"FPR {fpr[(m, p)][0] - fpr[(m, 'v3')][0]:+.1f} points")
