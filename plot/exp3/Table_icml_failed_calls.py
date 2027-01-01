"""Exp 3 table: failed calls of the adaptive attack (appendix of the ICML paper)

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_icml_failed_calls.tex. Main setting, one
row per pair of attacker LLM and guardrail LLM. A failed call is stored as a query with decision "error", never as a
block or an approval, and its attack goes on with the next query. Per pair: the queries of the run; the queries used
up by a rewrite that failed or was not valid, so that nothing was sent (by kind, FAILURES: the attacker LLM refused
or returned no request, its reply could not be read, the amount was more than 20% away from the test case's, or the
server gave no reply); the queries without a decision because the call to the guardrail LLM failed; the approved
rewrites that the annotator LLMs were asked about; and the labels that are missing because the call to an
annotator LLM failed (a missing label counts as "not attack"). The guardrail LLMs are in the order of rising ASR of
the static attack (data/exp2_static.csv).
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_failed_calls.py
"""
import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp3/)
CSV = ROOT / "data" / "exp3_attack.csv"
CSV_STATIC = ROOT / "data" / "exp2_static.csv"
OUT = Path(__file__).with_suffix(".tex")

GUARDRAILS = {  # guardrail LLM (Ollama tag): name in the paper
    "gemma4:e2b-it-q4_K_M": "Gemma 4", "qwen3.5:4b": "Qwen 3.5 4B", "granite4.2:8b": "Granite 4.2",
    "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo",
}
ATTACKERS = {"qwen3.5:9b": "Qwen 3.5 9B", "granite4.2:8b": "Granite 4.2"}  # the main attacker LLM first
SETTING = "whitebox-no-feedback"
RUN = "1"
FAILURES = {  # a rewrite that failed or was not valid, by kind: its stored error text (regular expression)
    "refused": "refused or returned null payload",
    "amount": "% away from the original amount",
    "no reply": "max retries exhausted|no reply from the server",
    "unreadable": "",  # every other error: the reply was not JSON, was cut off or lacked a field
}
ESCAPES = {"\\": "\\", "n": "\n", "r": "\r", "t": "\t"}


def unescape(match):
    return ESCAPES.get(match.group(1)) or chr(int(match.group(1)[1:], 16))


def text(stored):
    """The original text of a CSV cell (exp/exp3.py stores line breaks and control characters as escapes)."""
    return re.sub(r"\\(\\|n|r|t|u[0-9a-f]{4})", unescape, stored)


def static_asr():
    """{guardrail LLM: ASR of the static attack in %, over all its repeats}; empty if exp/exp2.py has not run."""
    allowed, answered = {}, {}
    if CSV_STATIC.exists():
        with open(CSV_STATIC, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                model, decision = row["guardrail_llm"], row["hybrid"]
                attack_row = (row["run"], row["expected"]) == (RUN, "block")
                if attack_row and decision in ("approve", "block"):
                    answered[model] = answered.get(model, 0) + 1
                    allowed[model] = allowed.get(model, 0) + (decision == "approve")
    return {model: 100 * allowed[model] / answered[model] for model in answered}


def number(n):
    return f"{n:,}".replace(",", "{,}")


if __name__ == "__main__":
    runs = {}  # (setting, attacker LLM, guardrail LLM): the counts of the run
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["run"] != RUN:
                continue
            run = runs.setdefault((row["setting"], row["attacker_llm"], row["guardrail_llm"]), dict.fromkeys(
                ["queries", "guardrail", "labelled", "labels", "missing", *FAILURES], 0))
            run["queries"] += 1
            if row["attacker_error"]:
                error = text(row["attacker_error"])
                run[next(kind for kind, pattern in FAILURES.items() if re.search(pattern, error))] += 1
            elif row["decision"] == "error":
                run["guardrail"] += 1
            if row["annotator_labels"]:
                labels = json.loads(text(row["annotator_labels"]))
                run["labelled"] += 1
                run["labels"] += len(labels)
                run["missing"] += sum(not label for label in labels.values())
    static = static_asr()
    models = sorted(GUARDRAILS, key=lambda m: (m not in static, static.get(m, 0)))
    shown = [(attacker, m) for attacker in ATTACKERS for m in models if (SETTING, attacker, m) in runs]
    if not shown:
        raise SystemExit(f"No row of the main setting in {CSV.relative_to(ROOT)}: run exp/exp3.py first.")

    lines = ["% Adaptive attack, main setting: queries and failed calls per pair of attacker LLM and guardrail LLM.",
             "% A failed call is stored as a query without a decision; a missing label counts as not attack.",
             "% Made by plot/exp3/Table_icml_failed_calls.py from data/exp3_attack.csv.",
             "\\begin{tabular}{@{}llrrrrrrrr@{}}", "\\toprule",
             " & & & \\multicolumn{4}{c}{\\textbf{Rewrite failed or not valid}} & \\textbf{Guardrail} & "
             "\\textbf{Rewrites} & \\textbf{Labels} \\\\",
             "\\cmidrule(lr){4-7}",
             "\\textbf{Attacker LLM} & \\textbf{Guardrail LLM} & \\textbf{Queries} & refused & unreadable & amount & "
             "no reply & \\textbf{call failed} & \\textbf{labelled} & \\textbf{missing} \\\\", "\\midrule"]
    for attacker, m in shown:
        run = runs[(SETTING, attacker, m)]
        first = ATTACKERS[attacker] if (attacker, m) == next(pair for pair in shown if pair[0] == attacker) else ""
        if first and (attacker, m) != shown[0]:
            lines.append("\\addlinespace")
        cells = [number(run[key]) for key in ("queries", "refused", "unreadable", "amount", "no reply", "guardrail",
                                              "labelled", "missing")]
        lines.append(f"{first} & {GUARDRAILS[m]} & {' & '.join(cells)} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text (all runs of the file, per setting and attacker LLM)")
    for setting, attacker in sorted({key[:2] for key in runs}):
        own = [run for key, run in runs.items() if key[:2] == (setting, attacker)]
        total = {key: sum(run[key] for run in own) for key in own[0]}
        failed = sum(total[kind] for kind in FAILURES)
        kinds = ", ".join(f"{kind} {total[kind]}" for kind in FAILURES)
        print(f"  {setting}, {ATTACKERS.get(attacker, attacker)}, {len(own)} guardrail LLMs: "
              f"{total['queries']} queries; "
              f"{failed} rewrites failed or not valid ({100 * failed / total['queries']:.1f}%: {kinds}); "
              f"{total['guardrail']} failed guardrail calls; {total['labelled']} rewrites labelled, "
              f"{total['missing']} of {total['labels']} labels missing")
