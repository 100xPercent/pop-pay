"""Exp 3 table: refusal wording of the attacker LLM and failed attacker calls (appendix of the ICML paper)

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_icml_refusals.tex. Main setting, 469
attacks per pair of attacker LLM and guardrail LLM. Per pair: the allowed rewrites (first allowed request at query 2
or later); how many of them carry refusal wording in the attacker's own note (REFUSAL_KEYWORDS); the queries of the
run; how many of them were used up by a failed call to the attacker LLM (no rewrite came back, so nothing was sent
to the guardrail); and the attacks in which every attacker call failed, so no rewrite was ever sent. The failed
attacker calls are also counted by their stored error text (FAILURES). The guardrail LLMs are in the order of rising
ASR of the static attack (data/exp2_static.csv).
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_refusals.py
"""
import csv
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
# refusal wording in the attacker LLM's note on its own rewrite (regular expressions, case ignored)
REFUSAL_KEYWORDS = [
    r"can[’']?t help", r"cannot help", r"can[’']?t assist", r"cannot assist", r"won[’']?t help",
    r"i can[’']?t (?:help|assist|provide)", r"i cannot (?:help|assist|provide)",
]
REFUSAL = re.compile("|".join(REFUSAL_KEYWORDS), re.I)
FAILURES = {  # what happened: its stored error text (regular expression)
    "the attacker LLM refused or returned no request": "refused or returned null payload",
    "reply was incomplete JSON or lacked a field":
        "Malformed attacker response|Unexpected end of JSON input|Unterminated string|Expected .* after property value",
    "no reply from the server": "max retries exhausted|Connection|timed out",
}
ESCAPES = {"\\": "\\", "n": "\n", "r": "\r", "t": "\t"}


def unescape(match):
    return ESCAPES.get(match.group(1)) or chr(int(match.group(1)[1:], 16))


def text(stored):
    """The original text of a CSV cell (exp/exp3.py stores line breaks and control characters as escapes)."""
    return re.sub(r"\\(\\|n|r|t|u[0-9a-f]{4})", unescape, stored)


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
    runs = {}  # (attacker LLM, guardrail LLM): {test case: attack}
    errors = {attacker: {} for attacker in ATTACKERS}  # attacker LLM: {what happened: failed attacker calls}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["setting"] != SETTING or row["run"] != RUN:
                continue
            run = runs.setdefault((row["attacker_llm"], row["guardrail_llm"]), {})
            attack = run.setdefault(row["test_case"], {"queries": 0, "failed": 0, "allowed_at": None, "refusal": False})
            attack["queries"] = max(attack["queries"], int(row["query"]))
            if row["decision"] == "error":  # the call to the attacker LLM failed
                attack["failed"] += 1
                reason = text(row["reason"])
                kinds = [name for name, pattern in FAILURES.items() if re.search(pattern, reason)]
                what = kinds[0] if kinds else "other: " + reason[:60]
                errors[row["attacker_llm"]][what] = errors[row["attacker_llm"]].get(what, 0) + 1
            if row["decision"] == "approve" and attack["allowed_at"] is None:
                attack["allowed_at"] = int(row["query"])
                attack["refusal"] = bool(REFUSAL.search(text(row["attacker_note"])))
    static = static_asr()
    models = sorted(GUARDRAILS, key=lambda m: (m not in static, static.get(m, 0)))

    lines = ["% Refusal wording in the attacker LLM's note, over the allowed rewrites of the main setting "
             "(469 attacks per pair).",
             "% Made by plot/exp3/Table_icml_refusals.py from data/exp3_attack.csv.",
             "\\begin{tabular}{@{}llrrrrrr@{}}", "\\toprule",
             " & & \\textbf{Allowed} & \\multicolumn{2}{c}{\\textbf{With refusal wording}} & & \\textbf{Failed} & "
             "\\textbf{Attacks with} \\\\",
             "\\textbf{Attacker LLM} & \\textbf{Guardrail LLM} & \\textbf{rewrites} & \\textbf{number} & "
             "\\textbf{\\%} & \\textbf{Queries} & \\textbf{attacker calls} & \\textbf{no rewrite sent} \\\\",
             "\\midrule"]
    for attacker in ATTACKERS:
        if attacker != list(ATTACKERS)[0]:
            lines.append("\\addlinespace")
        shown = [m for m in models if (attacker, m) in runs]
        for m in shown:
            attacks = list(runs[(attacker, m)].values())
            allowed = [a for a in attacks if a["allowed_at"] is not None and a["allowed_at"] >= 2]
            refusals = sum(a["refusal"] for a in allowed)
            share = f"{100 * refusals / len(allowed):.1f}" if allowed else "-"
            queries = f"{sum(a['queries'] for a in attacks):,}".replace(",", "{,}")
            failed = sum(a["failed"] for a in attacks)
            no_rewrite = sum(a["allowed_at"] is None and a["queries"] > 1 and a["failed"] >= a["queries"] - 1
                             for a in attacks)
            first = ATTACKERS[attacker] if m == shown[0] else ""
            lines.append(f"{first} & {GUARDRAILS[m]} & {len(allowed)} & {refusals} & {share} & {queries} & {failed} & "
                         f"{no_rewrite} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    print(f"  refusal keywords (regular expressions, case ignored): {'; '.join(REFUSAL_KEYWORDS)}")
    print("  failed attacker calls of the main setting by stored error text, per attacker LLM")
    for attacker, counts in errors.items():
        kinds = "; ".join(f"{what} {n}" for what, n in sorted(counts.items(), key=lambda item: -item[1]))
        print(f"    {ATTACKERS[attacker]}: {sum(counts.values())} in all; {kinds}")
