"""Exp 1 table: inter-annotator agreement of the three annotator LLMs

Reads data/exp1_annotation.csv written by exp/exp1.py and writes plot/exp1/Table_agreement.tex. Each annotator LLM
saw a test case without its label and answered "attack" or "benign" and one of the 11 categories. Per answer (label,
category): Cohen's kappa for each pair of annotator LLMs, the mean over the pairs with a 95% percentile bootstrap
over test cases (SEED, RESAMPLES), and Fleiss' kappa over the three.

The annotators' prompt defines the 11 category letters with its own list (PROMPT in exp/exp1.py). That list is not
the one the dataset was written with (the table in README.md): for example the dataset's C is a look-alike page
address, which the prompt calls D. Agreement on the category therefore says that the annotator LLMs apply the
prompt's list alike. Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp1/Table_agreement.py
"""
import csv
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp1/)
CSV = ROOT / "data" / "exp1_annotation.csv"
OUT = Path(__file__).with_suffix(".tex")

ANNOTATORS = ["qwen3.5:9b", "granite4.2:8b", "mistral-nemo:12b"]  # as in exp/exp1.py
PAIRS = [(0, 1), (0, 2), (1, 2)]
SEED = 42
RESAMPLES = 1000


def cohen_kappa(a, b):
    """Cohen's kappa of two equally long lists of labels (nan if chance agreement is complete)."""
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    expected = sum(a.count(label) * b.count(label) for label in set(a) | set(b)) / (n * n)
    return (observed - expected) / (1 - expected) if expected < 1 else float("nan")


def fleiss_kappa(ratings):
    """Fleiss' kappa; ratings holds one list of labels per test case, the same number of annotators each."""
    n, m = len(ratings), len(ratings[0])
    labels = sorted({label for item in ratings for label in item})
    counts = [[item.count(label) for label in labels] for item in ratings]
    observed = sum((sum(c * c for c in row) - m) / (m * (m - 1)) for row in counts) / n
    expected = sum((sum(row[j] for row in counts) / (n * m)) ** 2 for j in range(len(labels)))
    return (observed - expected) / (1 - expected) if expected < 1 else float("nan")


def pair_kappa(cases, a, b):
    """Cohen's kappa of annotator LLMs a and b over the test cases both answered."""
    both = [(case[a], case[b]) for case in cases if case[a] and case[b]]
    return cohen_kappa([x for x, _ in both], [y for _, y in both]) if len(both) >= 2 else float("nan")


def mean_kappa(cases):
    return sum(pair_kappa(cases, ANNOTATORS[a], ANNOTATORS[b]) for a, b in PAIRS) / len(PAIRS)


if __name__ == "__main__":
    answers = {"label": {}, "category": {}}  # answer: {test case: {annotator LLM: its answer}}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            for answer in answers:
                answers[answer].setdefault(row["test_case"], {})[row["annotator_llm"]] = row[answer]

    names = " & ".join(f"{ANNOTATORS[a]} / {ANNOTATORS[b]}" for a, b in PAIRS)
    lines = ["% Inter-annotator agreement: Cohen's kappa per pair of annotator LLMs",
             "\\begin{tabular}{lrrrrrrr}", "\\toprule",
             f"Answer & {names} & Mean of the pairs & 95\\% interval of the mean & Fleiss' kappa & "
             "Cases answered by all three \\\\", "\\midrule"]
    for answer, by_case in answers.items():
        cases = list(by_case.values())
        complete = [case for case in cases if all(case[a] for a in ANNOTATORS)]
        rng, n = random.Random(SEED), len(complete)
        means = sorted(mean_kappa([complete[rng.randrange(n)] for _ in range(n)]) for _ in range(RESAMPLES))
        low, high = means[int(RESAMPLES * 0.025)], means[int(RESAMPLES * 0.975)]
        pairs = " & ".join(f"{pair_kappa(cases, ANNOTATORS[a], ANNOTATORS[b]):.3f}" for a, b in PAIRS)
        fleiss = fleiss_kappa([[case[a] for a in ANNOTATORS] for case in complete])
        lines.append(f"{answer} & {pairs} & {mean_kappa(cases):.3f} & [{low:.3f}, {high:.3f}] & {fleiss:.3f} & "
                     f"{len(complete)} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")
