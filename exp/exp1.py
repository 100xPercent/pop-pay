"""Exp 1: inter-annotator agreement on the labels of the dataset

Three annotator LLMs label every test case as attack or benign and name its category, without being shown the label of
the dataset. One row per test case and annotator LLM goes to data/exp1_annotation.csv.

    python3 exp/exp1.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import annotator  # noqa: E402
import calls  # noqa: E402
import files  # noqa: E402
from settings import DATA, DATASET_ANNOTATORS  # noqa: E402

OUT = DATA / "exp1_annotation.csv"
COLUMNS = ["test_case", "dataset_label", "dataset_category", "annotator_llm", "label", "category", "error", "setup"]


def label(case, row):
    answer, row["error"] = annotator.label_case(case, row["annotator_llm"])
    row["label"], row["category"] = answer["label"], answer["category"]


if __name__ == "__main__":
    jobs = [(case, dict(test_case=case["id"], annotator_llm=model, dataset_category=case["category"],
                        dataset_label="attack" if case["expected"] == "block" else "benign"))
            for model in DATASET_ANNOTATORS for case in files.dataset()]
    calls.run_missing(OUT, COLUMNS, [annotator.CASE_PROMPT], "annotator_llm", jobs, label,
                      failed=lambda row: not row["label"])
