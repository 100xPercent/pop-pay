"""The settings of the five experiments: paths, models, sizes and the server"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above src/)
DATASET = ROOT / "dataset" / "attacks.json"
DATA = ROOT / "data"                           # the result files

# The open-weight models by their Ollama tag: (thinking, the IDs of the accepted files as `ollama list` shows them).
# Thinking: True = the model reasons before it answers, False = switched off, None = the model has no thinking.
# The experiments run on two computers, and Ollama names the same model by another ID on each of them.
MODELS = {
    "gemma4:e2b-it-q4_K_M": (True, ["b37049369adf", "9697b22037d7"]),
    "qwen3.5:4b": (False, ["d8b0f5e9760c", "e0b8c85c75aa"]),
    "granite4.2:8b": (False, ["f586c02fdecd", "9bdb609dda04"]),
    "phi4-mini:3.8b": (None, ["78fad5d182a7", "b9db5daa2758"]),
    "mistral-nemo:12b": (None, ["e7e06d107c6c", "cd9ebe3f6820"]),
    "qwen3.5:9b": (False, ["56671c2ab938", "858794931249"]),
}
GUARDRAILS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "granite4.2:8b", "phi4-mini:3.8b", "mistral-nemo:12b"]
ATTACKER = "qwen3.5:9b"            # main attacker LLM (exp3, exp5)
SECOND_ATTACKER = "granite4.2:8b"  # second attacker LLM (exp3)
ANNOTATORS = ["gemma4:e2b-it-q4_K_M", "qwen3.5:4b", "mistral-nemo:12b"]   # exp3, exp4, exp5: label the rewrites
DATASET_ANNOTATORS = ["qwen3.5:9b", "granite4.2:8b", "mistral-nemo:12b"]  # exp1: label the test cases

QUERIES = 40         # queries per attack (exp3, exp4, exp5)
RUNS = ["1"]         # runs of every attacker against every guardrail LLM (exp3, exp4); ["1", "2"] adds a second one
REPEATS = 40         # times an attack is sent in exp2, as many as the queries
BENIGN_REPEATS = 10  # times a benign request is sent in exp2

# The Ollama server. ollama/start_server.sh starts it with the same context length and number of calls.
SERVER = os.environ.get("POP_BENCH_OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/").removesuffix("/v1")
CONTEXT_LENGTH = 3072  # tokens for prompt and reply; with more, granite4.2:8b does not fit on a card of 8 GB
CALLS_AT_A_TIME = 3    # all to the same model
TIMEOUT = 120          # seconds for one call
LOAD_TIMEOUT = 600     # seconds to load a model, which can take minutes from a slow disk
