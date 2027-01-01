"""The local Ollama server: the check before the first call, and one model at a time on the graphics card"""
import json
import time
import urllib.request

import files
from settings import CONTEXT_LENGTH, DATA, LOAD_TIMEOUT, MODELS, SERVER

OUT = DATA / "models.csv"  # the model files and the server version that each experiment ran with
COLUMNS = ["experiment", "model", "digest", "size_bytes", "parameters", "quantization", "thinking", "ollama_version"]
THINKING = {True: "on", False: "off", None: "none"}


def ask(path, body=None, timeout=10):
    """One request to the server itself, not to a model."""
    data = None if body is None else json.dumps(body).encode()
    with urllib.request.urlopen(urllib.request.Request(SERVER + path, data), timeout=timeout) as response:
        return json.load(response)


def check(models, experiment):
    """End the script before its first call if the server does not run the models as src/settings.py says; else add
    the models to data/models.csv."""
    try:
        version = ask("/api/version")["version"]
        held = {m["name"]: m for m in ask("/api/tags")["models"]}
    except (OSError, ValueError, KeyError) as e:
        raise SystemExit(f"The Ollama server does not answer at {SERVER} ({e}). Start it: ./ollama/start_server.sh")
    rows = []
    for model in models:
        thinking, ids = MODELS[model]
        if model not in held:
            raise SystemExit(f"The Ollama server at {SERVER} does not have the model {model}.")
        file, details = held[model], held[model]["details"]
        if file["digest"][:12] not in ids:
            raise SystemExit(f"The Ollama server at {SERVER} has another file of {model} than the experiments: ID "
                             f"{file['digest'][:12]}, not {' or '.join(ids)} (MODELS in src/settings.py).")
        context = ask("/api/show", {"model": model}).get("serving_context_length")
        if context != CONTEXT_LENGTH:
            raise SystemExit(f"The Ollama server at {SERVER} runs {model} with a context of {context} tokens, not "
                             f"{CONTEXT_LENGTH}. Start it with OLLAMA_CONTEXT_LENGTH={CONTEXT_LENGTH}, as in "
                             "ollama/start_server.sh.")
        rows.append(dict(experiment=experiment, model=model, digest=file["digest"], size_bytes=file["size"],
                         parameters=details["parameter_size"], quantization=details["quantization_level"],
                         thinking=THINKING[thinking], ollama_version=version))
    there = files.read(OUT)
    files.append(OUT, COLUMNS, [row for row in rows if {c: str(row[c]) for c in COLUMNS} not in there])


def only(model):
    """Take every other model off the graphics card, then load this one. Two models share the card badly: the part of a
    model that finds no room runs on the processor."""
    try:
        for _ in range(100):  # at most 20 seconds
            others = [m["name"] for m in ask("/api/ps")["models"] if m["name"] != model]
            if not others:
                break
            for other in others:
                ask("/api/generate", {"model": other, "keep_alive": 0})
            time.sleep(0.2)
        else:
            print(f"  {' and '.join(others)} did not leave the graphics card: {model} can be slow", flush=True)
    except OSError as e:
        print(f"  other models may still be on the graphics card ({e}): {model} can be slow", flush=True)
    load(model)


def load(model):
    """Load a model with a request without a prompt, before its calls. When a call reaches its own time limit while the
    model is loading, Ollama gives up the loading and the next call begins it again."""
    try:
        ask("/api/generate", {"model": model}, LOAD_TIMEOUT)
    except (OSError, ValueError) as e:
        raise SystemExit(f"The Ollama server at {SERVER} could not load {model} ({e}; the time limit is {LOAD_TIMEOUT} "
                         "seconds). See what it prints, then run the same command: it goes on from here.")
