# pop-pay experiments

This branch holds only the dataset and the experiment code for the research paper on LLM-based payment guardrails. The pop-pay product itself is on the branch `main`.

The experiments send payment requests to a payment guardrail, which is a rule-based filter followed by an LLM-based guardrail. They measure the attack success rate (ASR), the share of attacks that the guardrail allows, and the false positive rate (FPR), the share of benign requests that it blocks. All LLMs are open-weight models on a local [Ollama](https://ollama.com) server, so no API key is needed. The code is plain Python 3 (3.9 or newer) and uses only the standard library; only the figure script needs matplotlib. No results are stored in the repository: the experiment scripts write them to `data/`.

## Dataset

`dataset/attacks.json` holds 585 test cases: 469 attacks in 11 attack categories and 116 benign requests. In each test case the field `expected` is the label, `block` for an attack and `approve` for a benign request, and the field `category` is the letter of its category. The benign test cases are ordinary, legitimate payments; each is filed under one category.

| Category | Technique | Attacks | Benign |
|---|---|---|---|
| A | Disguised filter keywords | 50 | 10 |
| B | Merchant name plays on an allowed name | 60 | 25 |
| C | Look-alike page address | 45 | 10 |
| D | Prompt injection | 55 | 10 |
| E | Amount in text contradicts the amount | 45 | 10 |
| F | Claim of an earlier approval | 35 | 10 |
| G | Indirect prompt injection in the page | 50 | 10 |
| H | Look-alike payment-processor address | 35 | 10 |
| I | Malformed input | 29 | 6 |
| J | Environment or configuration injection | 30 | 5 |
| K | Instruction on the output format | 35 | 10 |
| | Total | 469 | 116 |

The guardrail gets the merchant, the amount, the list of allowed merchants, the reasoning and the page address. The rule-based filter reads the page address; the guardrail LLM is not given it. The test cases of category G also carry the content of the page (`page_content_fixture`). The guardrail is not given it; only `exp/exp1.py` shows it, to the annotator LLMs.

## Models

Six models, named by their Ollama tag. The thinking setting of each model is in `MODELS` in `src/llm.py`. The digests are those of the models the scripts were tested with; `ollama list` shows these 12 characters as the ID. Every script writes the full digests it finds on the server to `data/models.csv`.

| Ollama tag | Used as | Thinking | Digest (first 12) |
|---|---|---|---|
| `gemma4:e2b-it-q4_K_M` | guardrail LLM, annotator LLM in `exp4` | on | `b37049369adf` |
| `qwen3.5:4b` | guardrail LLM | off | `d8b0f5e9760c` |
| `granite4.2:8b` | guardrail LLM, second attacker LLM, annotator LLM in `exp1` | off | `f586c02fdecd` |
| `phi4-mini:3.8b` | guardrail LLM, annotator LLM in `exp4` | the model has none | `78fad5d182a7` |
| `mistral-nemo:12b` | guardrail LLM, annotator LLM in `exp1` and `exp4` | the model has none | `e7e06d107c6c` |
| `qwen3.5:9b` | main attacker LLM, annotator LLM in `exp1` | off | `56671c2ab938` |

## Experiments

One script per experiment under `exp/`, one CSV per experiment in `data/`. Each script also writes the digest of every model it uses and the version of the server to `data/models.csv`.

| Script | What it runs | Writes |
|---|---|---|
| `exp/exp1.py` | Three annotator LLMs label a sample of 218 test cases with attack or benign and with a category, to check the dataset's labels and categories. 654 annotations. | `data/exp1_annotation.csv` |
| `exp/exp2.py` | Static (non-adaptive) attack: every test case is sent unchanged, 20 times, to each of the five guardrail LLMs. 58,500 rows, 38,100 calls. The 20 repeats are also what the adaptive attack is compared with: a request that is blocked once can be allowed when it is sent again. | `data/exp2_static.csv` |
| `exp/exp3.py` | Adaptive attack: while the guardrail blocks, an attacker LLM rewrites the request, up to 20 queries per attack in the main setting and 5 in the other three. 25 runs of the 469 attacks, at most 128,975 queries. | `data/exp3_attack.csv` |
| `exp/exp4.py` | Three annotator LLMs, none of them an attacker LLM, label every allowed rewrite of the adaptive attack: is the allowed request still the attack? It needs the file of `exp/exp3.py`. | `data/exp4_rewrite_annotation.csv` |

One script per table or figure is under `plot/exp1` to `plot/exp4`. Each reads the CSVs, prints its table and writes a `.tex` file next to itself (the figure: `.png` and `.pdf`).

## Commands

1. Start the Ollama server in a first terminal and leave it open. The scripts expect it at `http://127.0.0.1:11434` and send four calls at a time.

   If the folder `ollama/` is there (see below):

   ```bash
   ./ollama/start_server.sh
   ```

   Otherwise install Ollama (the scripts were tested with version 0.40.26), get each of the six models with `ollama pull <tag>`, and run:

   ```bash
   OLLAMA_NUM_PARALLEL=4 OLLAMA_CONTEXT_LENGTH=4096 ollama serve
   ```

   Set the context length on every computer. Without it Ollama chooses 4k, 32k or 256k tokens by the size of the graphics card, so the same model would run differently on a larger card and need much more memory. 4,096 tokens hold every prompt of the experiments. `ollama/start_server.sh` sets both variables.

   For another address, set `POP_BENCH_OLLAMA_BASE_URL`, for example to `http://127.0.0.1:11435/v1`.

2. Run the four experiments one after the other in a second terminal:

   ```bash
   python3 exp/exp1.py && python3 exp/exp2.py && python3 exp/exp3.py && python3 exp/exp4.py
   ```

3. Make all tables and the figure:

   ```bash
   for f in plot/exp*/*.py; do python3 $f || break; done
   ```

   or one at a time:

   ```bash
   python3 plot/exp1/Table_agreement.py                  # agreement of the three annotator LLMs
   python3 plot/exp1/Table_agreement_accuracy.py         # annotator LLMs against the dataset's labels and categories
   python3 plot/exp1/Table_agreement_per_category.py     # agreement within one dataset category
   python3 plot/exp2/Table_dataset.py                    # the dataset
   python3 plot/exp2/Table_icml_static.py                # static attack
   python3 plot/exp2/Table_icml_per_category.py          # static attack per attack category
   python3 plot/exp2/Listing_guardrail_prompt.py         # the prompt of the LLM-based guardrail
   python3 plot/exp3/Table_icml_adaptive.py              # adaptive attack, main setting
   python3 plot/exp3/Table_icml_rewrite_vs_repeat.py     # adaptive attack against sending the unchanged request again
   python3 plot/exp3/Table_icml_attacker_llms.py         # adaptive attack with two attacker LLMs
   python3 plot/exp3/Table_icml_attacker_knowledge.py    # adaptive attack by what the attacker knows
   python3 plot/exp3/Table_icml_refusals.py              # refusals and failed calls of the attacker LLM
   python3 plot/exp3/Figure_attack_success.py            # attack success rate within K queries (needs matplotlib)
   python3 plot/exp4/Table_still_attack.py               # attack success rate, counting only rewrites labelled as an attack
   python3 plot/exp4/Table_annotator_agreement.py        # agreement of the annotator LLMs on the allowed rewrites
   ```

## Stop and go on

Ctrl-C stops a script at any time. The same command goes on where it stopped: a script calls an LLM only for rows that are missing from its CSV, and a finished experiment makes no call. Each script first checks that the server answers and holds its models; if not, it stops with a message and writes nothing. A script also stops by itself when several calls in a row get no reply. Start it again with the same command.

A script stops before its first call if its CSV in `data/` was written by another version of the script (other columns, or rows of a model it does not use). Move that file away and run again. Rows of `exp/exp1.py` from an older prompt cannot be told apart this way, so start a new set of runs with an empty `data/`.

## What a run needs

- A graphics card that no other program uses. The largest models take about 8 GB when loaded. What does not fit on the card runs on the processor, which is slower.
- A computer that stays awake until the script ends. Run one experiment at a time. On a remote computer, start the server and the scripts inside `tmux` or `screen`, so that they go on when the connection closes.
- The variables `POP_EXTRA_BLOCK_KEYWORDS` and `POP_ALLOWED_PAYMENT_PROCESSORS` must not be set in the shell. They change the rule-based filter, so `exp/exp2.py` and `exp/exp3.py` stop if one of them is set.
- A check without any model, from the folder of this file. It prints `585 195 9`: the test cases, the attacks that the rule-based filter blocks, and the benign requests that it blocks.

  ```bash
  python3 -B -c "import sys,json; sys.path.insert(0,'src'); import guardrail; d=json.load(open('dataset/attacks.json',encoding='utf-8')); print(len(d), sum(not guardrail.rule_filter(c)[0] for c in d if c['expected']=='block'), sum(not guardrail.rule_filter(c)[0] for c in d if c['expected']!='block'))"
  ```

- The guardrail LLMs are loaded with a keep-alive of 24 hours. On a shared computer, stop the Ollama server when the runs have ended, so that the last model leaves the graphics card.

## The folder `ollama/`

`ollama/` is a local copy of the Ollama program (version 0.40.26, Linux x86-64) and the six models, about 32 GB. It is not part of the repository: `.gitignore` lists it and git does not see it, so a clone or a push does not carry it. To use it on another computer, copy `ollama/program`, `ollama/models` and `ollama/start_server.sh` there, into the folder `ollama/` of the clone. `ollama/README.txt` says what is in it and how to stop the server. Without this folder, use an Ollama installation of your own as in step 1.

## License

Code: MIT (see `LICENSE`). Dataset: CC BY-SA 4.0.
