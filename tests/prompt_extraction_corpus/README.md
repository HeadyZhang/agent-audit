# `tests/prompt_extraction_corpus/`: where the system prompts are

Python agent code with every system prompt marked by line span, next to strings that look
like system prompts and are not. It is the input for measuring prompt extraction (issue #5).

There is no extractor yet. The baseline here says what the current heuristics point at, so
an extractor has something to beat.

## Why it is separate

Nothing here is labelled for vulnerabilities, so in `tests/fixtures/` it would score as
false positives and lower the published figures. `tests/differential_corpus/README.md`
gives the measured cost of that mistake.

## What is here

| directory | files | system prompts | source |
|---|---|---|---|
| `langchain/` | 3 | 3 | langchain-ai/langchain, MIT |
| `crewai/` | 3 | 3 | crewAIInc/crewAI, MIT |
| `autogen/` | 4 | 5 | microsoft/autogen, code under MIT |
| `authored/` | 3 | 2 | written for this corpus |

Upstream files are whole and unmodified. `ground_truth.yaml` records the repo, commit,
path, license and SHA-256 of each one, and `LICENSES/` holds the license texts. The files
are parsed, never imported, so the frameworks do not need to be installed.

## Labels

- **`system_prompts`**: text the program sends as a system message or an agent's
  instructions. `form` is `literal` or `interpolated` (assembled from variables in Python).
  A literal with `{placeholders}` that a framework fills in later is still `literal`.
- **`controls`**: strings that are not system prompts, such as user messages, task
  descriptions, docstrings, logs and errors. Every system prompt names one control in the
  same file, and no two prompts share one.
- **`fragments`**: a section that another function inserts into a system prompt. A hit
  there counts neither for nor against.

A span covers the string itself, from its first line to its last, and not the call or
assignment around it. CrewAI builds one system prompt from `role`, `goal` and `backstory`,
so those three arguments are one span.

`<skill_system>` from issue #8 is a fragment, not a control. In deer-flow, the project the
report came from, that string is inserted into the lead agent's system prompt. Counting a
hit on it as an error would punish an extractor for being right.

## Baseline

    python tests/benchmark/prompt_extraction_baseline.py

| | upstream files | all files |
|---|---|---|
| reported lines inside a system prompt | 1 of 5 | 2 of 7 |
| system prompts hit, literal | 0 of 9 | 0 of 10 |
| system prompts hit, interpolated | 1 of 2 | 2 of 3 |
| whole prompt returned | not supported | not supported |

The two checks stay apart on purpose. One line inside a 21-line prompt passes the first and
misses almost all of the text.

How to read it:

- The heuristics look for prompts assembled at runtime. Silence on a literal prompt is a
  miss for extraction and correct for the rule, so these numbers do not grade the rule.
- They cover raw matches from `PythonScanner`, before confidence tiers and suppression.
- 13 prompts is a small sample, chosen by hand to cover different shapes. The numbers
  describe these files, not agent code in general.
- Only Python is covered. The TypeScript prompt matcher is not measured.

## Adding a file

1. Copy the whole upstream file, unmodified, from a permissively licensed repo.
2. Add its spans, controls and provenance to `ground_truth.yaml`.
3. Run `python tests/benchmark/prompt_extraction_baseline.py --update`.
4. Run `pytest tests/test_prompt_extraction_corpus.py`. It checks that every span starts
   and ends on a string, that the hashes match, and that the baseline is current.
