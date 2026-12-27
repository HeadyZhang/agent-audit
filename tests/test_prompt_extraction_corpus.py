"""Keep the prompt extraction corpus honest: labels, provenance and the baseline.

The corpus is only worth measuring against if every span really is a string in the file,
every upstream file is the file it says it is, and every prompt has a control that could
make a precision number fail.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any, Dict, Set, Tuple

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "tests" / "benchmark" / "prompt_extraction_baseline.py"

_spec = importlib.util.spec_from_file_location("prompt_extraction_baseline", SCRIPT)
assert _spec is not None and _spec.loader is not None
baseline = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(baseline)

CORPUS = baseline.CORPUS
FILES = baseline.load_ground_truth()
IDS = [entry["path"] for entry in FILES]


def _read(relative: str) -> str:
    # Universal newlines, so a CRLF checkout gives the same text and the same hash.
    return (CORPUS / relative).read_text(encoding="utf-8")


def _string_lines(source: str) -> Tuple[Set[int], Set[int]]:
    """First and last lines of every top-level string expression in a file."""
    starts: Set[int] = set()
    ends: Set[int] = set()

    def visit(node: ast.AST) -> None:
        is_string = isinstance(node, ast.Constant) and isinstance(node.value, str)
        if is_string or isinstance(node, ast.JoinedStr):
            starts.add(node.lineno)
            ends.add(node.end_lineno or node.lineno)
            return  # positions inside an f-string are unreliable before Python 3.12
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(ast.parse(source))
    return starts, ends


def _labels(entry: Dict[str, Any]):
    return entry["system_prompts"] + entry["controls"] + entry.get("fragments", [])


def test_every_corpus_file_is_labelled():
    on_disk = {path.relative_to(CORPUS).as_posix() for path in CORPUS.rglob("*.py")}
    assert on_disk == set(IDS)


def test_label_ids_are_unique():
    ids = [label["id"] for entry in FILES for label in _labels(entry)]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("entry", FILES, ids=IDS)
def test_spans_start_and_end_on_a_string(entry):
    starts, ends = _string_lines(_read(entry["path"]))
    for label in _labels(entry):
        assert label["start_line"] <= label["end_line"], label["id"]
        assert label["start_line"] in starts, f"{label['id']} does not start on a string"
        assert label["end_line"] in ends, f"{label['id']} does not end on a string"


@pytest.mark.parametrize("entry", FILES, ids=IDS)
def test_spans_do_not_overlap(entry):
    spans = sorted((label["start_line"], label["end_line"]) for label in _labels(entry))
    for (_, previous_end), (start, _) in zip(spans, spans[1:]):
        assert previous_end < start


@pytest.mark.parametrize("entry", FILES, ids=IDS)
def test_every_system_prompt_has_a_control_in_the_same_file(entry):
    controls = {control["id"] for control in entry["controls"]}
    matched = [prompt["control"] for prompt in entry["system_prompts"]]
    assert set(matched) <= controls
    assert len(matched) == len(set(matched)), "two prompts share one control"


@pytest.mark.parametrize("entry", FILES, ids=IDS)
def test_provenance(entry):
    provenance = entry["provenance"]
    assert provenance["license"] == "MIT"
    if provenance["origin"] == "authored":
        assert entry["path"].startswith("authored/")
        return
    assert provenance["origin"] == "upstream"
    assert len(provenance["commit"]) == 40
    assert provenance["repo"].startswith("https://github.com/")
    assert provenance["source_path"].endswith(".py")
    assert (CORPUS / provenance["license_file"]).is_file()
    digest = hashlib.sha256(_read(entry["path"]).encode("utf-8")).hexdigest()
    assert digest == provenance["sha256"], "the file is no longer the upstream file"


def test_a_file_that_cannot_be_scanned_is_an_error(tmp_path):
    broken = tmp_path / "broken.py"
    broken.write_text("def (:\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="broken.py"):
        baseline.reported_lines(broken)


def test_baseline_is_current():
    recorded = json.loads(baseline.BASELINE.read_text(encoding="utf-8"))
    assert baseline.measure() == recorded, (
        "a prompt heuristic or a label changed; check the difference, then run "
        "python tests/benchmark/prompt_extraction_baseline.py --update"
    )
