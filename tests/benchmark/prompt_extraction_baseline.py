#!/usr/bin/env python3
"""Baseline for prompt extraction: what today's Python prompt heuristics point at.

Usage:
    python tests/benchmark/prompt_extraction_baseline.py            # print the numbers
    python tests/benchmark/prompt_extraction_baseline.py --json     # print them as JSON
    python tests/benchmark/prompt_extraction_baseline.py --update   # rewrite baseline.json

Two questions, never folded into one number:

1. Line hit. The heuristics report one line per finding. Is that line inside a labelled
   system prompt?
2. Full span. Was the whole prompt returned? Nothing in agent-audit returns prompt text
   yet, so this is reported as not supported rather than as zero.

The heuristics were written to flag prompts assembled at runtime, not to find every
prompt. A static prompt they stay silent on is a miss for extraction and correct behaviour
for the rule. See tests/prompt_extraction_corpus/README.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS = REPO_ROOT / "tests" / "prompt_extraction_corpus"
BASELINE = CORPUS / "baseline.json"

sys.path.insert(0, str(REPO_ROOT / "packages" / "audit"))
from agent_audit.scanners.python_scanner import PythonScanner  # noqa: E402

# Every pattern type python_scanner.py emits for a prompt.
PROMPT_PATTERN_TYPES = frozenset(
    {
        "system_prompt_fstring",
        "system_prompt_concat",
        "system_prompt_format",
        "system_prompt_augassign",
        "prompt_injection_fstring",
        "prompt_injection_fstring_kwarg",
        "prompt_injection_format",
        "prompt_return_fstring",
        "langchain_system_prompt_injectable",
    }
)


def load_ground_truth() -> List[Dict[str, Any]]:
    data = yaml.safe_load((CORPUS / "ground_truth.yaml").read_text(encoding="utf-8"))
    return data["files"]


def reported_lines(path: Path) -> Dict[int, List[str]]:
    """Lines the prompt heuristics report in one file, with the pattern types on each."""
    # The scanner logs a file it can't parse and returns nothing for it, which would
    # otherwise read as "no findings".
    results = PythonScanner().scan(path)
    if len(results) != 1:
        raise RuntimeError(f"{path} could not be scanned")

    lines: Dict[int, List[str]] = {}
    for pattern in results[0].dangerous_patterns:
        if pattern["type"] in PROMPT_PATTERN_TYPES:
            lines.setdefault(pattern["line"], []).append(pattern["type"])
    return {line: sorted(set(types)) for line, types in sorted(lines.items())}


def _containing(line: int, spans: List[Dict[str, Any]]) -> Optional[str]:
    for span in spans:
        if span["start_line"] <= line <= span["end_line"]:
            return span["id"]
    return None


def _ratio(numerator: int, denominator: int) -> Optional[float]:
    return round(numerator / denominator, 4) if denominator else None


def _summary(files: List[Dict[str, Any]], reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    paths = {entry["path"] for entry in files}
    prompts = [prompt for entry in files for prompt in entry["system_prompts"]]
    mine = [report for report in reports if report["file"] in paths]
    correct = [report for report in mine if report["verdict"] == "system_prompt"]
    wrong = [report for report in mine if report["verdict"] == "not_a_system_prompt"]
    hit = {report["label"] for report in correct}

    by_form = {}
    for form in ("literal", "interpolated"):
        ids = [prompt["id"] for prompt in prompts if prompt["form"] == form]
        by_form[form] = {"hit": len(hit.intersection(ids)), "total": len(ids)}

    return {
        "system_prompts": len(prompts),
        "line_hit": {
            "lines_scored": len(correct) + len(wrong),
            "lines_in_a_system_prompt": len(correct),
            "precision": _ratio(len(correct), len(correct) + len(wrong)),
            "prompts_hit": len(hit),
            "recall": _ratio(len(hit), len(prompts)),
            "prompts_hit_by_form": by_form,
        },
        "full_span": "not supported",
    }


def measure() -> Dict[str, Any]:
    files = load_ground_truth()
    reports: List[Dict[str, Any]] = []
    for entry in files:
        for line, types in reported_lines(CORPUS / entry["path"]).items():
            verdict = "system_prompt"
            label = _containing(line, entry["system_prompts"])
            if label is None:
                verdict = "fragment"
                label = _containing(line, entry.get("fragments", []))
            if label is None:
                verdict = "not_a_system_prompt"
                label = _containing(line, entry["controls"])
            reports.append(
                {
                    "file": entry["path"],
                    "line": line,
                    "patterns": types,
                    "verdict": verdict,
                    "label": label,
                }
            )

    upstream = [entry for entry in files if entry["provenance"]["origin"] == "upstream"]
    return {
        "upstream_files": _summary(upstream, reports),
        "all_files": _summary(files, reports),
        "reports": reports,
    }


def _print_text(result: Dict[str, Any]) -> None:
    for name in ("upstream_files", "all_files"):
        summary = result[name]
        hit = summary["line_hit"]
        print(name.replace("_", " "))
        print(
            f"  line hit    {hit['lines_in_a_system_prompt']} of {hit['lines_scored']} reported "
            f"lines are in a system prompt (precision {hit['precision']})"
        )
        print(
            f"              {hit['prompts_hit']} of {summary['system_prompts']} system prompts "
            f"were hit (recall {hit['recall']})"
        )
        for form, counts in hit["prompts_hit_by_form"].items():
            print(f"                {form}: {counts['hit']} of {counts['total']}")
        print(f"  full span   {summary['full_span']}")
    print("reported lines")
    for report in result["reports"]:
        print(
            f"  {report['file']}:{report['line']}  {report['verdict']}  "
            f"{report['label'] or '-'}  {', '.join(report['patterns'])}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true", help="print the result as JSON")
    group.add_argument("--update", action="store_true", help="rewrite baseline.json")
    args = parser.parse_args()

    result = measure()
    if args.update:
        with open(BASELINE, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(result, indent=2) + "\n")
        print(f"wrote {BASELINE.relative_to(REPO_ROOT).as_posix()}")
    elif args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_text(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
