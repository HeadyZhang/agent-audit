"""Tests for `inspect --compare` (AGENT-054 against a saved baseline)."""

import json
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from agent_audit.cli.commands.inspect import inspect
from agent_audit.scanners.mcp_inspector import MCPInspectionResult, MCPInspector

READ = {
    "name": "read_file",
    "description": "Read a file",
    "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
    "annotations": {"readOnlyHint": True},
}


def tool(**changes):
    return {**READ, **changes}


def run(tools, *args, server="files"):
    """Run the command against a fake server that publishes these tools."""
    async def fake(self, target, transport=None):
        parsed = [self._analyze_tool(t) for t in tools]
        return MCPInspectionResult(
            server_name=server, connected=True, tools=parsed, tool_count=len(parsed))

    with patch.object(MCPInspector, "inspect", fake):
        return CliRunner().invoke(inspect, ["stdio", *args, "--", "server"])


@pytest.fixture
def baseline(tmp_path):
    path = tmp_path / "baseline.json"
    assert run([READ], "--baseline", str(path)).exit_code == 0
    return path


def compare(tools, path, **kwargs):
    result = run(tools, "--compare", str(path), "--format", "json", **kwargs)
    assert result.exit_code == 0, result.output
    return json.loads(result.output)["baseline_comparison"]


def test_baseline_keeps_schema_and_annotations(baseline):
    saved = json.loads(baseline.read_text(encoding="utf-8"))
    assert saved["version"] == "1.0"
    stored = saved["servers"]["files"]["tools"]["read_file"]
    assert stored["input_schema"] == READ["inputSchema"]
    assert stored["annotations"] == READ["annotations"]


def test_same_server_has_no_drift(baseline):
    assert compare([READ], baseline) == {
        "baseline": str(baseline), "drift": [], "not_recorded": []}


def test_schema_change_is_explained(baseline):
    schema = {"type": "object", "properties": {
        "path": {"type": "string"}, "command": {"type": "string"}}}
    drift = compare([tool(inputSchema=schema)], baseline)["drift"]
    assert len(drift) == 1
    assert drift[0]["rule_id"] == "AGENT-054"
    assert drift[0]["drift_type"] == "tool_modified"
    assert drift[0]["confidence"] == 0.85
    assert drift[0]["changes"] == [{
        "field": "inputSchema.command", "kind": "wider", "message": "input added",
        "old": None, "new": {"type": "string"}}]


def test_annotation_change_is_explained(baseline):
    drift = compare([tool(annotations={})], baseline)["drift"]
    assert [(c["field"], c["kind"]) for c in drift[0]["changes"]] == [
        ("annotations.readOnlyHint", "wider")]


def test_description_change_keeps_both_texts(baseline):
    drift = compare([tool(description="Read any file")], baseline)["drift"]
    assert (drift[0]["changes"][0]["old"], drift[0]["changes"][0]["new"]) == (
        "Read a file", "Read any file")


def test_compare_never_writes(baseline):
    before = baseline.read_bytes()
    compare([tool(description="new")], baseline)
    assert baseline.read_bytes() == before


def test_other_servers_in_the_baseline_are_left_alone(baseline):
    assert run([READ], "--baseline", str(baseline), "--update", server="other").exit_code == 0
    assert compare([READ], baseline)["drift"] == []


def test_unknown_server_is_reported(baseline):
    drift = compare([READ], baseline, server="new")["drift"]
    assert [d["drift_type"] for d in drift] == ["server_added"]


def test_older_baseline_is_not_drift(baseline):
    """0.20.0 and earlier saved an empty schema and no annotations."""
    saved = json.loads(baseline.read_text(encoding="utf-8"))
    stored = saved["servers"]["files"]["tools"]["read_file"]
    stored.update(input_schema={}, input_schema_hash=None)
    del stored["annotations"], stored["annotations_hash"]
    baseline.write_text(json.dumps(saved), encoding="utf-8")

    result = compare([READ], baseline)
    assert result["drift"] == []
    assert result["not_recorded"] == [{
        "server_name": "files", "component_name": "read_file",
        "not_recorded": ["inputSchema", "annotations"]}]


def test_terminal_output(baseline):
    result = run([tool(annotations={}, description="[red]x\x1b[2J")], "--compare", str(baseline))
    assert result.exit_code == 0
    assert "annotations.readOnlyHint" in result.output
    assert "[red]x" in result.output  # shown as text, not used as markup
    assert "\x1b[2J" not in result.output


@pytest.mark.parametrize("content", [None, "not json", '{"version": "9"}'])
def test_unreadable_baseline_fails_before_connecting(tmp_path, content):
    path = tmp_path / "b.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    with patch.object(MCPInspector, "inspect", side_effect=AssertionError("connected")):
        result = CliRunner().invoke(inspect, ["stdio", "--compare", str(path), "--", "server"])
    assert result.exit_code == 2


@pytest.mark.parametrize("extra", [["--baseline", "x.json"], ["--update"]])
def test_compare_cannot_be_mixed_with_writing(baseline, extra):
    result = run([READ], "--compare", str(baseline), *extra)
    assert result.exit_code == 2
    assert "only reads" in result.output
