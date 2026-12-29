"""Tests for field-level AGENT-054 explanations."""

import json

import pytest

from agent_audit.analysis.mcp_change_details import (
    explain_annotation_change,
    explain_schema_change,
)


def _one(prop_old, prop_new):
    """Changes for a tool with a single input called x."""
    old = {"type": "object", "properties": {"x": prop_old}}
    new = {"type": "object", "properties": {"x": prop_new}}
    return [(c.field, c.kind) for c in explain_schema_change(old, new)]


@pytest.mark.parametrize("old, new, field, forward, backward", [
    ({"type": "string"}, {"type": ["string", "null"]}, "type", "wider", "narrower"),
    ({"type": "string"}, {}, "type", "wider", "narrower"),
    ({"type": "integer"}, {"type": "number"}, "type", "wider", "narrower"),
    ({"enum": ["a"]}, {"enum": ["a", "b"]}, "enum", "wider", "narrower"),
    ({"enum": ["a"]}, {}, "enum", "wider", "narrower"),
    ({"const": "a"}, {"enum": ["a", "b"]}, "enum", "wider", "narrower"),
    ({"maximum": 10}, {"maximum": 100}, "maximum", "wider", "narrower"),
    ({"minimum": 5}, {"minimum": 0}, "minimum", "wider", "narrower"),
    ({"maxLength": 10}, {}, "maxLength", "wider", "narrower"),
    ({"pattern": "^a$"}, {}, "pattern", "wider", "narrower"),
    ({"pattern": "^a$"}, {"pattern": "^b$"}, "pattern", "review", "review"),
    ({"items": {"type": "string"}}, {}, "items", "wider", "narrower"),
    ({"description": "a"}, {"description": "b"}, "description", "review", "review"),
    ({"default": 1}, {"default": 2}, "default", "review", "review"),
    ({"multipleOf": 2}, {}, "multipleOf", "review", "review"),
])
def test_single_keyword_both_ways(old, new, field, forward, backward):
    assert _one(old, new) == [(f"inputSchema.x.{field}", forward)]
    assert _one(new, old) == [(f"inputSchema.x.{field}", backward)]


def test_enum_swap_reports_both_directions():
    assert _one({"enum": ["a", "b"]}, {"enum": ["b", "c"]}) == [
        ("inputSchema.x.enum", "wider"), ("inputSchema.x.enum", "narrower"),
    ]


def test_added_and_removed_inputs_keep_their_definition():
    old = {"properties": {"a": {"type": "string"}}}
    new = {"properties": {"b": {"type": "number"}}}
    added, removed = explain_schema_change(old, new)
    assert (added.field, added.kind, added.old, added.new) == (
        "inputSchema.b", "wider", None, {"type": "number"})
    assert (removed.field, removed.kind, removed.old, removed.new) == (
        "inputSchema.a", "narrower", {"type": "string"}, None)


def test_required():
    free = {"properties": {"a": {}}}
    must = {"properties": {"a": {}}, "required": ["a"]}
    assert [c.kind for c in explain_schema_change(free, must)] == ["narrower"]
    assert [c.kind for c in explain_schema_change(must, free)] == ["review"]


def test_additional_properties():
    closed = {"additionalProperties": False}
    assert [c.kind for c in explain_schema_change(closed, {})] == ["wider"]
    assert [c.kind for c in explain_schema_change({}, closed)] == ["narrower"]
    some = {"additionalProperties": {"type": "string"}}
    assert [c.kind for c in explain_schema_change(closed, some)] == ["wider"]
    assert [c.kind for c in explain_schema_change(some, closed)] == ["narrower"]


def test_change_behind_a_reference_is_found():
    def schema(limit):
        return {"properties": {"a": {"$ref": "#/$defs/A"}},
                "$defs": {"A": {"type": "integer", "maximum": limit}}}
    found = explain_schema_change(schema(1), schema(2))
    assert [(c.field, c.kind, c.old, c.new) for c in found] == [
        ("inputSchema.a.maximum", "wider", 1, 2)]


def test_nested_objects_and_arrays():
    old = {"items": {"properties": {"path": {"enum": ["/tmp"]}}}}
    new = {"items": {"properties": {"path": {"type": "string"}}}}
    fields = [c.field for c in explain_schema_change(
        {"properties": {"files": old}}, {"properties": {"files": new}})]
    assert fields == ["inputSchema.files[].path.type", "inputSchema.files[].path.enum"]


def test_nullable_spellings_are_the_same_input():
    a = {"anyOf": [{"type": "string"}, {"type": "null"}]}
    b = {"type": ["string", "null"]}
    assert [c.kind for c in explain_schema_change(a, b)] == ["review"]


def test_new_shape():
    a = {"type": "string"}
    b = {"anyOf": [{"type": "string"}, {"type": "object"}, {"type": "array"}]}
    assert _one(a, b) == [("inputSchema.x", "wider")]
    assert _one(b, a) == [("inputSchema.x", "narrower")]


@pytest.mark.parametrize("old, new", [
    ({"title": "a"}, {"title": "b"}),
    ({"$defs": {"Unused": {}}}, {}),
    ({"type": "string"}, {"type": ["string"]}),
])
def test_every_difference_gets_an_explanation(old, new):
    """The hash fires on these, so the explanation must not be empty."""
    assert [c.kind for c in explain_schema_change(old, new)] == ["review"]


def test_equal_schemas_have_no_changes():
    schema = {"type": "object", "properties": {"a": {"type": "string"}}}
    assert explain_schema_change(schema, json.loads(json.dumps(schema))) == []


def test_recursive_schema_ends():
    def schema(limit):
        return {"$ref": "#/$defs/N", "$defs": {"N": {
            "properties": {"next": {"$ref": "#/$defs/N"}, "v": {"maximum": limit}}}}}
    assert explain_schema_change(schema(1), schema(2))


@pytest.mark.parametrize("bad", [None, [], "x", 3, {"properties": []}, {"type": 7}, {"enum": "a"},
                                 {"required": "a"}, {"$ref": "#/nope"}, {"$ref": "http://x/y"}])
def test_malformed_schemas_do_not_crash(bad):
    good = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}
    assert explain_schema_change(good, bad)
    assert explain_schema_change(bad, good)


@pytest.mark.parametrize("old, new, kind", [
    ({"readOnlyHint": True}, {"readOnlyHint": False}, "wider"),
    ({"readOnlyHint": True}, {}, "wider"),
    ({}, {"readOnlyHint": True}, "narrower"),
    ({"destructiveHint": False}, {"destructiveHint": True}, "wider"),
    ({"destructiveHint": False}, {}, "wider"),
    ({"openWorldHint": False}, {"openWorldHint": True}, "wider"),
    ({"idempotentHint": True}, {"idempotentHint": False}, "review"),
    ({}, {"destructiveHint": True}, "review"),
    ({"title": "a"}, {"title": "b"}, "review"),
])
def test_annotations(old, new, kind):
    assert [c.kind for c in explain_annotation_change(old, new)] == [kind]
