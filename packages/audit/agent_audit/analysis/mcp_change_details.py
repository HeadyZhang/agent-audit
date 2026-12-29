"""
Field-level explanations for AGENT-054 tool drift.

The baseline hash says that a tool's input schema or annotations changed. This
module says which field changed, from what to what, and whether the tool now
declares more ("wider") or less ("narrower") than before. "review" marks a
change that has no clear direction. It is never dropped.

"wider" describes a declaration, not a risk: severity and confidence are left
to the caller.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

WIDER = "wider"
NARROWER = "narrower"
REVIEW = "review"

_MAX_DEPTH = 12
_UPPER = ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties")
_LOWER = ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties")
_TEXT = ("pattern", "format")
_TYPES = {"string", "number", "integer", "boolean", "object", "array", "null"}
# Compared one by one in _walk_schema.
_COMPARED = {
    *_UPPER, *_LOWER, *_TEXT,
    "type", "enum", "const", "properties", "required", "items",
    "additionalProperties", "anyOf", "oneOf",
}
# Read through the references that use them.
_DEFINITIONS = {"$defs", "definitions"}
# Do not limit what a caller may send.
_NOTES = {
    "title", "description", "default", "examples", "example", "$schema", "$id",
    "$comment", "deprecated", "readOnly", "writeOnly",
}

# What the MCP specification says a client should assume when a hint is absent.
_HINT_DEFAULTS = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": False,
    "openWorldHint": True,
}
# The value of each hint that declares more reach. idempotentHint has none.
_HINT_WIDER = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "openWorldHint": True,
}


@dataclass
class FieldChange:
    """One changed field of a tool. ``None`` means the field was absent."""
    field: str
    kind: str  # WIDER, NARROWER or REVIEW
    message: str
    old: Any = None
    new: Any = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "field": self.field,
            "kind": self.kind,
            "message": self.message,
            "old": self.old,
            "new": self.new,
        }


def explain_schema_change(old: Any, new: Any) -> List[FieldChange]:
    """Explain how a tool's input schema changed. Empty only if both are equal."""
    changes: List[FieldChange] = []
    _walk_schema(old, new, old, new, "inputSchema", 0, changes)
    if not changes and _key(old) != _key(new):
        changes.append(FieldChange(
            "inputSchema", REVIEW, "rewritten without a change in accepted inputs"
        ))
    return changes


def explain_annotation_change(
    old: Optional[Dict[str, Any]], new: Optional[Dict[str, Any]]
) -> List[FieldChange]:
    """Explain how a tool's annotations changed. Empty only if both are equal."""
    before, after = old or {}, new or {}
    changes: List[FieldChange] = []
    for name in sorted(before.keys() | after.keys()):
        x, y = before.get(name), after.get(name)
        if name in before and name in after and _key(x) == _key(y):
            continue
        kind, message = REVIEW, "changed"
        if name in _HINT_DEFAULTS:
            default = _HINT_DEFAULTS[name]
            was = x if isinstance(x, bool) else default
            now = y if isinstance(y, bool) else default
            if was == now:
                message = "changed, but clients should read it the same way"
            else:
                message = f"now means {_show(now)}, was {_show(was)}"
                if name in _HINT_WIDER:
                    kind = WIDER if now == _HINT_WIDER[name] else NARROWER
        changes.append(FieldChange(f"annotations.{name}", kind, message, x, y))
    return changes


# =============================================================================
# Input schema
# =============================================================================

def _walk_schema(
    old: Any, new: Any, old_root: Any, new_root: Any,
    path: str, depth: int, out: List[FieldChange],
) -> None:
    if depth > _MAX_DEPTH:
        # Recursive schemas repeat; compare what is written and stop.
        if _key(old) != _key(new):
            out.append(FieldChange(path, REVIEW, "too deeply nested to compare", old, new))
        return

    a, b = _expand(old, old_root), _expand(new, new_root)

    def add(kind: str, message: str, x: Any = None, y: Any = None, at: str = "") -> None:
        out.append(FieldChange(f"{path}.{at}" if at else path, kind, message, x, y))

    # Descriptions are read by the model, so a new one is worth a look.
    for word in ("description", "default"):
        if _key(a.get(word)) != _key(b.get(word)):
            add(REVIEW, f"{word} changed", a.get(word), b.get(word), word)

    # An input that takes one of several shapes: compare the list of shapes.
    first, second = _shapes(a, old_root), _shapes(b, new_root)
    if first is not None or second is not None:
        first = first or {_key(_plain(a, old_root))}
        second = second or {_key(_plain(b, new_root))}
        shapes = _load(first), _load(second)
        if first < second:
            add(WIDER, "accepts another shape", *shapes)
        elif second < first:
            add(NARROWER, "accepts fewer shapes", *shapes)
        elif first != second:
            add(REVIEW, "accepted shapes changed", *shapes)
        return

    before, after = _types(a), _types(b)
    if before != after:
        wider = after is None or (before is not None and bool(after - before))
        add(WIDER if wider else NARROWER, "accepted type changed",
            a.get("type"), b.get("type"), "type")

    _compare_values(a, b, add)
    _compare_limits(a, b, add)

    # Named inputs
    left, right = _properties(a), _properties(b)
    for name in sorted(right.keys() - left.keys()):
        add(WIDER, "input added", None, right[name], name)
    for name in sorted(left.keys() - right.keys()):
        add(NARROWER, "input removed", left[name], None, name)
    both = left.keys() & right.keys()
    for name in sorted(both):
        _walk_schema(left[name], right[name], old_root, new_root, f"{path}.{name}", depth + 1, out)

    needed, needs = _required(a), _required(b)
    for name in sorted((needed - needs) & both):
        add(REVIEW, "input is no longer required", True, False, f"{name}.required")
    for name in sorted((needs - needed) & both):
        add(NARROWER, "input is now required", False, True, f"{name}.required")

    # Inputs the schema does not name
    x, y = a.get("additionalProperties", True), b.get("additionalProperties", True)
    x, y = (True if v == {} else v for v in (x, y))
    if isinstance(x, dict) and isinstance(y, dict):
        _walk_schema(x, y, old_root, new_root, f"{path}.*", depth + 1, out)
    elif x != y:
        kind = WIDER if x is False or y is True else NARROWER
        add(kind, "rule for inputs it does not list changed", x, y, "additionalProperties")

    # Array items
    x, y = a.get("items"), b.get("items")
    if isinstance(x, dict) and isinstance(y, dict):
        _walk_schema(x, y, old_root, new_root, f"{path}[]", depth + 1, out)
    elif x != y:
        kind = WIDER if y is None else NARROWER if x is None else REVIEW
        add(kind, "rule for array items changed", x, y, "items")

    # Anything not covered above: say it changed, do not guess a direction.
    for word in sorted((a.keys() | b.keys()) - _NOTES - _COMPARED - _DEFINITIONS):
        if _key(a.get(word)) != _key(b.get(word)):
            add(REVIEW, f"{word} changed", a.get(word), b.get(word), word)


def _compare_values(a: Dict[str, Any], b: Dict[str, Any], add: Any) -> None:
    """Compare enum and const."""
    was, now = _values(a), _values(b)
    if was == now:
        return
    if was is None:
        add(NARROWER, "limited to a fixed list of values", None, _load(now or set()), "enum")
    elif now is None:
        add(WIDER, "fixed list of values removed", _load(was), None, "enum")
    else:
        if now - was:
            add(WIDER, f"accepts {_join(now - was)}", _load(was), _load(now), "enum")
        if was - now:
            add(NARROWER, f"no longer accepts {_join(was - now)}", _load(was), _load(now), "enum")


def _compare_limits(a: Dict[str, Any], b: Dict[str, Any], add: Any) -> None:
    """Compare numeric limits, pattern and format."""
    for word in (*_UPPER, *_LOWER, *_TEXT):
        x, y = a.get(word), b.get(word)
        if _key(x) == _key(y):
            continue
        if y is None:
            add(WIDER, "limit removed", x, None, word)
        elif x is None:
            add(NARROWER, "limit added", None, y, word)
        elif word not in _TEXT and _is_number(x) and _is_number(y):
            raised = y > x
            add(WIDER if raised == (word in _UPPER) else NARROWER, "limit changed", x, y, word)
        else:
            add(REVIEW, "limit changed", x, y, word)


def _expand(node: Any, root: Any) -> Dict[str, Any]:
    """Follow local references and fold the usual "X or null" shape."""
    if not isinstance(node, dict):
        return {}
    node = dict(node)
    for _ in range(_MAX_DEPTH):
        ref = node.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/"):
            break
        target: Any = root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            target = target.get(part) if isinstance(target, dict) else None
        if not isinstance(target, dict):
            break
        node = {**target, **{k: v for k, v in node.items() if k != "$ref"}}
    for word in ("anyOf", "oneOf"):
        branches = node.get(word)
        if not isinstance(branches, list):
            continue
        real = [b for b in branches if b != {"type": "null"}]
        if len(real) == 1 and len(branches) == 2:
            rest = {k: v for k, v in node.items() if k != word}
            inner = _expand(real[0], root)
            types = _types(inner)
            if types is not None and not ((rest.keys() & inner.keys()) - _NOTES):
                node = {**inner, **rest, "type": sorted(types | {"null"})}
                if isinstance(inner.get("enum"), list):
                    node["enum"] = [*inner["enum"], None]
    return node


def _shapes(node: Dict[str, Any], root: Any) -> Optional[Set[str]]:
    """The alternatives of an anyOf or oneOf, or None for a single shape."""
    for word in ("anyOf", "oneOf"):
        if isinstance(node.get(word), list) and node[word]:
            rest = {k: v for k, v in node.items() if k != word}
            return {
                _key(_plain({**rest, **b} if isinstance(b, dict) else b, root))
                for b in node[word]
            }
    return None


def _plain(node: Any, root: Any, depth: int = 0) -> Any:
    """The schema without titles, descriptions and other notes."""
    if not isinstance(node, dict) or depth > _MAX_DEPTH:
        return node
    result: Dict[str, Any] = {}
    for word, value in _expand(node, root).items():
        if word in _NOTES or word in _DEFINITIONS:
            continue
        if word == "properties" and isinstance(value, dict):
            value = {k: _plain(v, root, depth + 1) for k, v in value.items()}
        elif word in ("anyOf", "oneOf", "allOf") and isinstance(value, list):
            value = [_plain(v, root, depth + 1) for v in value]
        elif word in ("items", "additionalProperties"):
            value = _plain(value, root, depth + 1)
        elif word == "required" and isinstance(value, list):
            value = sorted(value, key=str)
        result[word] = value
    return result


def _types(node: Dict[str, Any]) -> Optional[Set[str]]:
    """The accepted types, or None when any type is accepted."""
    raw = node.get("type")
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return None
    types = {t for t in raw if isinstance(t, str) and t in _TYPES}
    if "number" in types:
        types.add("integer")
    return types or None


def _values(node: Dict[str, Any]) -> Optional[Set[str]]:
    if "const" in node:
        return {_key(node["const"])}
    if isinstance(node.get("enum"), list):
        return {_key(v) for v in node["enum"]}
    return None


def _properties(node: Dict[str, Any]) -> Dict[str, Any]:
    found = node.get("properties")
    return found if isinstance(found, dict) else {}


def _required(node: Dict[str, Any]) -> Set[str]:
    found = node.get("required")
    return {n for n in found if isinstance(n, str)} if isinstance(found, list) else set()


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _load(keys: Set[str]) -> List[Any]:
    return [json.loads(k) for k in sorted(keys)]


def _join(keys: Set[str]) -> str:
    return ", ".join(sorted(keys))


def _show(value: bool) -> str:
    return "true" if value else "false"
