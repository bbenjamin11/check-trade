"""Registre des outils MCP et validation de leurs arguments.

Sous-ensemble de JSON Schema accepté : object / string / integer / number / boolean / array
(d'objets ou de chaînes), enum, bornes, longueurs, champs requis, aucun champ inconnu.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


class ToolError(Exception):
    """Erreur montrée telle quelle au client (paramètre invalide, introuvable…), en anglais."""


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    input_schema: dict
    handler: Callable  # handler(conn, args: dict, ctx: dict) -> dict
    writes: bool = False
    annotations: dict = field(default_factory=dict)

    def describe(self) -> dict:
        hints = {"readOnlyHint": not self.writes, "openWorldHint": False}
        if self.writes:
            hints["destructiveHint"] = False
            hints["idempotentHint"] = True
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {"title": self.title, **hints, **self.annotations},
        }


_TOOLS: dict[str, Tool] = {}


def tool(name: str, title: str, description: str, schema: dict, writes: bool = False):
    """Décorateur : enregistre une fonction comme outil MCP."""
    schema = {"type": "object", "additionalProperties": False, "properties": {}, **schema}

    def deco(fn):
        if name in _TOOLS:
            raise ValueError(f"outil déjà déclaré : {name}")
        _TOOLS[name] = Tool(name, title, description, schema, fn, writes)
        return fn
    return deco


def all_tools() -> list[Tool]:
    _load()
    return list(_TOOLS.values())


def get(name: str) -> Tool | None:
    _load()
    return _TOOLS.get(name)


def _load() -> None:
    from . import tools  # noqa: F401  (les outils s'enregistrent à l'import)


def _value(name: str, spec: dict, value):
    kind = spec.get("type")
    if kind == "string":
        if not isinstance(value, str):
            raise ToolError(f"{name} must be a string")
        value = value.strip()
        if len(value) > spec.get("maxLength", 200):
            raise ToolError(f"{name} is too long")
        if len(value) < spec.get("minLength", 0):
            raise ToolError(f"{name} is too short")
    elif kind in ("integer", "number"):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or (kind == "integer" and not isinstance(value, int)):
            raise ToolError(f"{name} must be {'an integer' if kind == 'integer' else 'a number'}")
        if "minimum" in spec and value < spec["minimum"]:
            raise ToolError(f"{name} must be >= {spec['minimum']}")
        if "maximum" in spec and value > spec["maximum"]:
            raise ToolError(f"{name} must be <= {spec['maximum']}")
    elif kind == "boolean":
        if not isinstance(value, bool):
            raise ToolError(f"{name} must be a boolean")
    elif kind == "array":
        if not isinstance(value, list):
            raise ToolError(f"{name} must be an array")
        if len(value) > spec.get("maxItems", 100) or len(value) < spec.get("minItems", 0):
            raise ToolError(f"{name} must have between {spec.get('minItems', 0)} and {spec.get('maxItems', 100)} items")
        items = spec.get("items", {})
        if items.get("type") == "object":
            return [validate(items, v, f"{name}[{i}]") for i, v in enumerate(value)]
        return [_value(f"{name}[{i}]", items, v) for i, v in enumerate(value)]
    else:  # pragma: no cover - erreur de déclaration
        raise ToolError(f"unsupported type for {name}")
    if "enum" in spec and value not in spec["enum"]:
        raise ToolError(f"{name} must be one of: {', '.join(map(str, spec['enum']))}")
    return value


def validate(schema: dict, args, where: str = "arguments") -> dict:
    """Arguments → dict propre (valeurs par défaut appliquées), ou ToolError."""
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolError(f"{where} must be an object")
    props = schema.get("properties", {})
    unknown = sorted(set(args) - set(props))
    if unknown:
        raise ToolError(f"unknown argument(s) in {where}: {', '.join(unknown)}")
    for name in schema.get("required", []):
        if args.get(name) is None:
            raise ToolError(f"missing argument: {name}")
    clean = {}
    for name, spec in props.items():
        value = args.get(name)
        if value is None:
            if "default" in spec:
                clean[name] = spec["default"]
            continue
        clean[name] = _value(name, spec, value)
    return clean
