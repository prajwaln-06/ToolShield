from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker


class InvalidArguments(ValueError):
    pass


def effective_arguments(arguments: dict, schema: dict) -> dict:
    """Use reviewed top-level defaults for authorization, matching SDK dispatch."""
    defaults = {name: deepcopy(definition["default"]) for name, definition in schema.get("properties", {}).items() if isinstance(definition, dict) and "default" in definition}
    return {**defaults, **arguments}


def strict_schema(schema: dict) -> dict:
    result = deepcopy(schema)
    def close(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and "additionalProperties" not in node:
                node["additionalProperties"] = False
            for value in list(node.values()):
                close(value)
        elif isinstance(node, list):
            for value in node:
                close(value)
    close(result)
    return result


def validate_arguments(arguments: dict, schema: dict) -> None:
    if not isinstance(arguments, dict):
        raise InvalidArguments("Tool arguments must be a JSON object.")
    try:
        encoded = json.dumps(arguments, allow_nan=False)
    except (ValueError, TypeError) as exc:
        raise InvalidArguments("Arguments must be finite JSON values.") from exc
    if len(encoded) > 65536:
        raise InvalidArguments("Tool arguments exceed the 64 KiB limit.")
    errors = sorted(Draft202012Validator(strict_schema(schema), format_checker=FormatChecker()).iter_errors(arguments), key=lambda e: str(e.path))
    if errors:
        # Do not reflect untrusted argument values into error text.
        error = errors[0]
        raise InvalidArguments(f"Arguments do not match the reviewed schema ({error.validator}).")
