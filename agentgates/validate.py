"""A small validator for the part of JSON Schema that gate.schema.json uses.

It reads the schema it is given and does not hard-code any field. A schema
keyword that it does not know raises ValueError, so a schema can never be
silently under-checked.
"""

import json
import re

# Keywords that are checked.
CHECKED = {
    "type", "required", "properties", "additionalProperties", "enum",
    "pattern", "items", "minItems", "minLength", "minimum",
}
# Keywords that only describe the schema and are ignored.
ANNOTATIONS = {"$schema", "$id", "title", "description"}


def load_schema(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _type_ok(value, name):
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        if isinstance(value, bool):
            return False
        # JSON Schema 2020-12 counts a number with no fraction (1.0) as an integer.
        return isinstance(value, int) or (isinstance(value, float) and value.is_integer())
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "null":
        return value is None
    raise ValueError("unsupported type name: " + str(name))


def _same(a, b):
    # False must not equal 0, so the types have to match as well.
    return type(a) is type(b) and a == b


def validate(instance, schema, path="$"):
    """Return a list of error strings. An empty list means the instance is valid."""
    unknown = set(schema) - CHECKED - ANNOTATIONS
    if unknown:
        raise ValueError("unsupported schema keyword: " + ", ".join(sorted(unknown)))

    errors = []
    if "type" in schema and not _type_ok(instance, schema["type"]):
        return [path + ": expected " + schema["type"]]

    if "enum" in schema and not any(_same(instance, option) for option in schema["enum"]):
        errors.append(path + ": value is not one of the allowed values")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(path + ": text is shorter than " + str(schema["minLength"]))
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(path + ": text does not match the pattern")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(path + ": value is below " + str(schema["minimum"]))

    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(path + ": missing field " + key)
        properties = schema.get("properties", {})
        for key, value in instance.items():
            if key in properties:
                errors.extend(validate(value, properties[key], path + "." + key))
            elif schema.get("additionalProperties") is False:
                errors.append(path + ": unknown field " + key)

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(path + ": fewer than " + str(schema["minItems"]) + " items")
        if "items" in schema:
            for index, item in enumerate(instance):
                errors.extend(validate(item, schema["items"], path + "[" + str(index) + "]"))

    return errors
