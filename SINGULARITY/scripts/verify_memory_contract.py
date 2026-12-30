"""Offline structural checks, not runtime interoperability or a full OAS linter.

Run with jsonschema 4.25.1 and a local copy of
https://spec.openapis.org/oas/3.1/schema/2025-09-15 (raw JSON, pinned below).
No download or registry retrieval. Neither component is a Core dependency.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

from jsonschema import Draft202012Validator as Validator
from referencing import Registry

API = Path(__file__).resolve().parents[1] / "api"
OAS_SHA = "d0a3955182364c7b5fdebfd0583ecad259a870b4a2fe86a1b0fe8785f8224fed"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate object key")
    return obj


def load(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def references(value, document, library, seen):
    if isinstance(value, list):
        for item in value:
            references(item, document, library, seen)
    elif isinstance(value, dict):
        if "$ref" in value:
            ref = value["$ref"]
            file, pointer = ref.split("#")
            require(file in ("", "./schemas/memory-v1.json") and pointer.startswith("/"),
                    "unexpected reference")
            target = library if file else document
            for component in pointer[1:].split("/"):
                target = target[component.replace("~1", "/").replace("~0", "~")]
            require(isinstance(target, (dict, bool)), "invalid reference target")
            seen.add(ref)
        if isinstance(value.get("schema"), dict):
            Validator.check_schema(value["schema"])
        for item in value.values():
            references(item, document, library, seen)


def verify(path):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == OAS_SHA, "unrecognized OAS meta-schema")
    meta = json.loads(data, object_pairs_hook=unique)
    api = load(API / "memory-v1.openapi.yaml")
    library = load(API / "schemas/memory-v1.json")
    examples = load(API / "schemas/examples.json")
    Validator.check_schema(meta)
    Validator.check_schema(library)
    registry = Registry()
    validator = Validator(meta, registry=registry)
    validator.validate(api)
    require(not validator.is_valid(dict(api, info={})), "incomplete info accepted")
    require(not validator.is_valid(dict(api, openapi="2.0")), "invalid major accepted")
    require(api["openapi"] == "3.1.1" and library["$schema"] == api["jsonSchemaDialect"]
            == "https://json-schema.org/draft/2020-12/schema", "version mismatch")
    seen = set()
    references(api, api, library, seen)
    references(library, library, library, set())
    operations = set()
    for route, methods in api["paths"].items():
        for method, op in methods.items():
            require(method in ("get", "post") and op["operationId"] not in operations,
                    "unexpected method or duplicate operation")
            operations.add(op["operationId"])
            require(op.get("security", api["security"]) == [{"Actor": [], "Client": []}],
                    "both credentials required")
            params = op["parameters"]
            require(params.count({"$ref": "#/components/parameters/Offers"}) == 1,
                    "missing or repeated version offers")
            selectors = [p["name"] for p in params if p.get("in") == "path" and p["required"]]
            require(sorted(selectors) == sorted(re.findall(r"\{(\w+)\}", route)),
                    "path selector mismatch")
    require(len(operations) == 19 and examples, "unexpected operation or fixture count")
    for index, fixture in enumerate(examples):
        schema = {"$defs": library["$defs"], "$ref": "#/$defs/" + fixture["schema"]}
        actual = Validator(schema, registry=registry).is_valid(fixture["value"])
        require(actual is fixture["valid"], f"fixture {index} mismatch")
    print(f"PASS {len(operations)} operations, {len(seen)} distinct OAS references, "
          f"{len(examples)} fixtures, two negative OAS controls")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: verify_memory_contract.py PATH_TO_PINNED_OAS_SCHEMA")
    verify(Path(sys.argv[1]))
