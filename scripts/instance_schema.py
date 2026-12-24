#!/usr/bin/env python3
"""The instance's values (inventory group_vars) against schemas/instance.schema.json: exit 1 naming each missing key,
unknown key or wrong type, never a value. Imports no module that builds the model, so a bad value is reported here, not as a traceback."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import instance  # noqa: E402
import tenant_model  # noqa: E402
from child_env import isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

ROOT = Path(__file__).resolve().parent.parent


def main():
    from jsonschema import Draft202012Validator
    v = tenant_model.load_vars(*instance.edge_vars_files())
    found = sorted(f"{'.'.join(map(str, e.absolute_path)) or '(root)'}: {e.message if e.validator in ('required', 'additionalProperties') else e.schema.get('description', 'wrong type') if e.validator == 'not' else 'wrong type'}"
                   for e in Draft202012Validator(json.loads((ROOT / "schemas/instance.schema.json").read_text())).iter_errors(v))
    names = [s.get("name") for s in v.get("beszel_systems", []) if isinstance(s, dict)]
    if len(names) != len(set(names)):
        found.append("beszel_systems: duplicate name")
    for line in found:
        print(line)
    print(f"schema: {len(v)} values checked; {len(found)} problems")
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
