# json-patch-check

Validate JSON Pointers and patches offline before applying them to JSON documents.

[![Checks](https://github.com/bde-labs/json-patch-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/json-patch-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

From a checkout, try the included examples:

```sh
uvx --from git+https://github.com/bde-labs/json-patch-check json-patch-check --mode json-patch --patch samples/valid_patch.json --target samples/config_target.json --expected samples/expected_config.json
pipx install git+https://github.com/bde-labs/json-patch-check
python3 -B -m json_patch_check --mode json-patch --patch samples/valid_patch.json --target samples/config_target.json --expected samples/expected_config.json
```

The first and third commands print:

```text
PASS (json-patch): errors=0, warnings=0, applied=true, strict=off
  expected: matched
  result: {"features": ["search", "cache", "metrics"], "labels": {"env/tier": "staging", "note~1": "ready"}, "replicas": 4, "service": "catalog-api"}
```

Resolve multiple pointers:

```sh
python3 -B -m json_patch_check --mode pointer --patch samples/rfc6901_pointers.json --target samples/config_target.json
```

```text
PASS (pointer): errors=0, warnings=0, applied=true, strict=off
  result: ["catalog-api", "search", "staging", "draft"]
```

## What it checks

The tool checks RFC 6901 pointer syntax and URI fragments, RFC 6902 patch structure and atomic execution, and RFC 7396 merge patch behavior. It rejects duplicate object keys and non-standard JSON constants. Merge patch hazards and unrecognized operation members produce warnings. Use `--strict` to make warnings fail, `--json` for a machine-readable report, and `--expected` to compare a result with an expected JSON document. Without a target, it checks syntax and structure only.

Exit status is 0 for a valid report, 1 for findings that fail the check, and 2 for input or usage errors. The library exports the parsing, linting, and execution functions from `json_patch_check`.

## Scope and non-goals

This is an offline simulator. It does not modify input files, fetch remote documents, validate application schemas, or guarantee that a patch is appropriate for an application. JSON nesting is limited to 128 levels.

## Contributing

Run `bash check` from the project directory. The checks use only the Python standard library.

Questions and ideas are welcome in [Discussions](https://github.com/bde-labs/json-patch-check/discussions). Report bugs in [Issues](https://github.com/bde-labs/json-patch-check/issues).
