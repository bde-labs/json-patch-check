from __future__ import annotations

import json
import math
from decimal import Decimal, DecimalException
from typing import Any, List, Tuple
from .models import Finding, InputError

MAX_DEPTH = 128

class _RawObject:
    def __init__(self, pairs):
        self.pairs = pairs

def encode_pointer_token(tok: str) -> str:
    return tok.replace('~', '~0').replace('/', '~1')

def format_pointer(tokens: Tuple[str, ...]) -> str:
    return ''.join('/' + encode_pointer_token(str(token)) for token in tokens)

def _parse_json_float(token: str) -> Decimal:
    try:
        value = Decimal(token)
    except DecimalException as exc:
        raise InputError('JSON number out of supported Decimal range: ' + token) from exc
    if not value.is_finite():
        raise InputError('Non-finite JSON number: ' + token)
    return value

def loads_strict_json(text: str, source: str = 'input', patch_array_root: bool = False) -> Tuple[Any, List[Finding]]:
    def constant(value):
        raise InputError('Invalid JSON constant: ' + value)
    try:
        raw = json.loads(text, object_pairs_hook=_RawObject, parse_constant=constant, parse_float=_parse_json_float)
    except RecursionError:
        return None, [Finding('error', 'nesting_depth_exceeded', 'JSON nesting depth exceeded')]
    except (json.JSONDecodeError, ValueError, DecimalException) as exc:
        raise InputError('Invalid JSON: ' + str(exc)) from exc
    findings = []
    def unwrap(value, tokens=(), depth=0, op_index=None):
        if depth > MAX_DEPTH:
            findings.append(Finding('error', 'nesting_depth_exceeded', 'JSON nesting depth exceeded', op_index, format_pointer(tokens)))
            return None
        if isinstance(value, _RawObject):
            result = {}
            for key, child in value.pairs:
                path = format_pointer(tokens + (key,))
                if key in result:
                    findings.append(Finding('error', 'duplicate_object_key', "Duplicate object key %r at %s in %s" % (key, path, source), op_index, path))
                result[key] = unwrap(child, tokens + (key,), depth + 1, op_index)
            return result
        if isinstance(value, list):
            return [unwrap(child, tokens + (str(i),), depth + 1, i if patch_array_root and depth == 0 else op_index) for i, child in enumerate(value)]
        return value
    try:
        return unwrap(raw), findings
    except RecursionError:
        return None, [Finding('error', 'nesting_depth_exceeded', 'JSON nesting depth exceeded')]

def load_strict_json_file(path: str, source: str = 'input', patch_array_root: bool = False) -> Tuple[Any, List[Finding]]:
    try:
        with open(path, encoding='utf-8') as handle:
            return loads_strict_json(handle.read(), source, patch_array_root)
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(str(exc)) from exc

def json_equal(a: Any, b: Any, depth: int = 0) -> bool:
    if depth > MAX_DEPTH:
        raise RecursionError('JSON nesting depth exceeded')
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float, Decimal)) and isinstance(b, (int, float, Decimal)):
        a_finite = a.is_finite() if isinstance(a, Decimal) else math.isfinite(a) if isinstance(a, float) else True
        b_finite = b.is_finite() if isinstance(b, Decimal) else math.isfinite(b) if isinstance(b, float) else True
        if not (a_finite and b_finite):
            return False
        if isinstance(a, Decimal) and isinstance(b, float):
            return a == Decimal(str(b))
        if isinstance(a, float) and isinstance(b, Decimal):
            return Decimal(str(a)) == b
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(json_equal(x, y, depth + 1) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k], depth + 1) for k in a)
    return False


def check_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise RecursionError('JSON nesting depth exceeded')
    if isinstance(value, dict):
        for child in value.values():
            check_depth(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            check_depth(child, depth + 1)

def dumps_json(value: Any, indent: int = 0, sort_keys: bool = False) -> str:
    """Serialize JSON values, including exact decimal numbers, without constants."""
    def encode(item: Any, level: int) -> str:
        if isinstance(item, Decimal):
            if not item.is_finite():
                raise ValueError('Non-finite JSON number')
            return str(item)
        if isinstance(item, (list, dict)):
            entries = list(item.items()) if isinstance(item, dict) else list(enumerate(item))
            if sort_keys and isinstance(item, dict):
                entries.sort(key=lambda pair: pair[0])
            opening, closing = ('{', '}') if isinstance(item, dict) else ('[', ']')
            parts = [(json.dumps(key, ensure_ascii=True) + ': ' if isinstance(item, dict) else '') + encode(child, level + 1) for key, child in entries]
            if not parts:
                return opening + closing
            if indent:
                return opening + '\n' + ' ' * (indent * (level + 1)) + (',\n' + ' ' * (indent * (level + 1))).join(parts) + '\n' + ' ' * (indent * level) + closing
            return opening + ', '.join(parts) + closing
        return json.dumps(item, ensure_ascii=True, allow_nan=False)
    return encode(value, 0)
