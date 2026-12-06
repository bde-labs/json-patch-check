from __future__ import annotations

import re
import string
from typing import Any, Sequence, Tuple
from urllib.parse import unquote_to_bytes
from .models import Finding

ARRAY_INDEX_RE = re.compile(r'^(?:0|[1-9][0-9]*)$', re.ASCII)
_ALLOWED = set(string.ascii_letters + string.digits + "-._~!$&'()*+,;=:@/?")
_HEX = set(string.hexdigits)

class PointerError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code

def parse_array_index(token: str) -> int:
    if token == '-':
        raise PointerError('dash_index_not_allowed', "Dash is not allowed here")
    if not ARRAY_INDEX_RE.fullmatch(token):
        raise PointerError('invalid_array_index', 'Invalid array index: ' + token)
    try:
        return int(token)
    except ValueError:
        raise PointerError('array_index_out_of_bounds', 'Array index out of bounds')

def parse_pointer(pointer_str: str, allow_uri_fragment: bool = False) -> Tuple[str, ...]:
    if allow_uri_fragment and pointer_str.startswith('#'):
        fragment = pointer_str[1:]
        i = 0
        while i < len(fragment):
            char = fragment[i]
            if char == '%':
                if i + 2 >= len(fragment) or fragment[i + 1] not in _HEX or fragment[i + 2] not in _HEX:
                    raise PointerError('invalid_uri_percent_encoding', 'Invalid URI percent encoding')
                i += 3
            elif char not in _ALLOWED:
                raise PointerError('invalid_uri_fragment_char', 'Invalid URI fragment character')
            else:
                i += 1
        try:
            pointer_str = unquote_to_bytes(fragment).decode('utf-8')
        except UnicodeDecodeError as exc:
            raise PointerError('invalid_uri_utf8', 'Invalid UTF-8 in URI fragment') from exc
    if pointer_str == '':
        return ()
    if not pointer_str.startswith('/'):
        raise PointerError('invalid_pointer_prefix', 'Pointer must start with /')
    tokens = []
    for raw in pointer_str[1:].split('/'):
        decoded = ''
        i = 0
        while i < len(raw):
            if raw[i] == '~':
                if i + 1 == len(raw) or raw[i + 1] not in '01':
                    raise PointerError('invalid_tilde_escape', 'Invalid tilde escape')
                decoded += '~' if raw[i + 1] == '0' else '/'
                i += 2
            else:
                decoded += raw[i]
                i += 1
        tokens.append(decoded)
    return tuple(tokens)

def evaluate_pointer(target: Any, tokens: Sequence[str]) -> Any:
    for token in tokens:
        if isinstance(target, dict):
            if token not in target:
                raise PointerError('path_not_found', 'Path not found')
            target = target[token]
        elif isinstance(target, list):
            index = parse_array_index(token)
            if index >= len(target):
                raise PointerError('array_index_out_of_bounds', 'Array index out of bounds')
            target = target[index]
        else:
            raise PointerError('invalid_target_container', 'Cannot traverse a scalar')
    return target
