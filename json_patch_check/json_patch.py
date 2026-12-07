from __future__ import annotations

import copy
from typing import Any, List, Optional, Sequence, Tuple
from .models import Finding
from .json_io import check_depth, format_pointer, json_equal
from .pointer import PointerError, evaluate_pointer, parse_array_index, parse_pointer

def is_proper_prefix(a: Sequence[str], b: Sequence[str]) -> bool:
    return len(a) < len(b) and tuple(b[:len(a)]) == tuple(a)

def lint_json_patch(patch: Any) -> List[Finding]:
    findings = []
    def error(code, message, i=None, path=''):
        findings.append(Finding('error', code, message, i, path))
    if not isinstance(patch, list):
        error('patch_not_array', 'Patch must be an array')
        return findings
    for i, op in enumerate(patch):
        if not isinstance(op, dict):
            error('op_not_object', 'Operation must be an object', i, format_pointer((str(i),)))
            continue
        name = op.get('op')
        if 'op' not in op: error('missing_op', 'Missing op', i)
        elif not isinstance(name, str): error('invalid_op_type', 'Operation name must be a string', i)
        elif name not in ('add', 'remove', 'replace', 'move', 'copy', 'test'): error('unsupported_op', 'Unsupported operation', i)
        path = None
        if 'path' not in op: error('missing_path', 'Missing path', i)
        elif not isinstance(op['path'], str): error('invalid_path_type', 'Path must be a string', i)
        else:
            try: path = parse_pointer(op['path'])
            except PointerError as exc: error(exc.code, str(exc), i, op['path'])
        if name in ('add', 'replace', 'test') and 'value' not in op:
            error('missing_value', 'Missing value', i)
        source = None
        if name in ('move', 'copy'):
            if 'from' not in op: error('missing_from', 'Missing from', i)
            elif not isinstance(op['from'], str): error('invalid_from_type', 'From must be a string', i)
            else:
                try: source = parse_pointer(op['from'])
                except PointerError as exc: error(exc.code, str(exc), i, op['from'])
            if name == 'move' and source is not None and path is not None and is_proper_prefix(source, path):
                error('move_into_child', 'Cannot move into a child', i, op['path'])
        if isinstance(name, str) and name in ('add', 'remove', 'replace', 'move', 'copy', 'test'):
            allowed = {'op', 'path'} | ({'value'} if name in ('add', 'replace', 'test') else {'from'} if name in ('move', 'copy') else set())
            for key in op.keys() - allowed:
                findings.append(Finding('warning', 'unrecognized_op_member', 'Unrecognized operation member %r' % key, i, format_pointer((str(i), key))))
    return findings

def _remove(root: Any, tokens: Sequence[str]) -> Any:
    if not tokens: raise PointerError('cannot_remove_root', 'Cannot remove root')
    parent = evaluate_pointer(root, tokens[:-1])
    key = tokens[-1]
    if isinstance(parent, dict):
        if key not in parent: raise PointerError('path_not_found', 'Path not found')
        return parent.pop(key)
    if isinstance(parent, list):
        index = parse_array_index(key)
        if index >= len(parent): raise PointerError('array_index_out_of_bounds', 'Array index out of bounds')
        return parent.pop(index)
    raise PointerError('invalid_target_container', 'Cannot traverse a scalar')

def _add(root: Any, tokens: Sequence[str], value: Any) -> Any:
    value = copy.deepcopy(value)
    if not tokens: return value
    parent = evaluate_pointer(root, tokens[:-1])
    key = tokens[-1]
    if isinstance(parent, dict): parent[key] = value
    elif isinstance(parent, list):
        index = len(parent) if key == '-' else parse_array_index(key)
        if index > len(parent): raise PointerError('array_index_out_of_bounds', 'Array index out of bounds')
        parent.insert(index, value)
    else: raise PointerError('invalid_target_container', 'Cannot traverse a scalar')
    return root

def apply_json_patch(target: Any, patch: Any) -> Tuple[bool, Any, Optional[int], List[Finding]]:
    findings = lint_json_patch(patch)
    if any(f.severity == 'error' for f in findings): return False, copy.deepcopy(target), None, findings
    working = copy.deepcopy(target)
    for i, op in enumerate(patch):
        name, path = op['op'], op['path']
        tokens = parse_pointer(path)
        try:
            if name == 'add': working = _add(working, tokens, op['value'])
            elif name == 'remove': _remove(working, tokens)
            elif name == 'replace':
                if tokens: _remove(working, tokens)
                working = _add(working, tokens, op['value'])
            elif name == 'move':
                source = parse_pointer(op['from'])
                if source or tokens:
                    value = _remove(working, source)
                    working = _add(working, tokens, value)
            elif name == 'copy': working = _add(working, tokens, evaluate_pointer(working, parse_pointer(op['from'])))
            elif name == 'test' and not json_equal(evaluate_pointer(working, tokens), op['value']):
                raise PointerError('test_failed', "Operation %d (test) value mismatch at %r" % (i, path))
            check_depth(working)
        except (PointerError, RecursionError) as exc:
            code = exc.code if isinstance(exc, PointerError) else 'nesting_depth_exceeded'
            findings.append(Finding('error', code, str(exc), i, path))
            return False, copy.deepcopy(target), i, findings
    return True, working, None, findings
