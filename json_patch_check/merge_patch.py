from __future__ import annotations

import copy
from typing import Any, List
from .json_io import MAX_DEPTH, format_pointer
from .models import Finding

_MISSING = object()

def lint_merge_patch_static(patch: Any, target: Any = _MISSING) -> List[Finding]:
    findings = []
    static = target is _MISSING
    def visit(p, t, tokens, depth):
        if depth > MAX_DEPTH: raise RecursionError('JSON nesting depth exceeded')
        path = format_pointer(tokens)
        def warn(code, message): findings.append(Finding('warning', code, message, path=path))
        if isinstance(p, dict):
            if not static and t is not _MISSING and not isinstance(t, dict):
                warn('merge_non_object_target_replaced', 'Merge patch object at %s replaces non-object target' % path)
            for key, value in p.items():
                child = t.get(key, _MISSING) if isinstance(t, dict) else _MISSING
                if value is None:
                    childpath = format_pointer(tokens + (key,))
                    action = 'deletes existing key' if child is not _MISSING else 'deletes or omits key'
                    findings.append(Finding('warning', 'merge_null_deletes_key', 'Merge patch null at %s %s (cannot set explicit null)' % (childpath, action), path=childpath))
                else: visit(value, child, tokens + (key,), depth + 1)
        else:
            if isinstance(p, list) and (static or isinstance(t, list)):
                warn('merge_array_replaced_whole', 'Merge patch array at %s replaces entire target array wholesale' % path)
            if (static and not tokens) or (not static and isinstance(t, dict)):
                warn('merge_object_replaced_by_non_object', 'Merge patch at %s replaces an object with a non-object' % path)
    try: visit(patch, target, (), 0)
    except RecursionError: findings.append(Finding('error', 'nesting_depth_exceeded', 'JSON nesting depth exceeded'))
    return findings

def _check_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH: raise RecursionError('JSON nesting depth exceeded')
    if isinstance(value, dict):
        for child in value.values(): _check_depth(child, depth + 1)
    elif isinstance(value, list):
        for child in value: _check_depth(child, depth + 1)

def apply_merge_patch(target: Any, patch: Any, depth: int = 0) -> Any:
    if depth == 0:
        _check_depth(target)
        _check_depth(patch)
    if depth > MAX_DEPTH: raise RecursionError('JSON nesting depth exceeded')
    if not isinstance(patch, dict): return copy.deepcopy(patch)
    result = copy.deepcopy(target) if isinstance(target, dict) else {}
    for key, value in patch.items():
        if value is None: result.pop(key, None)
        else: result[key] = apply_merge_patch(result.get(key), value, depth + 1)
    return result
