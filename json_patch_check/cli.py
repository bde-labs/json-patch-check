from __future__ import annotations

import argparse
import copy
import sys
from typing import List, Optional
from dataclasses import asdict
from .json_io import dumps_json, json_equal, load_strict_json_file
from .json_patch import apply_json_patch, lint_json_patch
from .merge_patch import apply_merge_patch, lint_merge_patch_static
from .models import CheckReport, Finding, InputError
from .pointer import PointerError, evaluate_pointer, parse_pointer

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Validate JSON pointers and patches offline.')
    parser.add_argument('--mode', required=True, choices=('json-patch', 'merge-patch', 'pointer'))
    parser.add_argument('--patch')
    parser.add_argument('--pointer')
    parser.add_argument('--target')
    parser.add_argument('--expected')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true')
    args = parser.parse_args(argv)
    if args.mode == 'pointer':
        if (args.patch is None) == (args.pointer is None): parser.error('pointer mode requires exactly one of --patch and --pointer')
    elif args.patch is None or args.pointer is not None: parser.error('patch mode requires --patch and does not accept --pointer')
    if args.expected is not None and args.target is None: parser.error('--expected requires --target')
    report = CheckReport(args.mode, args.strict)
    try:
        patch = args.pointer
        if args.patch is not None:
            patch, findings = load_strict_json_file(args.patch, 'patch', args.mode == 'json-patch')
            report.findings.extend(findings)
        target = expected = None
        if args.target is not None:
            target, findings = load_strict_json_file(args.target, 'target')
            report.findings.extend(findings)
            report.result = copy.deepcopy(target)
        if args.expected is not None:
            expected, findings = load_strict_json_file(args.expected, 'expected')
            report.findings.extend(findings)
        if args.mode == 'pointer' and not report.findings and not (isinstance(patch, str) or isinstance(patch, list) and patch and all(isinstance(p, str) for p in patch)):
            raise InputError('pointer patch must be a string or non-empty array of strings')
        if not any(f.severity == 'error' for f in report.findings):
            if args.mode == 'json-patch':
                if args.target is None: report.findings.extend(lint_json_patch(patch))
                else:
                    report.applied, report.result, report.failed_op_index, findings = apply_json_patch(target, patch)
                    report.findings.extend(findings)
            elif args.mode == 'merge-patch':
                report.findings.extend(lint_merge_patch_static(patch, target) if args.target is not None else lint_merge_patch_static(patch))
                if args.target is not None and not any(f.severity == 'error' for f in report.findings):
                    report.result = apply_merge_patch(target, patch)
                    report.applied = True
            else:
                values = []
                for pointer in patch if isinstance(patch, list) else [patch]:
                    try:
                        tokens = parse_pointer(pointer, True)
                        if args.target is not None: values.append(copy.deepcopy(evaluate_pointer(target, tokens)))
                    except PointerError as exc:
                        report.findings.append(Finding('error', exc.code, str(exc), path=pointer))
                if args.target is not None and not report.findings:
                    report.result = values if isinstance(patch, list) else values[0]
                    report.applied = True
            if args.expected is not None and report.applied:
                report.matched = json_equal(report.result, expected)
                if not report.matched: report.findings.append(Finding('error', 'expected_mismatch', 'Result does not match expected output'))
    except InputError as exc:
        print('error: ' + str(exc), file=sys.stderr)
        return 2
    except RecursionError:
        report.applied = False
        report.result = target
        report.findings.append(Finding('error', 'nesting_depth_exceeded', 'JSON nesting depth exceeded'))
    data = {'mode': report.mode, 'valid': report.valid, 'applied': report.applied, 'matched': report.matched, 'strict': report.strict, 'failed_op_index': report.failed_op_index, 'findings': [asdict(f) for f in report.findings], 'result': report.result}
    if args.json: print(dumps_json(data, indent=2))
    else:
        errors = sum(f.severity == 'error' for f in report.findings)
        warnings = sum(f.severity == 'warning' for f in report.findings)
        print('%s (%s): errors=%d, warnings=%d, applied=%s, strict=%s' % ('PASS' if report.valid else 'FAIL', report.mode, errors, warnings, str(report.applied).lower(), 'on' if report.strict else 'off'))
        for f in report.findings:
            index = ' op[%d]' % f.op_index if f.op_index is not None else ''
            print('  [%s] %s%s path=%r: %s' % (f.severity.upper(), f.code, index, f.path, f.message))
        if report.matched is not None: print('  expected: ' + ('matched' if report.matched else 'mismatched'))
        if args.target is not None and (report.applied or report.result is not None): print('  result: ' + dumps_json(report.result, sort_keys=True))
    return 0 if report.valid else 1

if __name__ == '__main__':
    sys.exit(main())
