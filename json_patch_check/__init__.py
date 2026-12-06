from __future__ import annotations

from .models import CheckReport, Finding, InputError
from .json_io import MAX_DEPTH, encode_pointer_token, format_pointer, json_equal, load_strict_json_file, loads_strict_json
from .pointer import PointerError, evaluate_pointer, parse_array_index, parse_pointer
from .json_patch import apply_json_patch, is_proper_prefix, lint_json_patch
from .merge_patch import apply_merge_patch, lint_merge_patch_static
