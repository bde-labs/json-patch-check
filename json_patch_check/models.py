from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Optional

class InputError(Exception):
    pass

@dataclass
class Finding:
    severity: str
    code: str
    message: str
    op_index: Optional[int] = None
    path: str = ""

@dataclass
class CheckReport:
    mode: str
    strict: bool = False
    applied: bool = False
    matched: Optional[bool] = None
    failed_op_index: Optional[int] = None
    findings: List[Finding] = field(default_factory=list)
    result: Any = None

    @property
    def valid(self) -> bool:
        return not any(f.severity == 'error' or (self.strict and f.severity == 'warning') for f in self.findings)
