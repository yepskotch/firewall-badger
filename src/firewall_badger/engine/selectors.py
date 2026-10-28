"""Path selectors and condition evaluation for ``config`` rule checks.

Paths resolve over the normalized model (dataclasses) and plain dicts stored
in ``Device.extra`` (e.g. ``config.deviceconfig.system.service.snmp-version``
for PAN-OS, ``ssh.any_source`` for FTD CLI).

Path syntax:
  ``a.b.c``            nested attribute/dict-key access
  ``a.*.c``            ``*`` iterates a list or dict's values
  ``a[name=snmp].c``   segment filter: keep list items / dict values whose
                       ``name`` attribute equals ``snmp`` (comma-separated
                       predicates are ANDed)

Operators evaluate against every resolved value; by default a check passes
when *any* value matches (``quantifier: any``); ``quantifier: all`` requires
all resolved values to match.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from ..rules.loader import Condition

_MISSING = object()

_SEGMENT_RE = re.compile(r"^([^\.\[\]]+|\*)(?:\[(.+?)\])?$")

_RE_VERSION_OP = re.compile(r"^version_(lt|lte|gt|gte)$")


def _get(obj: Any, name: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, _MISSING)
    if hasattr(obj, "__dataclass_fields__"):
        return getattr(obj, name, _MISSING)
    return _MISSING


def _pred_ok(value: Any, pred: str) -> bool:
    for pair in pred.split(","):
        if "=" not in pair:
            return False
        key, _, expected = pair.partition("=")
        got = _get(value, key.strip())
        if got is _MISSING or not eq_values(got, expected.strip()):
            return False
    return True


def resolve_path(root: Any, path: str) -> list[Any]:
    values: list[Any] = [root]
    for seg in path.split("."):
        seg = seg.strip()
        if not seg:
            continue
        m = _SEGMENT_RE.match(seg)
        if not m:
            raise ValueError(f"invalid path segment {seg!r} in {path!r}")
        name, pred = m.group(1), m.group(2)
        nxt: list[Any] = []
        for v in values:
            if v is None:
                continue
            if name == "*":
                if isinstance(v, dict):
                    nxt.extend(v.values())
                elif isinstance(v, (list, tuple)):
                    nxt.extend(v)
            else:
                got = _get(v, name)
                if got is not _MISSING:
                    nxt.append(got)
        values = nxt
        if pred is not None:
            values = [v for v in values if _pred_ok(v, pred)]
    return [v for v in values if v is not None]


# --------------------------------------------------------------------------- #
# value normalization / comparison
# --------------------------------------------------------------------------- #

def norm_scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v).strip()


def _try_float(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    try:
        return float(s)
    except ValueError:
        return None


def eq_values(a: Any, b: Any) -> bool:
    fa, fb = _try_float(a), _try_float(b)
    if fa is not None and fb is not None:
        return fa == fb
    return norm_scalar(a).lower() == norm_scalar(b).lower()


def truthy(v: Any) -> bool:
    if isinstance(v, (list, tuple, dict)):
        return len(v) > 0
    if isinstance(v, str):
        return bool(v.strip())
    if isinstance(v, bool):
        return v
    if v is None:
        return False
    return True


def as_list(v: Any) -> list[Any]:
    if isinstance(v, (list, tuple)):
        return list(v)
    return [v]


# --------------------------------------------------------------------------- #
# operators
# --------------------------------------------------------------------------- #

def _op_exists(vals: list[Any], expected: Any, quantifier: str) -> bool:
    return any(truthy(v) for v in vals)


def _op_not_exists(vals: list[Any], expected: Any, quantifier: str) -> bool:
    return not any(truthy(v) for v in vals)


def _op_equals(vals: list[Any], expected: Any, quantifier: str) -> bool:
    test = lambda v: eq_values(v, expected)  # noqa: E731
    return _quantify(vals, test, quantifier, default_all=False)


def _op_not_equals(vals: list[Any], expected: Any, quantifier: str) -> bool:
    if not vals:
        return False
    return all(not eq_values(v, expected) for v in vals)


def _op_in(vals: list[Any], expected: Any, quantifier: str) -> bool:
    options = as_list(expected)
    return any(any(eq_values(v, opt) for opt in options) for v in vals)


def _op_not_in(vals: list[Any], expected: Any, quantifier: str) -> bool:
    if not vals:
        return False
    options = as_list(expected)
    return all(not any(eq_values(v, opt) for opt in options) for v in vals)


def _op_contains(vals: list[Any], expected: Any, quantifier: str) -> bool:
    options = [norm_scalar(o).lower() for o in as_list(expected)]

    def test(v: Any) -> bool:
        if isinstance(v, (list, tuple, dict)):
            items = v if not isinstance(v, dict) else v.values()
            return any(any(eq_values(item, opt) for opt in options) for item in items)
        s = norm_scalar(v).lower()
        return any(opt and opt in s for opt in options)

    return _quantify(vals, test, quantifier, default_all=False)


def _op_regex(vals: list[Any], expected: Any, quantifier: str) -> bool:
    rx = re.compile(str(expected))

    def test(v: Any) -> bool:
        if isinstance(v, (list, tuple, dict)):
            return False
        return rx.search(norm_scalar(v)) is not None

    return _quantify(vals, test, quantifier, default_all=False)


def _version_op(op: str) -> Callable[[list[Any], Any, str], bool]:
    import importlib

    cve = importlib.import_module("firewall_badger.engine.cve")

    def fn(vals: list[Any], expected: Any, quantifier: str) -> bool:
        exp = cve.try_parse_version(str(expected))
        if exp is None:
            return False

        def test(v: Any) -> bool:
            p = cve.try_parse_version(str(v))
            if p is None:
                return False
            p, exp2 = cve._pad(p, exp)
            if op == "lt":
                return p < exp2
            if op == "lte":
                return p <= exp2
            if op == "gt":
                return p > exp2
            return p >= exp2

        return _quantify(vals, test, quantifier, default_all=False)

    return fn


def _quantify(
    vals: list[Any], test: Callable[[Any], bool], quantifier: str, default_all: bool
) -> bool:
    if not vals:
        return False
    if quantifier == "all" or default_all:
        return all(test(v) for v in vals)
    return any(test(v) for v in vals)


OPERATORS: dict[str, Callable[[list[Any], Any, str], bool]] = {
    "exists": _op_exists,
    "not_exists": _op_not_exists,
    "equals": _op_equals,
    "not_equals": _op_not_equals,
    "in": _op_in,
    "not_in": _op_not_in,
    "contains": _op_contains,
    "regex": _op_regex,
    "version_lt": _version_op("lt"),
    "version_lte": _version_op("lte"),
    "version_gt": _version_op("gt"),
    "version_gte": _version_op("gte"),
}


# --------------------------------------------------------------------------- #
# condition evaluation
# --------------------------------------------------------------------------- #

def eval_condition(cond: Condition, root: Any) -> bool:
    if cond.is_group:
        if cond.all and not all(eval_condition(c, root) for c in cond.all):
            return False
        if cond.any_of and not any(eval_condition(c, root) for c in cond.any_of):
            return False
        return bool(cond.all or cond.any_of)
    op = cond.operator or ""
    fn = OPERATORS.get(op)
    if fn is None:
        raise ValueError(f"unknown operator {op!r}")
    return fn(resolve_path(root, cond.path or ""), cond.value, cond.quantifier)


def describe_condition(cond: Condition) -> str:
    return cond.describe()
