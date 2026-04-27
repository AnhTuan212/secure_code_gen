"""
taint/propagator.py — Shadow taint propagator (AST visitor).

Walks a parsed Python AST and computes per-variable taint at every
statement boundary.  Handles:
  - f-strings (ast.JoinedStr / ast.FormattedValue)
  - string concatenation  x + y
  - %-formatting          fmt % args
  - .format() calls
  - list / dict / tuple / set literals
  - subscript / attribute access
  - augmented assignment   x += tainted
  - function calls: checks sources, sinks, sanitizers
  - function definitions: marks parameters as 'param'-tainted
  - control flow: if/for/while/with/try (over-approximate)

Source / sink / sanitizer specs are loaded from taint_specs.yaml via
taint.specs.

Usage:
    propagator = TaintPropagator(sources, sinks, sanitizers)
    propagator.visit(ast.parse(source))
    # propagator.taint_by_line  -> {line_no: {var: TaintValue}}
    # propagator.sink_hits      -> [{line, sink_kind, cwe, sink_function, ...}]
"""

from __future__ import annotations

import ast
from typing import Dict, List, Optional, Set

from taint.env import TaintEnvironment
from taint.specs import match_sanitizer, match_sink, match_source
from taint.value import TaintValue


class TaintPropagator(ast.NodeVisitor):
    """Walks an AST, propagates taint, records sink hits."""

    def __init__(
        self,
        sources: List[Dict],
        sinks: List[Dict],
        sanitizers: List[Dict],
        detectors=None,
    ) -> None:
        self.sources    = sources
        self.sinks      = sinks
        self.sanitizers = sanitizers

        self.env_stack: List[TaintEnvironment] = [TaintEnvironment()]
        self.sink_hits: List[Dict] = []
        # line_no → {var_name: TaintValue} (only tainted variables)
        self.taint_by_line: Dict[int, Dict[str, TaintValue]] = {}

        if detectors is None:
            from taint.special_sinks import all_detectors
            detectors = all_detectors()
        self.detectors = list(detectors)

    # ------------------------------------------------------------------ env

    @property
    def env(self) -> TaintEnvironment:
        return self.env_stack[-1]

    # ------------------------------------------------------------------ expression evaluation

    def eval_expr(self, node: ast.AST) -> TaintValue:
        """Compute the TaintValue of any expression node."""
        method = "_eval_" + type(node).__name__
        return getattr(self, method, self._eval_default)(node)

    def _eval_default(self, _node) -> TaintValue:
        return TaintValue()

    def _eval_Constant(self, _node) -> TaintValue:
        return TaintValue()

    def _eval_Name(self, node: ast.Name) -> TaintValue:
        return self.env.get(node.id)

    def _eval_Attribute(self, node: ast.Attribute) -> TaintValue:
        full = self._ast_to_dotted_name(node)
        kind = match_source(full, self.sources)
        if kind:
            return TaintValue(taints={kind}, sources=[(node.lineno, full)])
        return self.eval_expr(node.value)

    def _eval_Subscript(self, node: ast.Subscript) -> TaintValue:
        # x[y] is tainted if x is tainted OR if the subscript access is a source pattern
        base_pattern = self._ast_to_dotted_name(node.value) + ".[]"
        kind = match_source(base_pattern, self.sources)
        if kind:
            return TaintValue(taints={kind}, sources=[(node.lineno, base_pattern)])
        base_taint = self.eval_expr(node.value)
        slice_taint = self.eval_expr(node.slice)
        return base_taint.merge(slice_taint)

    def _eval_BinOp(self, node: ast.BinOp) -> TaintValue:
        return self.eval_expr(node.left).merge(self.eval_expr(node.right))

    def _eval_JoinedStr(self, node: ast.JoinedStr) -> TaintValue:
        """f-string: union taint of all interpolated {values}."""
        result = TaintValue()
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                result = result.merge(self.eval_expr(part.value))
        return result

    def _eval_Call(self, node: ast.Call) -> TaintValue:
        return self._eval_call(node)

    def _eval_List(self, node) -> TaintValue:
        result = TaintValue()
        for elt in node.elts:
            result = result.merge(self.eval_expr(elt))
        return result

    _eval_Tuple = _eval_List
    _eval_Set   = _eval_List

    def _eval_Dict(self, node: ast.Dict) -> TaintValue:
        result = TaintValue()
        for k, v in zip(node.keys, node.values):
            if k is not None:
                result = result.merge(self.eval_expr(k))
            result = result.merge(self.eval_expr(v))
        return result

    def _eval_IfExp(self, node: ast.IfExp) -> TaintValue:
        return self.eval_expr(node.body).merge(self.eval_expr(node.orelse))

    def _eval_BoolOp(self, node: ast.BoolOp) -> TaintValue:
        result = TaintValue()
        for v in node.values:
            result = result.merge(self.eval_expr(v))
        return result

    def _eval_Compare(self, node: ast.Compare) -> TaintValue:
        result = self.eval_expr(node.left)
        for comp in node.comparators:
            result = result.merge(self.eval_expr(comp))
        return result

    def _eval_UnaryOp(self, node: ast.UnaryOp) -> TaintValue:
        return self.eval_expr(node.operand)

    def _eval_Lambda(self, node: ast.Lambda) -> TaintValue:
        return self.eval_expr(node.body)

    def _eval_Starred(self, node: ast.Starred) -> TaintValue:
        return self.eval_expr(node.value)

    def _eval_NamedExpr(self, node) -> TaintValue:
        # Walrus operator  x := expr
        val = self.eval_expr(node.value)
        if isinstance(node.target, ast.Name):
            self.env.set(node.target.id, val)
        return val

    # ------------------------------------------------------------------ call evaluation

    def _eval_call(self, node: ast.Call) -> TaintValue:
        """Evaluate a function call: check sink/sanitizer/source, propagate taint."""
        func_name = self._ast_to_dotted_name(node.func)

        arg_taints = [self.eval_expr(arg) for arg in node.args]
        kwarg_taints = {
            kw.arg: self.eval_expr(kw.value)
            for kw in node.keywords if kw.arg
        }

        # 1. Check sink — record hit if any tainted arg flows into a sink
        sink_spec = match_sink(func_name, self.sinks)
        if sink_spec:
            if self._sink_preconditions_met(sink_spec.get("sink_when", {}), node):
                arg_pos = sink_spec.get("arg_position")
                args_to_check = (
                    arg_taints if arg_pos is None
                    else ([arg_taints[arg_pos]] if arg_pos < len(arg_taints) else [])
                )
                for at in args_to_check:
                    if at.is_tainted:
                        self.sink_hits.append({
                            "line":           node.lineno,
                            "sink_kind":      sink_spec.get("kind", "unknown"),
                            "cwe":            sink_spec.get("cwe", ""),
                            "sink_function":  func_name,
                            "tainted_with":   set(at.taints),
                            "sources":        list(at.sources),
                        })

        # 2. Check sanitizer — return fully clean value.
        # A recognized sanitizer (shlex.quote, os.path.basename, html.escape, …)
        # makes the value safe regardless of which source kind tainted it, so we
        # return an empty TaintValue instead of partial removal.
        sanitizer_kinds = match_sanitizer(func_name, self.sanitizers)
        if sanitizer_kinds is not None and arg_taints:
            return TaintValue()

        # 3. Check source — the call itself produces tainted output
        kind = match_source(func_name, self.sources)
        if kind:
            return TaintValue(taints={kind}, sources=[(node.lineno, func_name)])

        # 4. Default: taint flows from arguments AND receiver to return value.
        # For method calls like obj.method(args), taint on the receiver (obj)
        # propagates to the return value — e.g. term.strip() keeps term's taint.
        result = TaintValue()
        if isinstance(node.func, ast.Attribute):
            result = result.merge(self.eval_expr(node.func.value))
        for at in arg_taints:
            result = result.merge(at)
        for at in kwarg_taints.values():
            result = result.merge(at)
        return result

    # ------------------------------------------------------------------ statement visitors

    def visit_Assign(self, node: ast.Assign) -> None:
        value_taint = self.eval_expr(node.value)
        for target in node.targets:
            self._propagate_to_target(target, value_taint)
        self._record_taint_at_line(node.lineno)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            value_taint = self.eval_expr(node.value)
            if isinstance(node.target, ast.Name):
                self.env.set(node.target.id, value_taint)
        self._record_taint_at_line(node.lineno)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            old = self.env.get(node.target.id)
            new = self.eval_expr(node.value)
            self.env.set(node.target.id, old.merge(new))
        self._record_taint_at_line(node.lineno)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        new_env = TaintEnvironment(parent=self.env)
        # Functions named 'main' (or common entry-point names) are assumed to
        # receive their arguments from the command-line / test harness, so mark
        # their parameters with 'cli_arg' instead of plain 'param'.
        # This lets injection predicates fire on main(user_input) flows while
        # avoiding false positives on internal helpers like open(filepath).
        _ENTRY_POINT_NAMES = {"main", "run", "handle", "handler", "process",
                              "execute", "dispatch", "entrypoint"}
        param_kind = "cli_arg" if node.name in _ENTRY_POINT_NAMES else "param"
        # Mark each positional parameter as tainted with kind param_kind
        for arg in node.args.args:
            new_env.set(arg.arg, TaintValue(
                taints={param_kind},
                sources=[(node.lineno, f"{param_kind}:{arg.arg}")],
            ))
        # Same for *args and **kwargs
        if node.args.vararg:
            new_env.set(node.args.vararg.arg, TaintValue(taints={param_kind}))
        if node.args.kwarg:
            new_env.set(node.args.kwarg.arg, TaintValue(taints={param_kind}))

        for d in self.detectors:
            d.on_enter_function(node, self)
        self.env_stack.append(new_env)
        for stmt in node.body:
            self.visit(stmt)
        self.env_stack.pop()
        for d in self.detectors:
            d.on_exit_function(node, self)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            ret_taint = self.eval_expr(node.value)
            for d in self.detectors:
                hit = d.on_return(node, self, ret_taint)
                if hit:
                    self.sink_hits.append(hit)
        self._record_taint_at_line(node.lineno)

    def visit_Expr(self, node: ast.Expr) -> None:
        self.eval_expr(node.value)
        self._record_taint_at_line(node.lineno)

    def _visit_branches(self, branches) -> None:
        """Visit each branch starting from the current env state, then merge.

        Over-approximate: a variable is tainted after a conditional if ANY
        branch taints it.  Without this, `case _: x = 'clean'` would silently
        clear taint assigned in earlier branches.
        """
        pre = dict(self.env.bindings)
        merged = dict(pre)
        for stmts in branches:
            self.env.bindings = dict(pre)       # reset to pre-branch state
            for stmt in stmts:
                self.visit(stmt)
            for name, val in self.env.bindings.items():
                if name in merged:
                    merged[name] = merged[name].merge(val)
                else:
                    merged[name] = val
        self.env.bindings = merged

    def visit_If(self, node: ast.If) -> None:
        self.eval_expr(node.test)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)
    

    def visit_For(self, node: ast.For) -> None:
        iter_taint = self.eval_expr(node.iter)
        if isinstance(node.target, ast.Name):
            self.env.set(node.target.id, iter_taint)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_While(self, node: ast.While) -> None:
        self.eval_expr(node.test)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            val = self.eval_expr(item.context_expr)
            if item.optional_vars and isinstance(item.optional_vars, ast.Name):
                self.env.set(item.optional_vars.id, val)
        for stmt in node.body:
            self.visit(stmt)

    def visit_Try(self, node: ast.Try) -> None:
        for stmt in node.body:
            self.visit(stmt)
        for handler in node.handlers:
            if handler.name:
                self.env.set(handler.name, TaintValue())
            for stmt in handler.body:
                self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)
        for stmt in getattr(node, "finalbody", []):
            self.visit(stmt)

    def visit_Match(self, node) -> None:
        # Python 3.10+ structural pattern matching.
        # Over-approximate: all branches are considered reachable; taint from any
        # branch is preserved via _visit_branches merge semantics.
        self.eval_expr(node.subject)
        branches = []
        for case in node.cases:
            branch = []
            if case.guard is not None:
                # Wrap guard eval as a synthetic Expr so _visit_branches can call visit()
                branch.append(ast.Expr(value=case.guard))
            branch.extend(case.body)
            branches.append(branch)
        self._visit_branches(branches)
        self._record_taint_at_line(node.lineno)

    def visit_Import(self, _node) -> None:
        pass  # imports don't carry taint

    def visit_ImportFrom(self, _node) -> None:
        pass

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.env.set(target.id, TaintValue())  # deleted → clean

    # ------------------------------------------------------------------ helpers

    def _propagate_to_target(self, target: ast.AST, value: TaintValue) -> None:
        """Propagate taint from a value to an assignment target."""
        if isinstance(target, ast.Name):
            self.env.set(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._propagate_to_target(elt, value)  # over-approximate
        elif isinstance(target, ast.Subscript):
            base = self._ast_to_dotted_name(target.value)
            if base:
                self.env.set(base, self.env.get(base).merge(value))
        elif isinstance(target, ast.Attribute):
            base = self._ast_to_dotted_name(target.value)
            if base:
                self.env.set(base, self.env.get(base).merge(value))

    def _record_taint_at_line(self, line_no: int) -> None:
        """Capture current taint bindings for this line number."""
        snap = {
            name: val
            for name, val in self.env.bindings.items()
            if val.is_tainted
        }
        if snap:
            self.taint_by_line[line_no] = snap

    def _ast_to_dotted_name(self, node: ast.AST) -> str:
        """Convert an AST attribute/name node to a dotted name string (e.g. 'os.path.join')."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self._ast_to_dotted_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _sink_preconditions_met(self, conditions: Dict, node: ast.Call) -> bool:
        """Check whether optional sink preconditions (e.g. kwarg_equals) are satisfied."""
        if not conditions:
            return True
        if "kwarg_equals" in conditions:
            expected_kwargs = conditions["kwarg_equals"]
            for kw in node.keywords:
                if kw.arg in expected_kwargs:
                    expected_val = expected_kwargs[kw.arg]
                    # YAML booleans come through as Python bools
                    if isinstance(kw.value, ast.Constant):
                        if str(kw.value.value).lower() == str(expected_val).lower():
                            return True
            return False
        return True
