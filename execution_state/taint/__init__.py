# taint/ — Shadow taint propagation engine.
#
# Reading order:
#   value.py      → TaintValue: what taint looks like on a single variable
#   env.py        → TaintEnvironment: how taint is scoped per function
#   specs.py      → load_taint_specs: YAML rules for sources/sinks/sanitizers
#   propagator.py → TaintPropagator: the AST visitor that drives everything
