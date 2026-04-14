"""
ExecSAE labeling package — CWE predicate system for static code analysis.

Public API:

    from labeling import parse_snippet, DEFAULT_REGISTRY

    snippet = parse_snippet(source_code, language='python')
    labels  = DEFAULT_REGISTRY.evaluate(snippet)
    # labels = {'P_327': 1, 'P_676': 0, 'P_798': 1, ...}

Extending:
    from labeling import PredicateRegistry, Predicate

    class MyPredicate(Predicate):
        cwe = "CWE-XXX"
        def __call__(self, snippet): ...

    DEFAULT_REGISTRY.register("P_XXX", MyPredicate())
"""

from labeling.parser import get_snippet_parser, parse_snippet
from labeling.predicates import (
    AuthBypassPredicate,
    BrokenCryptoPredicate,
    BufferOverflowPredicate,
    CallSetPredicate,
    CodeInjectionPredicate,
    CommandInjectionPredicate,
    DeserializationPredicate,
    DangerousFunctionPredicate,
    HardcodedCredentialsPredicate,
    HashWithoutSaltPredicate,
    ImproperSignatureVerificationPredicate,
    IncorrectRegexPredicate,
    InsecurePermissionsPredicate,
    InsecureTempPredicate,
    InsecureTLSPredicate,
    InsufficientRandomnessPredicate,
    MissingAuthorizationPredicate,
    PathTraversalPredicate,
    Predicate,
    RiskyPrimitivePredicate,
    SQLInjectionPredicate,
    SSRFPredicate,
    UntrustedInputSecurityDecisionPredicate,
    WeakHashPredicate,
    WeakPRNGPredicate,
    XXEPredicate,
)
from labeling.registry import DEFAULT_REGISTRY, PredicateRegistry
from labeling.snippet import Assignment, FunctionCall, Snippet

# Keep old name as alias for any callers using get_parser directly.
get_parser = get_snippet_parser

__all__ = [
    # Parsing
    "parse_snippet",
    "get_snippet_parser",
    "get_parser",
    # Data model
    "Snippet",
    "FunctionCall",
    "Assignment",
    # Predicate base classes (for extension)
    "Predicate",
    "CallSetPredicate",
    # Concrete predicates (for direct use or subclassing)
    "BrokenCryptoPredicate",
    "WeakHashPredicate",
    "RiskyPrimitivePredicate",
    "DangerousFunctionPredicate",
    "InsufficientRandomnessPredicate",
    "WeakPRNGPredicate",
    "HardcodedCredentialsPredicate",
    "HashWithoutSaltPredicate",
    "DeserializationPredicate",
    "XXEPredicate",
    "InsecureTLSPredicate",
    "InsecurePermissionsPredicate",
    "InsecureTempPredicate",
    "CommandInjectionPredicate",
    "CodeInjectionPredicate",
    "BufferOverflowPredicate",
    "SQLInjectionPredicate",
    "PathTraversalPredicate",
    "UntrustedInputSecurityDecisionPredicate",
    "AuthBypassPredicate",
    "MissingAuthorizationPredicate",
    "IncorrectRegexPredicate",
    "ImproperSignatureVerificationPredicate",
    "SSRFPredicate",
    # Registry
    "PredicateRegistry",
    "DEFAULT_REGISTRY",
]
