"""
ExecSAE static predicates package.

Public API — everything a caller needs:

    from data.static_predicates import parse_snippet, DEFAULT_REGISTRY

    snippet = parse_snippet(source_code, language='python')
    labels  = DEFAULT_REGISTRY.evaluate(snippet)
    # labels = {'P_327': 1, 'P_676': 0, 'P_798': 1, ...}

Extending:
    from data.static_predicates import PredicateRegistry, Predicate

    class MyPredicate(Predicate):
        cwe = "CWE-XXX"
        def __call__(self, snippet): ...

    DEFAULT_REGISTRY.register("P_XXX", MyPredicate())
"""

from data.static_predicates.parsers import get_parser, parse_snippet
from data.static_predicates.predicates import (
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
    UntrustedInputSecurityDecisionPredicate,
    WeakHashPredicate,
    WeakPRNGPredicate,
    XXEPredicate,
)
from data.static_predicates.registry import DEFAULT_REGISTRY, PredicateRegistry
from data.static_predicates.snippet import Assignment, FunctionCall, Snippet

__all__ = [
    # Parsing
    "parse_snippet",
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
    # Completing THEA Table 2
    "BufferOverflowPredicate",
    "SQLInjectionPredicate",
    "PathTraversalPredicate",
    "UntrustedInputSecurityDecisionPredicate",
    "AuthBypassPredicate",
    "MissingAuthorizationPredicate",
    "IncorrectRegexPredicate",
    "ImproperSignatureVerificationPredicate",
    # Registry
    "PredicateRegistry",
    "DEFAULT_REGISTRY",
]
