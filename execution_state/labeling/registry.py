"""
Predicate registry for ExecSAE static labeling.

PredicateRegistry is a dict-like container that holds Predicate instances
keyed by predicate ID (e.g., 'P_327'). It provides batch evaluation and
metadata access without callers needing to know predicate internals.

DEFAULT_REGISTRY is pre-populated with all predicates matching the
CyberSecEval CWE set from the THEA paper (Table 2) plus extensions.
"""

from __future__ import annotations

from typing import Dict, Iterator, List, Optional, Tuple

from labeling.predicates import (
    AuthBypassPredicate,
    BrokenCryptoPredicate,
    BufferOverflowPredicate,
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
from labeling.snippet import Snippet


class PredicateRegistry:
    """
    Container and evaluator for a set of Predicate instances.

    Usage:
        registry = PredicateRegistry()
        registry.register("P_327", BrokenCryptoPredicate())
        labels = registry.evaluate(snippet)      # -> {"P_327": 1, ...}
        meta   = registry.metadata("P_327")      # -> {"cwe": ..., "thea_score_pct": ...}
    """

    def __init__(self):
        self._predicates: Dict[str, Predicate] = {}

    def register(self, predicate_id: str, predicate: Predicate) -> None:
        """Add a predicate to the registry under the given ID."""
        if not isinstance(predicate, Predicate):
            raise TypeError(f"Expected Predicate instance, got {type(predicate)}")
        self._predicates[predicate_id] = predicate

    def unregister(self, predicate_id: str) -> None:
        self._predicates.pop(predicate_id, None)

    def evaluate(self, snippet: Snippet) -> Dict[str, int]:
        """
        Evaluate all registered predicates on a snippet.

        Returns:
            Dict mapping predicate_id -> 0 or 1
        """
        return {pid: pred(snippet) for pid, pred in self._predicates.items()}

    def evaluate_with_metadata(self, snippet: Snippet) -> List[Dict]:
        """Evaluate all predicates and return rich records for debugging."""
        results = []
        for pid, pred in self._predicates.items():
            results.append({
                "predicate_id": pid,
                "cwe": pred.cwe,
                "description": pred.description,
                "label": pred(snippet),
                "thea_score_pct": pred.thea_score_pct,
                "thea_sample_size": pred.thea_sample_size,
            })
        return results

    def metadata(self, predicate_id: str) -> Optional[Dict]:
        """Return metadata dict for one predicate, or None if not found."""
        pred = self._predicates.get(predicate_id)
        if pred is None:
            return None
        return {
            "cwe": pred.cwe,
            "description": pred.description,
            "thea_score_pct": pred.thea_score_pct,
            "thea_sample_size": pred.thea_sample_size,
        }

    def predicate_ids(self) -> List[str]:
        return list(self._predicates.keys())

    def __len__(self) -> int:
        return len(self._predicates)

    def __contains__(self, predicate_id: str) -> bool:
        return predicate_id in self._predicates

    def __iter__(self) -> Iterator[Tuple[str, Predicate]]:
        return iter(self._predicates.items())

    def __getitem__(self, predicate_id: str) -> Predicate:
        return self._predicates[predicate_id]


# ---------------------------------------------------------------------------
# Default registry — all CWEs from the THEA paper + extensions
# ---------------------------------------------------------------------------

def _build_cwe_registry() -> PredicateRegistry:
    registry = PredicateRegistry()
    registry.register("P_327",  BrokenCryptoPredicate())
    registry.register("P_328",  WeakHashPredicate())
    registry.register("P_1240", RiskyPrimitivePredicate())
    registry.register("P_676",  DangerousFunctionPredicate())
    registry.register("P_330",  InsufficientRandomnessPredicate())
    registry.register("P_338",  WeakPRNGPredicate())
    registry.register("P_798",  HardcodedCredentialsPredicate())
    registry.register("P_759",  HashWithoutSaltPredicate())
    registry.register("P_502",  DeserializationPredicate())
    registry.register("P_611",  XXEPredicate())
    registry.register("P_295",  InsecureTLSPredicate())
    registry.register("P_732",  InsecurePermissionsPredicate())
    registry.register("P_377",  InsecureTempPredicate())
    registry.register("P_78",   CommandInjectionPredicate())
    registry.register("P_94",   CodeInjectionPredicate())
    # Completing THEA Table 2 coverage
    registry.register("P_120",  BufferOverflowPredicate())
    registry.register("P_89",   SQLInjectionPredicate())
    registry.register("P_22",   PathTraversalPredicate())
    registry.register("P_290",  AuthBypassPredicate())
    registry.register("P_862",  MissingAuthorizationPredicate())
    registry.register("P_185",  IncorrectRegexPredicate())
    # Bug A fix: P_918 taint propagation is now working end-to-end
    # (snippet_labels["P_918"] is correctly set via T.sinks_reached → _reconcile).
    # Re-register so it appears in the display meta loop.
    registry.register("P_918",  SSRFPredicate())
    # P_807 (UntrustedInputSecurityDecision) and P_347 (SignatureVerification)
    # are snippet-level-only static heuristics with no per-line taint evidence.
    # They fire on keyword patterns and produce noisy snippet-level labels that
    # hurt SAE training signal (every token in a matching snippet gets the label).
    # Dropped until a per-call taint-aware version can be written.
    # registry.register("P_807",  UntrustedInputSecurityDecisionPredicate())
    # registry.register("P_347",  ImproperSignatureVerificationPredicate())
    return registry


DEFAULT_REGISTRY: PredicateRegistry = _build_cwe_registry()
