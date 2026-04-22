"""
taint/special_sinks/ — CWE-specific sink detector plugins.

Adding a new detector:
  1. Create taint/special_sinks/<name>.py with a class that extends SpecialSinkDetector.
  2. Import and include it in all_detectors() below.
  3. No changes needed in propagator.py or pipeline/full.py.
"""

from taint.special_sinks.base import SpecialSinkDetector
from taint.special_sinks.xss import XSSDetector


def all_detectors():
    """Return one instance of every active SpecialSinkDetector."""
    return [XSSDetector()]
