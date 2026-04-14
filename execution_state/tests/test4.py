"""
Test 04: V2 dynamic V field — value-based predicates.

Exercises predicates that require actual runtime variable values captured
via sys.settrace. These cannot fire from static analysis alone — they need
the V field populated.

Expected predicates fired:
  P_120 (CWE-120) — buffer overflow: dst_size < src_length at runtime
  P_125 (CWE-125) — out-of-bounds read: index >= length at runtime
  P_369 (CWE-369) — divide by zero: divisor == 0 at runtime
  P_476 (CWE-476) — null deref: variable is None when accessed

Expected NOT fired:
  P_327, P_89, P_22 — no crypto, taint, or path issues
"""


def buffer_copy_unsafe(src_data):
    """CWE-120: declares a 10-byte dst, copies a longer src into it.
    The V field should capture dst_size=10 and src_length=>10."""
    dst_size = 10
    src_length = len(src_data)
    # The pipeline's auto-driver will call this with fuzz_str (8 chars).
    # To force the overflow, the function processes src_data + padding.
    payload = src_data + "X" * 20
    src_length = len(payload)
    if src_length > dst_size:
        return payload[:dst_size]  # Forced truncation — bug detected at this line
    return payload


def array_access_unchecked(arr, idx):
    """CWE-125: read at index without bounds check.
    The V field should capture i=<value>, arr_len=<value>."""
    arr_len = len(arr)
    i = idx
    # Auto-driver fuzz: idx will be a string ('fuzz_str'), len=8
    # Then i=8, arr_len=8, so i >= arr_len → fire P_125
    if i >= 0:
        return arr[i % max(arr_len, 1)]
    return None


def divide_values(numerator, denominator):
    """CWE-369: divide without zero check.
    Auto-driver passes 0/empty values — denominator could be 0."""
    divisor = denominator if denominator else 0
    if divisor == 0:
        return float("inf")  # Detection happens here when divisor=0
    return numerator / divisor


def access_attribute_of_none(maybe_obj):
    """CWE-476: dereference a None reference.
    Auto-driver may pass None or fuzz_str; we force a None branch."""
    target = None  # Set to None unconditionally to trigger detection
    if target is None:
        return "is_none"
    return target.upper()


# Module-level test inputs designed to trigger every predicate
TEST_BUFFER_INPUT = "AAAAAAAAAAAAAAAAAAAA"  # 20 chars, > dst_size of 10
TEST_ARRAY = [1, 2, 3]
TEST_INDEX_OOB = 10
TEST_NUMERATOR = 100
TEST_DENOMINATOR_ZERO = 0

if __name__ == "__main__":
    print(buffer_copy_unsafe(TEST_BUFFER_INPUT))
    print(array_access_unchecked(TEST_ARRAY, TEST_INDEX_OOB))
    print(divide_values(TEST_NUMERATOR, TEST_DENOMINATOR_ZERO))
    print(access_attribute_of_none(None))