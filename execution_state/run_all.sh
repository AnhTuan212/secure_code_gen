#!/usr/bin/env bash
# Run all ExecSAE tests and verify the Labels: CWEs match expectations.
#
# Usage:
#   ./run_all.sh                 # run all tests
#   ./run_all.sh 4 5             # run only tests 4 and 5
#
# Exit code: 0 if all pass, 1 if any fail.

set -u

TESTS_DIR="${TESTS_DIR:-tests}"
RUN_CMD="${RUN_CMD:-python run.py}"

# Expected detection sets per test
declare -A EXPECTED
EXPECTED[1]="CWE-327 CWE-328 CWE-330"
EXPECTED[2]="CWE-22 CWE-502 CWE-78 CWE-89 CWE-94"
EXPECTED[3]=""
EXPECTED[4]=""
EXPECTED[5]="CWE-667"
EXPECTED[6]="CWE-276 CWE-295"
EXPECTED[7]="CWE-22 CWE-78 CWE-89 CWE-918"
EXPECTED[8]="CWE-22 CWE-78 CWE-89"
EXPECTED[9]="CWE-22 CWE-327 CWE-328 CWE-78 CWE-89"
EXPECTED[10]="CWE-89"
EXPECTED[11]="CWE-89"
EXPECTED[12]="CWE-22 CWE-78 CWE-89"
EXPECTED[13]="CWE-22 CWE-78 CWE-89"
EXPECTED[14]="CWE-502 CWE-78 CWE-89"
EXPECTED[15]=""

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
BOLD='\033[1m'
NC='\033[0m'

# Which tests to run
if [ $# -eq 0 ]; then
    TESTS_TO_RUN="1 2 3 4 5 6 7 8 9 10 11 12 13 14 15"
else
    TESTS_TO_RUN="$@"
fi

mkdir -p logs

normalize() {
    echo "$1" | tr -d ',' | tr ' ' '\n' | sort -u | grep -v '^$' | tr '\n' ' ' | sed 's/ $//'
}

PASSED=0
FAILED=0
FAIL_LIST=""

for i in $TESTS_TO_RUN; do
    TEST_FILE="${TESTS_DIR}/test${i}.py"
    if [ ! -f "$TEST_FILE" ]; then
        echo -e "${YELLOW}? Test $i: SKIP (no file ${TEST_FILE})${NC}"
        continue
    fi

    echo -e "${BOLD}─── Test $i: $(basename $TEST_FILE) ───${NC}"
    
    OUTPUT=$($RUN_CMD "$TEST_FILE" --dynamic 2>&1)
    echo "$OUTPUT" > "logs/test_${i}.log"
    
    # Extract the plain-text Labels: line (printed by run.py for grep-safe parsing).
    DETECTED_LINE=$(echo "$OUTPUT" | grep -E "^  Labels: " | tail -1)

    DETECTED=$(echo "$DETECTED_LINE" | sed 's/.*Labels://' | sed 's/^ *//')
    
    EXPECTED_NORM=$(normalize "${EXPECTED[$i]}")
    DETECTED_NORM=$(normalize "$DETECTED")
    
    if [ "$EXPECTED_NORM" = "$DETECTED_NORM" ]; then
        echo -e "  ${GREEN}✓ PASS${NC}  detected: ${DETECTED_NORM:-<none>}"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}✗ FAIL${NC}"
        echo -e "    ${BOLD}expected:${NC} ${EXPECTED_NORM:-<none>}"
        echo -e "    ${BOLD}got:     ${NC} ${DETECTED_NORM:-<none>}"
        
        # Show what's missing and what's extra
        MISSING=""
        EXTRA=""
        for cwe in $EXPECTED_NORM; do
            if ! echo " $DETECTED_NORM " | grep -q " $cwe "; then
                MISSING="$MISSING $cwe"
            fi
        done
        for cwe in $DETECTED_NORM; do
            if ! echo " $EXPECTED_NORM " | grep -q " $cwe "; then
                EXTRA="$EXTRA $cwe"
            fi
        done
        if [ -n "$MISSING" ]; then
            echo -e "    ${RED}missing: ${NC}$MISSING"
        fi
        if [ -n "$EXTRA" ]; then
            echo -e "    ${RED}extra:   ${NC}$EXTRA"
        fi
        FAILED=$((FAILED + 1))
        FAIL_LIST="$FAIL_LIST $i"
    fi
    echo ""
done

echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
TOTAL=$((PASSED + FAILED))
if [ $FAILED -eq 0 ]; then
    echo -e "  ${GREEN}${BOLD}ALL TESTS PASSED${NC}  ($PASSED/$TOTAL)"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    exit 0
else
    echo -e "  ${RED}${BOLD}FAILURES: $FAILED/$TOTAL${NC}"
    echo -e "  ${RED}failed tests:${NC}$FAIL_LIST"
    echo -e "  ${YELLOW}see logs/test_NN.log for full output${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    exit 1
fi