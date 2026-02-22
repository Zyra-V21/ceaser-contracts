#!/usr/bin/env bash
set -euo pipefail

# Certora verification runner for Ceaser protocol
# Usage:
#   certora-run                          # Run all specs
#   certora-run confs/zkWrapper.conf     # Run a specific spec
#   certora-run --compilation_steps_only           # Compile-only check (no API key needed)

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

COMPILE_ONLY=false
CONF_FILE=""

for arg in "$@"; do
    case "$arg" in
        --compilation_steps_only)
            COMPILE_ONLY=true
            ;;
        confs/*.conf|certora/confs/*.conf)
            CONF_FILE="$arg"
            ;;
    esac
done

if [ "$COMPILE_ONLY" = false ] && [ -z "${CERTORAKEY:-}" ]; then
    echo -e "${RED}Error: CERTORAKEY environment variable is not set.${NC}"
    echo ""
    echo "To get a free Certora API key:"
    echo "  1. Sign up at https://www.certora.com/"
    echo "  2. Request a key from your dashboard"
    echo "  3. Pass it via: docker run -e CERTORAKEY=your_key ..."
    echo ""
    echo "For compile-only checks (no key needed):"
    echo "  docker run --rm -v \$(pwd):/project --entrypoint certora-run ceaser-certora --compilation_steps_only"
    exit 1
fi

# Install npm dependencies if node_modules is missing (needed for OpenZeppelin)
if [ ! -d "/project/node_modules" ]; then
    echo -e "${YELLOW}Installing npm dependencies...${NC}"
    cd /project && npm install --ignore-scripts 2>/dev/null || true
fi

echo -e "${GREEN}Ceaser Protocol - Certora Formal Verification${NC}"
echo "================================================"
echo ""

run_conf() {
    local conf="$1"
    local name
    name=$(basename "$conf" .conf)

    echo -e "${GREEN}[*] Running: ${name}${NC}"
    echo "    Config: ${conf}"
    echo ""

    if [ "$COMPILE_ONLY" = true ]; then
        certoraRun "$conf" --compilation_steps_only
    else
        certoraRun "$conf"
    fi

    echo ""
    echo -e "${GREEN}[+] Completed: ${name}${NC}"
    echo ""
}

if [ -n "$CONF_FILE" ]; then
    # Run a specific conf file
    # Normalize path: if passed as confs/x.conf, prepend certora/
    if [[ "$CONF_FILE" == confs/* ]]; then
        CONF_FILE="certora/$CONF_FILE"
    fi
    run_conf "$CONF_FILE"
else
    # Run all conf files
    echo "Running all specification files..."
    echo ""

    for conf in certora/confs/*.conf; do
        run_conf "$conf"
    done
fi

echo ""
echo -e "${GREEN}All verification runs complete.${NC}"
echo "View results at: https://prover.certora.com"
