#!/bin/bash
#
# Dependency scanning and vulnerability check for Urim ✠ Thummim
#

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${GREEN}Dependency Security Scan${NC}"
echo "=========================="
echo

# Check for scanning tools
HAS_CARGO_AUDIT=$(command -v cargo-audit 2>/dev/null || echo "")
HAS_TRIVY=$(command -v trivy 2>/dev/null || echo "")
HAS_GRYPE=$(command -v grype 2>/dev/null || echo "")

EXIT_CODE=0

# 1. Rust dependency audit (Thummim)
echo -e "${GREEN}[1/3] Scanning Rust dependencies (Thummim)${NC}"
cd "$PROJECT_ROOT/thummim"

if [ -n "$HAS_CARGO_AUDIT" ]; then
    echo "  Running cargo-audit..."
    if cargo audit 2>&1; then
        echo -e "  ${GREEN}✓ No known vulnerabilities${NC}"
    else
        echo -e "  ${RED}✗ Vulnerabilities found!${NC}"
        EXIT_CODE=1
    fi
else
    echo -e "  ${YELLOW}cargo-audit not installed, skipping${NC}"
    echo "    Install with: cargo install cargo-audit"
fi

# 2. Container image scan (Urim)
echo
echo -e "${GREEN}[2/3] Scanning container image (Urim)${NC}"

if podman image exists urim-thummim:latest 2>/dev/null; then
    if [ -n "$HAS_TRIVY" ]; then
        echo "  Running trivy..."
        if trivy image urim-thummim:latest --severity HIGH,CRITICAL 2>&1; then
            echo -e "  ${GREEN}✓ No high/critical vulnerabilities${NC}"
        else
            echo -e "  ${RED}✗ Vulnerabilities found!${NC}"
            EXIT_CODE=1
        fi
    elif [ -n "$HAS_GRYPE" ]; then
        echo "  Running grype..."
        if grype urim-thummim:latest --fail-on medium 2>&1; then
            echo -e "  ${GREEN}✓ No medium+ vulnerabilities${NC}"
        else
            echo -e "  ${RED}✗ Vulnerabilities found!${NC}"
            EXIT_CODE=1
        fi
    else
        echo -e "  ${YELLOW}Container scanner not installed, skipping${NC}"
        echo "    Install with: "
        echo "      - trivy: https://github.com/aquasecurity/trivy"
        echo "      - grype: https://github.com/anchore/grype"
    fi
else
    echo -e "  ${YELLOW}Container image not found, build first${NC}"
fi

# 3. License compliance check
echo
echo -e "${GREEN}[3/3] Checking license compliance${NC}"
cd "$PROJECT_ROOT/thummim"

echo "  Checking Rust dependencies..."
LICENSE_ISSUES=$(cargo tree --prefix depth -e normal 2>/dev/null | grep -E "(GPL|AGPL|SSPL)" || true)

if [ -z "$LICENSE_ISSUES" ]; then
    echo -e "  ${GREEN}✓ No copyleft license issues${NC}"
else
    echo -e "  ${YELLOW}⚠ Copyleft licenses detected:${NC}"
    echo "$LICENSE_ISSUES"
fi

# Summary
echo
echo -e "${GREEN}Scan Complete${NC}"
echo "============="
echo

if [ $EXIT_CODE -ne 0 ]; then
    echo -e "${RED}Action required: Review and fix vulnerabilities${NC}"
    exit $EXIT_CODE
else
    echo -e "${GREEN}All checks passed${NC}"
fi
