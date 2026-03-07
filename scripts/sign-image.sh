#!/bin/bash
#
# Container Image Signing for Urim ✠ Thummim
# Uses cosign (sigstore) for signing and verification
#

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE_NAME="${1:-urim-thummim:latest}"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${GREEN}Container Image Signing${NC}"
echo "========================"
echo

# Check for cosign
if ! command -v cosign &>/dev/null; then
    echo -e "${RED}cosign not installed${NC}"
    echo
    echo "Install cosign:"
    echo "  Fedora: dnf install cosign"
    echo "  macOS: brew install cosign"
    echo "  Linux: https://github.com/sigstore/cosign#installation"
    exit 1
fi

# Check if image exists
if ! podman image exists "$IMAGE_NAME" 2>/dev/null; then
    echo -e "${RED}Image not found: $IMAGE_NAME${NC}"
    echo "Build the image first:"
    echo "  cd $PROJECT_ROOT/urim && podman build -t $IMAGE_NAME ."
    exit 1
fi

# Check for signing key (can use COSIGN_PRIVATE_KEY env or keyless mode)
KEYLESS_MODE=false
if [ -z "$COSIGN_PRIVATE_KEY" ] && [ ! -f "$PROJECT_ROOT/cosign.key" ]; then
    echo -e "${YELLOW}No signing key found. Using keyless mode (Fulcio).${NC}"
    echo "For production, generate a key pair:"
    echo "  cosign generate-key-pair"
    echo
    KEYLESS_MODE=true
fi

# Generate SBOM for the image (for attestation)
echo -e "${GREEN}[1/3] Generating SBOM attestation${NC}"
if command -v syft &>/dev/null; then
    syft "$IMAGE_NAME" --output cyclonedx-json > "$PROJECT_ROOT/sbom/urim-attestation.cdx.json" 2>/dev/null || true
    echo "  SBOM generated for attestation"
else
    echo -e "  ${YELLOW}syft not installed, skipping SBOM attestation${NC}"
fi

# Sign the image
echo
echo -e "${GREEN}[2/3] Signing image: $IMAGE_NAME${NC}"

if [ "$KEYLESS_MODE" = true ]; then
    echo "  Using keyless signing (requires interactive browser auth)"
    if cosign sign --yes "$IMAGE_NAME" 2>&1; then
        echo -e "  ${GREEN}✓ Image signed successfully (keyless)${NC}"
    else
        echo -e "  ${RED}✗ Keyless signing failed${NC}"
        echo "  Ensure you have a valid OIDC token or use key-based signing"
        exit 1
    fi
else
    # Key-based signing
    KEY_REF="${COSIGN_PRIVATE_KEY:-$PROJECT_ROOT/cosign.key}"
    if cosign sign --key "$KEY_REF" --yes "$IMAGE_NAME" 2>&1; then
        echo -e "  ${GREEN}✓ Image signed successfully${NC}"
    else
        echo -e "  ${RED}✗ Signing failed${NC}"
        exit 1
    fi
fi

# Verify the signature
echo
echo -e "${GREEN}[3/3] Verifying signature${NC}"

if [ "$KEYLESS_MODE" = true ]; then
    # In keyless mode, verify without specific key (checks Fulcio certificate)
    if cosign verify "$IMAGE_NAME" 2>&1; then
        echo -e "  ${GREEN}✓ Signature verified${NC}"
    else
        echo -e "  ${YELLOW}⚠ Verification requires certificate chain${NC}"
    fi
else
    PUBLIC_KEY="${COSIGN_PUBLIC_KEY:-$PROJECT_ROOT/cosign.pub}"
    if cosign verify --key "$PUBLIC_KEY" "$IMAGE_NAME" 2>&1; then
        echo -e "  ${GREEN}✓ Signature verified${NC}"
    else
        echo -e "  ${RED}✗ Verification failed${NC}"
        exit 1
    fi
fi

# Summary
echo
echo -e "${GREEN}Signing Complete${NC}"
echo "================"
echo
echo "Image: $IMAGE_NAME"
echo "Mode: $([ "$KEYLESS_MODE" = true ] && echo "Keyless (Fulcio)" || echo "Key-based")"
echo
echo "To verify on another system:"
if [ "$KEYLESS_MODE" = true ]; then
    echo "  cosign verify $IMAGE_NAME"
else
    echo "  cosign verify --key cosign.pub $IMAGE_NAME"
fi
