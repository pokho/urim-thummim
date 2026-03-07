#!/bin/bash
#
# Generate Software Bill of Materials (SBOM) for Thummim and Urim
#

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="${PROJECT_ROOT}/sbom"

# Colors for output
GREEN='\033[0;32m'
NC='\033[0m'

echo -e "${GREEN}Generating Software Bill of Materials (SBOM)${NC}"
echo "=================================================="
echo

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Check for sbom tools
HAS_SYFT=$(command -v syft 2>/dev/null || echo "")
HAS_CYCLONEDX=$(command -v cargo-cyclonedx 2>/dev/null || echo "")

# Generate SBOM for Thummim (Rust)
echo -e "${GREEN}[1/3] Generating SBOM for Thummim (Rust)${NC}"
cd "$PROJECT_ROOT/thummim"

if [ -n "$HAS_CYCLONEDX" ]; then
    echo "  Using cargo-cyclonedx..."
    cargo cyclonedx --output "$OUTPUT_DIR/thummim.cdx.xml" 2>/dev/null || true
fi

if [ -n "$HAS_SYFT" ]; then
    echo "  Using syft..."
    syft dir:. --output cyclonedx-xml > "$OUTPUT_DIR/thummim-syft.cdx.xml" 2>/dev/null || true
    syft dir:. --output spdx-json > "$OUTPUT_DIR/thummim.spdx.json" 2>/dev/null || true
fi

# Generate SBOM for Urim (Container)
echo -e "${GREEN}[2/3] Generating SBOM for Urim (Container)${NC}"

if [ -n "$HAS_SYFT" ]; then
    if podman image exists urim-thummim:latest 2>/dev/null; then
        echo "  Scanning container image..."
        syft urim-thummim:latest --output cyclonedx-xml > "$OUTPUT_DIR/urim.cdx.xml" 2>/dev/null || true
        syft urim-thummim:latest --output spdx-json > "$OUTPUT_DIR/urim.spdx.json" 2>/dev/null || true
    else
        echo "  Container image not found, scanning directory..."
        cd "$PROJECT_ROOT/urim"
        syft dir:. --output cyclonedx-xml > "$OUTPUT_DIR/urim.cdx.xml" 2>/dev/null || true
        syft dir:. --output spdx-json > "$OUTPUT_DIR/urim.spdx.json" 2>/dev/null || true
    fi
fi

# Generate combined SBOM
echo -e "${GREEN}[3/3] Generating combined SBOM${NC}"
cat > "$OUTPUT_DIR/sbom-manifest.json" << 'EOF'
{
  "generated": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "tool": "generate-sbom.sh",
  "components": [
    {
      "name": "thummim",
      "type": "rust-binary",
      "description": "Security watchdog for Urim container",
      "sbom_files": ["thummim.cdx.xml", "thummim.spdx.json"]
    },
    {
      "name": "urim",
      "type": "container-image",
      "description": "Isolated AI agent workspace",
      "sbom_files": ["urim.cdx.xml", "urim.spdx.json"]
    }
  ]
}
EOF

# Replace date placeholder
sed -i "s/\$(date -u +\"%Y-%m-%dT%H:%M:%SZ\")/$(date -u +"%Y-%m-%dT%H:%M:%SZ")/" "$OUTPUT_DIR/sbom-manifest.json" 2>/dev/null || \
sed -i '' "s/\$(date -u +\"%Y-%m-%dT%H:%M:%SZ\")/$(date -u +"%Y-%m-%dT%H:%M:%SZ")/" "$OUTPUT_DIR/sbom-manifest.json"

# Summary
echo
echo -e "${GREEN}SBOM Generation Complete${NC}"
echo "==========================="
echo
echo "Generated files in $OUTPUT_DIR:"
ls -la "$OUTPUT_DIR" 2>/dev/null | tail -n +2 || echo "  (no files generated - install syft or cargo-cyclonedx)"
echo

if [ -z "$HAS_SYFT" ] && [ -z "$HAS_CYCLONEDX" ]; then
    echo -e "${NC}Note: Install sbom tools for full functionality:"
    echo "  - syft: https://github.com/anchore/syft"
    echo "  - cargo-cyclonedx: cargo install cargo-cyclonedx"
fi
