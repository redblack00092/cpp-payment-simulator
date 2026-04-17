#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="${PROJECT_DIR}/build"
BUILD_TYPE="${1:-Debug}"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " cpp-payment-simulator build"
echo " Build type : ${BUILD_TYPE}"
echo " Build dir  : ${BUILD_DIR}"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

cmake -S "${PROJECT_DIR}" -B "${BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE="${BUILD_TYPE}" \
    -DBUILD_TESTS=ON \
    -DBUILD_EXAMPLES=ON

cmake --build "${BUILD_DIR}" -- -j"$(nproc)"

echo ""
echo "━━━ Build complete ━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Binaries:"
echo "  ${BUILD_DIR}/examples/payment_flow"
echo "  ${BUILD_DIR}/tests/test_iso8583"
echo ""
echo "Run tests:"
echo "  cd ${BUILD_DIR} && ctest --output-on-failure"
echo "Run example:"
echo "  ${BUILD_DIR}/examples/payment_flow"
