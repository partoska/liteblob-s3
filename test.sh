#!/bin/bash
#
# LiteBlob S3 plugin - Stores LiteBlob objects in S3-compatible storage.
# Copyright (C) 2026 Fabrika Charvat s.r.o. All rights reserved.
# Developed by Partoska Laboratory team, <https://lab.partoska.com>
#
# MIT License
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to
# deal in the Software without restriction, including without limitation the
# rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
# sell copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
# You can contact the author(s) via email at ask <at> partoska.com.
#

# Builds with tests (Debug, sanitizers on) and runs them. Without
# S3_TEST_STORE only the offline tests run. With -l it starts an S3
# emulator (moto) in Docker first and runs everything against it.
# With -l and S3_TEST_CLI set to the installed liteblob executable it
# also checks that the CLI finds the installed release plugin by name.
#
#   ./test.sh                     offline tests
#   ./test.sh -l                  against moto in Docker
#   S3_ENDPOINT=https://s3.example.com S3_REGION=... S3_ACCESS_KEY=... \
#   S3_SECRET_KEY=... S3_TEST_STORE=<bucket>[/<prefix>] ./test.sh
#
# Further arguments pass to cmake (e.g. -DCMAKE_PREFIX_PATH=<prefix>).

set -e

LOCAL=0
if [ "$1" = "-l" ]; then
    LOCAL=1
    shift
fi

cmake -S . -B ./build -DCMAKE_BUILD_TYPE=Debug -DWITH_SANITIZERS=ON -DWITH_TESTS=ON "$@"
cmake --build ./build --parallel

# A LiteBlob built without sanitizers shares std::vector code with the
# tests, which AddressSanitizer reports as container overflows that are
# not there.
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_container_overflow=0}"

if [ "${LOCAL}" -eq 0 ]; then
    ./build/liteblob_s3
    exit $?
fi

PORT=${S3_TEST_PORT:-15000}
CONTAINER=$(docker run -d --rm -p "127.0.0.1:${PORT}:5000" motoserver/moto:latest)
trap 'docker stop "${CONTAINER}" >/dev/null' EXIT
export S3_ENDPOINT="http://127.0.0.1:${PORT}" S3_REGION=us-east-1
export S3_ACCESS_KEY=test S3_SECRET_KEY=test
unset S3_SESSION_TOKEN AWS_SESSION_TOKEN
for _ in $(seq 1 50); do
    curl -s -o /dev/null "${S3_ENDPOINT}/" && break
    sleep 0.2
done
for BUCKET in lbtest-store lbtest-meta; do
    curl -sf -o /dev/null -X PUT --aws-sigv4 "aws:amz:us-east-1:s3" \
        -u "test:test" "${S3_ENDPOINT}/${BUCKET}"
done
S3_TEST_STORE=lbtest-store S3_TEST_META=lbtest-meta ./build/liteblob_s3

if [ -n "${S3_TEST_CLI:-}" ]; then
    (
        unset LITEBLOB_CONFIG LITEBLOB_PLUGIN_PATH LITEBLOB_TOKEN
        LOG=build/s3-serve.log
        : >"${LOG}"
        "${S3_TEST_CLI}" serve --plugin s3 --port 0 --limit 64M \
            --store lbtest-store/store --meta lbtest-store/meta >>"${LOG}" 2>&1 &
        SERVER=$!
        trap 'kill "${SERVER}" 2>/dev/null || true; wait "${SERVER}" || true' EXIT
        for _ in $(seq 1 50); do
            ADDRESS=$(sed -n 's/^.*Listening on: //p' "${LOG}")
            [ -n "${ADDRESS}" ] && break
            kill -0 "${SERVER}" 2>/dev/null || break
            sleep 0.2
        done
        if [ -z "${ADDRESS}" ]; then
            cat "${LOG}" >&2
            exit 1
        fi
        export LITEBLOB_URL="http://${ADDRESS}"
        "${S3_TEST_CLI}" info
        ID=$(printf 'Build passed\n' | "${S3_TEST_CLI}" put - -t kind=log)
        [ "$("${S3_TEST_CLI}" get "${ID}")" = "Build passed" ]
    )
fi
