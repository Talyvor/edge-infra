#!/usr/bin/env bash
# supply-chain-test.sh — `supply-chain.sh sign` outlasts a registry that does not
# know a blob it just accepted, and still fails on any other error.
#
# Runs sign against a fake cosign and syft on PATH. The fake cosign answers the
# provenance attest the way ghcr.io did on 31 Dec 2026 (B43.78): MANIFEST_BLOB_UNKNOWN
# once, then success. A second run refuses the push with UNAUTHORIZED, which sign
# must not retry.
#
# Run: make release-version-test   (needs jq)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SC="$REPO/deploy/hack/supply-chain.sh"
REF="ghcr.io/talyvor/edge-test@sha256:$(printf '0%.0s' {1..64})"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() { echo "supply-chain-test: FAIL $*" >&2; exit 1; }

mkdir -p "$tmp/bin"
# The fake cosign logs every call, and fails a provenance attest $FAILS times
# with $FAIL_WITH.
cat >"$tmp/bin/cosign" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$CALLS"
case "$*" in *slsa.dev/provenance/v1*)
	n="$(grep -c slsa.dev/provenance/v1 "$CALLS")"
	if [ "$n" -le "$FAILS" ]; then echo "Error: signing: PUT https://ghcr.io/v2/x/manifests/y.att: $FAIL_WITH" >&2; exit 1; fi
esac
EOF
cat >"$tmp/bin/syft" <<'EOF'
#!/usr/bin/env bash
for a in "$@"; do case "$a" in spdx-json=*) echo '{"packages":[{}]}' >"${a#spdx-json=}" ;; esac; done
EOF
chmod +x "$tmp/bin/cosign" "$tmp/bin/syft"

run_sign() { # fails fail_with
	: >"$tmp/calls"
	env PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" FAILS="$1" FAIL_WITH="$2" SUPPLY_CHAIN_RETRY_DELAY=0 \
		GITHUB_SERVER_URL=https://github.com GITHUB_REPOSITORY=Talyvor/edge-infra \
		GITHUB_WORKFLOW_REF=Talyvor/edge-infra/.github/workflows/release.yaml@refs/heads/main \
		GITHUB_REF=refs/heads/main GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_EVENT_NAME=schedule \
		GITHUB_REPOSITORY_ID=1 GITHUB_REPOSITORY_OWNER_ID=2 GITHUB_RUN_ID=3 GITHUB_RUN_ATTEMPT=1 RUNNER_ENVIRONMENT=github-hosted \
		bash "$SC" sign "$REF" >"$tmp/out" 2>&1
}
provenance_calls() { grep -c slsa.dev/provenance/v1 "$tmp/calls" || true; }

# 1. MANIFEST_BLOB_UNKNOWN once: sign pushes the provenance again and succeeds.
run_sign 1 'MANIFEST_BLOB_UNKNOWN: blob unknown to registry' || { cat "$tmp/out" >&2; fail "sign failed on one MANIFEST_BLOB_UNKNOWN"; }
[ "$(provenance_calls)" = 2 ] || fail "provenance attest ran $(provenance_calls) times after one MANIFEST_BLOB_UNKNOWN, want 2"
grep -q '^signed ' "$tmp/out" || fail "sign did not report the image signed"

# 2. Any other refusal is not retried: sign fails after one try.
if run_sign 9 'UNAUTHORIZED: authentication required'; then fail "sign passed a push the registry refused"; fi
[ "$(provenance_calls)" = 1 ] || fail "provenance attest ran $(provenance_calls) times on UNAUTHORIZED, want 1"

# 3. A registry that never learns the blob still fails, after 4 tries.
if run_sign 9 'MANIFEST_BLOB_UNKNOWN: blob unknown to registry'; then fail "sign passed a push that never landed"; fi
[ "$(provenance_calls)" = 4 ] || fail "provenance attest ran $(provenance_calls) times on a lasting MANIFEST_BLOB_UNKNOWN, want 4"

echo "supply-chain-test: ok — sign retries MANIFEST_BLOB_UNKNOWN up to 4 times and nothing else"
