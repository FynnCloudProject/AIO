#!/usr/bin/env bash
set -euo pipefail

# Resolves image tags in releases/channels.json to immutable multi-arch @sha256 digests
# and signs <channel>.json with P-256 ECDSA (SHA-256) using jq + openssl.
#
# Usage:
#   ./scripts/build-release-manifest.sh <stable|beta> <output-path>
#
# Optional env overrides:
#   CHANNELS_FILE               Path to channels.json (default: releases/channels.json)
#   VERSION_OVERRIDE            Override version string (e.g. 2026.12.01)
#   NOTES_OVERRIDE              Override releaseNotes string
#   KEY_ID                      Optional signing key ID
#   KEY_FILE                    Path to P-256 private key PEM (else uses AIO_RELEASE_PRIVATE_KEY_PEM)
#   EXPIRES_DAYS                Manifest expiry in days (default: 90, clamped 1..365)

CHANNEL="${1:-}"
OUTPUT_PATH="${2:-}"

if [[ "$CHANNEL" != "stable" && "$CHANNEL" != "beta" ]] || [[ -z "$OUTPUT_PATH" ]]; then
  echo "Usage: $0 <stable|beta> <output-path>" >&2
  exit 1
fi

for cmd in jq openssl base64; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required tool '$cmd' is not installed." >&2
    exit 1
  fi
done

CHANNELS_FILE="${CHANNELS_FILE:-releases/channels.json}"
if [[ ! -f "$CHANNELS_FILE" ]]; then
  echo "Error: channels file not found at '$CHANNELS_FILE'." >&2
  exit 1
fi

VERSION="${VERSION_OVERRIDE:-$(jq -r --arg ch "$CHANNEL" '.[$ch].version // empty' "$CHANNELS_FILE")}"
NOTES="${NOTES_OVERRIDE:-$(jq -r --arg ch "$CHANNEL" '.[$ch].releaseNotes // empty' "$CHANNELS_FILE")}"
EXPIRES_DAYS="${EXPIRES_DAYS:-90}"

if ! [[ "$EXPIRES_DAYS" =~ ^[0-9]+$ ]]; then
  echo "Error: EXPIRES_DAYS must be an integer (got '$EXPIRES_DAYS')." >&2
  exit 1
fi
if (( EXPIRES_DAYS < 1 )); then EXPIRES_DAYS=1; fi
if (( EXPIRES_DAYS > 365 )); then EXPIRES_DAYS=365; fi

if [[ -z "$VERSION" ]]; then
  VERSION="$(date -u +%Y.%m.%d)"
fi
if [[ -z "$NOTES" ]]; then
  NOTES="FynnCloud AIO $CHANNEL release $VERSION"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Prepare private key file (mode 0600)
KEY_PATH="$TMP_DIR/signing-key.pem"
if [[ -n "${KEY_FILE:-}" ]]; then
  if [[ ! -f "$KEY_FILE" ]]; then
    echo "Error: KEY_FILE not found at '$KEY_FILE'." >&2
    exit 1
  fi
  cp "$KEY_FILE" "$KEY_PATH"
elif [[ -n "${AIO_RELEASE_PRIVATE_KEY_PEM:-}" ]]; then
  printf '%s\n' "$AIO_RELEASE_PRIVATE_KEY_PEM" > "$KEY_PATH"
else
  echo "Error: provide signing private key via KEY_FILE or AIO_RELEASE_PRIVATE_KEY_PEM." >&2
  exit 1
fi
chmod 0600 "$KEY_PATH"

PUB_PATH="$TMP_DIR/signing-pub.pem"
openssl pkey -in "$KEY_PATH" -pubout -out "$PUB_PATH" 2>/dev/null

RESOLVED_IMAGES="$TMP_DIR/images.json"
echo '{}' > "$RESOLVED_IMAGES"

resolve_digest() {
  local ref="$1"
  if [[ "$ref" == *@sha256:* ]]; then
    echo "$ref"
    return 0
  fi

  if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker is required to resolve unpinned image tag '$ref'." >&2
    return 1
  fi

  local digest
  digest="$(docker buildx imagetools inspect --format '{{json .Manifest.Digest}}' "$ref" | tr -d '" \r\n')"
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "Error: failed to resolve valid @sha256 digest for '$ref' (got '$digest')." >&2
    return 1
  fi
  echo "${ref}@${digest}"
}

echo "Resolving multi-arch digests for channel '$CHANNEL' (version $VERSION)..."
while IFS=$'\t' read -r comp ref; do
  pinned="$(resolve_digest "$ref")"
  echo "  $comp -> $pinned"
  jq --arg k "$comp" --arg v "$pinned" '. + {($k): $v}' "$RESOLVED_IMAGES" > "$TMP_DIR/next.json"
  mv "$TMP_DIR/next.json" "$RESOLVED_IMAGES"
done < <(jq -r --arg ch "$CHANNEL" '.[$ch].images | to_entries[] | "\(.key)\t\(.value)"' "$CHANNELS_FILE")

PUBLISHED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
EXPIRES_AT="$(date -u -d "+${EXPIRES_DAYS} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -u -v+"${EXPIRES_DAYS}"d +%Y-%m-%dT%H:%M:%SZ)"

# Canonical signing bytes: compact JSON, sorted keys recursively, unescaped slashes, NO trailing newline.
# Must match Swift `JSONEncoder` with `[.sortedKeys, .withoutEscapingSlashes]`.
CANONICAL_MANIFEST="$TMP_DIR/canonical-manifest.json"
jq -njcS \
  --arg version "$VERSION" \
  --arg channel "$CHANNEL" \
  --arg publishedAt "$PUBLISHED_AT" \
  --arg expiresAt "$EXPIRES_AT" \
  --arg releaseNotes "$NOTES" \
  --slurpfile images "$RESOLVED_IMAGES" \
  '{
    version: $version,
    channel: $channel,
    publishedAt: $publishedAt,
    expiresAt: $expiresAt,
    releaseNotes: $releaseNotes,
    images: $images[0]
  }' > "$CANONICAL_MANIFEST"

SIG_DER="$TMP_DIR/signature.der"
openssl dgst -sha256 -sign "$KEY_PATH" -out "$SIG_DER" "$CANONICAL_MANIFEST"
openssl dgst -sha256 -verify "$PUB_PATH" -signature "$SIG_DER" "$CANONICAL_MANIFEST" >/dev/null
SIG_B64="$(base64 < "$SIG_DER" | tr -d '\r\n')"

mkdir -p "$(dirname "$OUTPUT_PATH")"
if [[ -n "${KEY_ID:-}" ]]; then
  jq -nS \
    --slurpfile manifest "$CANONICAL_MANIFEST" \
    --arg sig "$SIG_B64" \
    --arg keyId "$KEY_ID" \
    '{manifest: $manifest[0], signatureBase64: $sig, keyId: $keyId}' > "$OUTPUT_PATH"
else
  jq -nS \
    --slurpfile manifest "$CANONICAL_MANIFEST" \
    --arg sig "$SIG_B64" \
    '{manifest: $manifest[0], signatureBase64: $sig}' > "$OUTPUT_PATH"
fi

echo "Wrote signed release manifest (${VERSION}/${CHANNEL}) to ${OUTPUT_PATH}"
