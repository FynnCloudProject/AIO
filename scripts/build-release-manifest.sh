#!/usr/bin/env bash
set -euo pipefail

# Resolves image tags in releases/channels.json to immutable multi-arch @sha256 digests
# and signs <channel>.json via `fynncloud-release-tool`.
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
#   RELEASE_TOOL_BIN            Path to compiled fynncloud-release-tool binary (defaults to `swift run`)
#   EXPIRES_DAYS                Manifest expiry in days (default: 90)

CHANNEL="${1:-}"
OUTPUT_PATH="${2:-}"

if [[ "$CHANNEL" != "stable" && "$CHANNEL" != "beta" ]] || [[ -z "$OUTPUT_PATH" ]]; then
  echo "Usage: $0 <stable|beta> <output-path>" >&2
  exit 1
fi

for cmd in jq docker; do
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

if [[ -z "$VERSION" ]]; then
  VERSION="$(date -u +%Y.%m.%d)"
fi
if [[ -z "$NOTES" ]]; then
  NOTES="FynnCloud AIO $CHANNEL release $VERSION"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
RESOLVED_IMAGES="$TMP_DIR/images.json"
echo '{}' > "$RESOLVED_IMAGES"

resolve_digest() {
  local ref="$1"
  if [[ "$ref" == *@sha256:* ]]; then
    echo "$ref"
    return 0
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

mkdir -p "$(dirname "$OUTPUT_PATH")"

SIGN_ARGS=(
  sign
  --version "$VERSION"
  --channel "$CHANNEL"
  --images-file "$RESOLVED_IMAGES"
  --notes "$NOTES"
  --expires-days "$EXPIRES_DAYS"
  --output "$OUTPUT_PATH"
)

if [[ -n "${KEY_ID:-}" ]]; then
  SIGN_ARGS+=(--key-id "$KEY_ID")
fi
if [[ -n "${KEY_FILE:-}" ]]; then
  SIGN_ARGS+=(--key-file "$KEY_FILE")
fi

if [[ -n "${RELEASE_TOOL_BIN:-}" ]]; then
  "$RELEASE_TOOL_BIN" "${SIGN_ARGS[@]}"
else
  swift run fynncloud-release-tool "${SIGN_ARGS[@]}"
fi
