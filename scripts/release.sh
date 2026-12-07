#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 vX.Y.Z" >&2
  exit 1
fi

NEW_TAG="$1"
if [[ ! "$NEW_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]]; then
  echo "Error: version '$NEW_TAG' must match ^v[0-9]+\\.[0-9]+\\.[0-9]+(-[a-zA-Z0-9.]+)?$" >&2
  exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Error: working tree is not clean. Commit or stash changes before releasing." >&2
  exit 1
fi

CURRENT_BRANCH="$(git branch --show-current)"
if [[ "$CURRENT_BRANCH" != "main" ]]; then
  echo "Error: releases must be created from 'main' (current branch: '$CURRENT_BRANCH')." >&2
  exit 1
fi

if git rev-parse -q --verify "refs/tags/${NEW_TAG}" >/dev/null; then
  echo "Error: tag '${NEW_TAG}' already exists." >&2
  exit 1
fi

OLD_TAG="$(awk -F'\\?=' '/^VERSION[[:space:]]*\?=/{gsub(/[[:space:]]/, "", $2); print $2}' Makefile)"
if [[ -z "$OLD_TAG" ]]; then
  echo "Error: could not read current VERSION from Makefile." >&2
  exit 1
fi

if [[ "$OLD_TAG" == "$NEW_TAG" ]]; then
  echo "Error: Makefile VERSION is already '${NEW_TAG}'." >&2
  exit 1
fi

OLD_VER="${OLD_TAG#v}"
NEW_VER="${NEW_TAG#v}"

escape_sed_regex() {
  printf '%s' "$1" | sed -e 's/[.[\*^$|\\]/\\&/g'
}

escape_sed_replacement() {
  printf '%s' "$1" | sed -e 's/[&|\\]/\\&/g'
}

replace_exact() {
  local file="$1"
  local pattern="$2"
  local replacement="$3"
  if [[ ! -f "$file" ]]; then
    return 0
  fi
  local escaped_pattern escaped_replacement
  escaped_pattern="$(escape_sed_regex "$pattern")"
  escaped_replacement="$(escape_sed_replacement "$replacement")"
  sed -e "s|${escaped_pattern}|${escaped_replacement}|g" "$file" > "${file}.tmp"
  mv "${file}.tmp" "$file"
}

# Go & Makefile
replace_exact "Makefile" "VERSION ?= ${OLD_TAG}" "VERSION ?= ${NEW_TAG}"
replace_exact "cmd/siemboxd/main.go" "var version = \"${OLD_TAG}\"" "var version = \"${NEW_TAG}\""
replace_exact "cmd/siembox/main.go" "var version = \"${OLD_TAG}\"" "var version = \"${NEW_TAG}\""
replace_exact "internal/mcp/server.go" "\"version\": \"${OLD_VER}\"" "\"version\": \"${NEW_VER}\""

# E2E suite
replace_exact "e2e/package.json" "\"version\": \"${OLD_VER}\"" "\"version\": \"${NEW_VER}\""
replace_exact "e2e/package.json" "SIEMbox ${OLD_TAG}" "SIEMbox ${NEW_TAG}"
replace_exact "e2e/README.md" "SIEMbox ${OLD_TAG}" "SIEMbox ${NEW_TAG}"
replace_exact "e2e/tests/tier1.mjs" "${OLD_TAG}" "${NEW_TAG}"
replace_exact "e2e/tests/tier4.mjs" "${OLD_TAG}" "${NEW_TAG}"
replace_exact "e2e/lib/mockServer.mjs" "version: '${OLD_TAG}'" "version: '${NEW_TAG}'"

# Shared UI package
replace_exact "packages/ui/package.json" "\"version\": \"${OLD_VER}\"" "\"version\": \"${NEW_VER}\""
replace_exact "packages/ui/src/dom/version.ts" "${OLD_TAG}" "${NEW_TAG}"

# Web console
replace_exact "web/package.json" "\"version\": \"${OLD_VER}\"" "\"version\": \"${NEW_VER}\""
replace_exact "web/src/App.tsx" "${OLD_TAG}" "${NEW_TAG}"
replace_exact "web/src/__tests__/uiSdkAndAgentBridge.test.tsx" "${OLD_TAG}" "${NEW_TAG}"

# Edge Worker
replace_exact "edge-worker/package.json" "\"version\": \"${OLD_VER}\"" "\"version\": \"${NEW_VER}\""
replace_exact "edge-worker/src/index.ts" "${OLD_TAG}" "${NEW_TAG}"
replace_exact "edge-worker/src/mcp.ts" "version: '${OLD_VER}'" "version: '${NEW_VER}'"
replace_exact "edge-worker/src/integrations.ts" "siembox-edge/${OLD_VER}" "siembox-edge/${NEW_VER}"
replace_exact "edge-worker/src/telemetry.ts" "siembox-edge/${OLD_VER}" "siembox-edge/${NEW_VER}"
replace_exact "edge-worker/test/siql-telemetry-rbac-mcp.test.ts" "siembox-edge/${OLD_VER}" "siembox-edge/${NEW_VER}"

# Docs & Marketing sites
replace_exact "docs-site/package.json" "\"version\": \"${OLD_VER}\"" "\"version\": \"${NEW_VER}\""
replace_exact "site/package.json" "\"version\": \"${OLD_VER}\"" "\"version\": \"${NEW_VER}\""

# Rebuild embedded console UI so internal/api/ui/dist matches the bumped version
make build-ui

git add -A
git commit -m "chore(release): ${NEW_TAG}"
git tag -a "${NEW_TAG}" -m "Release ${NEW_TAG}"
git push origin main "${NEW_TAG}"
