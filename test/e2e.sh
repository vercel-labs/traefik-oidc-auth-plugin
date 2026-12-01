#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${VERCEL_OIDC_TOKEN:-}" ]]; then
  echo "Error: VERCEL_OIDC_TOKEN environment variable is required" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

VERCEL_TEAM_SLUG="${VERCEL_TEAM_SLUG:-vercel-labs}"
VERCEL_PROJECT_NAME="${VERCEL_PROJECT_NAME:-traefik-oidc-auth-token-app}"
VERCEL_ENVIRONMENT="${VERCEL_ENVIRONMENT:-production}"
VERCEL_AUDIENCE="${VERCEL_AUDIENCE:-traefik-vercel-auth:ci}"

TRAEFIK_VERSION="${TRAEFIK_VERSION:-v3.8.0}"
WHOAMI_VERSION="${WHOAMI_VERSION:-v1.11.0}"

TRAEFIK_HTTP_PORT="${TRAEFIK_HTTP_PORT:-18080}"
TRAEFIK_API_PORT="${TRAEFIK_API_PORT:-18081}"
WHOAMI_PORT="${WHOAMI_PORT:-14545}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64) ARCH="amd64" ;;
  aarch64 | arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

WORK_DIR="$(mktemp -d)"
BIN_CACHE_DIR="${BIN_CACHE_DIR:-${WORK_DIR}/bin}"
mkdir -p "${BIN_CACHE_DIR}"

TRAEFIK_PID=""
WHOAMI_PID=""

cleanup() {
  local exit_code=$?
  if [[ -n "${TRAEFIK_PID}" ]] && kill -0 "${TRAEFIK_PID}" 2>/dev/null; then
    kill "${TRAEFIK_PID}" 2>/dev/null || true
    wait "${TRAEFIK_PID}" 2>/dev/null || true
  fi
  if [[ -n "${WHOAMI_PID}" ]] && kill -0 "${WHOAMI_PID}" 2>/dev/null; then
    kill "${WHOAMI_PID}" 2>/dev/null || true
    wait "${WHOAMI_PID}" 2>/dev/null || true
  fi
  if [[ ${exit_code} -ne 0 && -f "${WORK_DIR}/traefik.log" ]]; then
    echo "=== Traefik logs ===" >&2
    cat "${WORK_DIR}/traefik.log" >&2
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

TRAEFIK_BIN="${TRAEFIK_BIN:-${BIN_CACHE_DIR}/traefik}"
if [[ ! -x "${TRAEFIK_BIN}" ]]; then
  echo "Downloading Traefik ${TRAEFIK_VERSION} (${OS}/${ARCH})..."
  curl -sSfL "https://github.com/traefik/traefik/releases/download/${TRAEFIK_VERSION}/traefik_${TRAEFIK_VERSION}_${OS}_${ARCH}.tar.gz" \
    | tar -xz -C "${BIN_CACHE_DIR}" traefik
  chmod +x "${TRAEFIK_BIN}"
fi

WHOAMI_BIN="${WHOAMI_BIN:-${BIN_CACHE_DIR}/whoami}"
if [[ ! -x "${WHOAMI_BIN}" ]]; then
  echo "Downloading traefik/whoami ${WHOAMI_VERSION} (${OS}/${ARCH})..."
  curl -sSfL "https://github.com/traefik/whoami/releases/download/${WHOAMI_VERSION}/whoami_${WHOAMI_VERSION}_${OS}_${ARCH}.tar.gz" \
    | tar -xz -C "${BIN_CACHE_DIR}" whoami
  chmod +x "${WHOAMI_BIN}"
fi

# Link the plugin source into Traefik's localPlugins directory
mkdir -p "${WORK_DIR}/plugins-local/src/github.com/vercel-labs"
ln -s "${REPO_ROOT}" "${WORK_DIR}/plugins-local/src/github.com/vercel-labs/traefik-oidc-auth-plugin"

cat > "${WORK_DIR}/traefik.yaml" <<EOF
experimental:
  localPlugins:
    vercelAuth:
      moduleName: github.com/vercel-labs/traefik-oidc-auth-plugin

providers:
  file:
    filename: "${WORK_DIR}/dynamic-conf.yaml"

log:
  level: "DEBUG"

accessLog: {}

entryPoints:
  traefik:
    address: "127.0.0.1:${TRAEFIK_API_PORT}"
  http:
    address: "127.0.0.1:${TRAEFIK_HTTP_PORT}"

api:
  insecure: true
EOF

cat > "${WORK_DIR}/dynamic-conf.yaml" <<EOF
http:
  routers:
    whoami-valid:
      rule: "Host(\`whoami.localhost\`)"
      service: "whoami"
      entryPoints:
        - "http"
      middlewares:
        - "vercelAuthValid"
    whoami-wrong-project:
      rule: "Host(\`wrong-project.localhost\`)"
      service: "whoami"
      entryPoints:
        - "http"
      middlewares:
        - "vercelAuthWrongProject"
    whoami-wrong-audience:
      rule: "Host(\`wrong-audience.localhost\`)"
      service: "whoami"
      entryPoints:
        - "http"
      middlewares:
        - "vercelAuthWrongAudience"

  services:
    whoami:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:${WHOAMI_PORT}"

  middlewares:
    vercelAuthValid:
      plugin:
        vercelAuth:
          issuer: "https://oidc.vercel.com/${VERCEL_TEAM_SLUG}"
          teamSlug: "${VERCEL_TEAM_SLUG}"
          projectName: "${VERCEL_PROJECT_NAME}"
          environment: "${VERCEL_ENVIRONMENT}"
          audience: "${VERCEL_AUDIENCE}"
    vercelAuthWrongProject:
      plugin:
        vercelAuth:
          issuer: "https://oidc.vercel.com/${VERCEL_TEAM_SLUG}"
          teamSlug: "${VERCEL_TEAM_SLUG}"
          projectName: "non-existent-project"
          environment: "${VERCEL_ENVIRONMENT}"
          audience: "${VERCEL_AUDIENCE}"
    vercelAuthWrongAudience:
      plugin:
        vercelAuth:
          issuer: "https://oidc.vercel.com/${VERCEL_TEAM_SLUG}"
          teamSlug: "${VERCEL_TEAM_SLUG}"
          projectName: "${VERCEL_PROJECT_NAME}"
          environment: "${VERCEL_ENVIRONMENT}"
          audience: "wrong-audience"
EOF

echo "Starting whoami on 127.0.0.1:${WHOAMI_PORT}..."
"${WHOAMI_BIN}" --port "${WHOAMI_PORT}" > "${WORK_DIR}/whoami.log" 2>&1 &
WHOAMI_PID=$!

echo "Starting Traefik on 127.0.0.1:${TRAEFIK_HTTP_PORT}..."
(
  cd "${WORK_DIR}"
  "${TRAEFIK_BIN}" --configFile "${WORK_DIR}/traefik.yaml" > "${WORK_DIR}/traefik.log" 2>&1
) &
TRAEFIK_PID=$!

echo "Waiting for Traefik router to become ready..."
READY=0
for _ in $(seq 1 30); do
  STATUS="$(curl -s -o /dev/null -w "%{http_code}" -H "Host: whoami.localhost" "http://127.0.0.1:${TRAEFIK_HTTP_PORT}/" || true)"
  if [[ "${STATUS}" == "401" ]]; then
    READY=1
    break
  fi
  sleep 1
done

if [[ "${READY}" -ne 1 ]]; then
  echo "Error: Traefik did not become ready within 30 seconds (last status: ${STATUS})" >&2
  exit 1
fi

assert_status() {
  local description="$1"
  local expected_status="$2"
  local host="$3"
  shift 3

  local response_file="${WORK_DIR}/response.txt"
  local actual_status
  actual_status="$(curl -s -o "${response_file}" -w "%{http_code}" -H "Host: ${host}" "$@" "http://127.0.0.1:${TRAEFIK_HTTP_PORT}/")"

  if [[ "${actual_status}" != "${expected_status}" ]]; then
    echo "FAIL: ${description} (expected HTTP ${expected_status}, got HTTP ${actual_status})" >&2
    cat "${response_file}" >&2
    echo "" >&2
    exit 1
  fi
  echo "PASS: ${description} (HTTP ${actual_status})"
}

assert_status "Reject request without token" "401" "whoami.localhost"
assert_status "Reject request with malformed token" "401" "whoami.localhost" -H "Authorization: Bearer not-a-valid-jwt"
assert_status "Accept request with valid Vercel OIDC token (Bearer)" "200" "whoami.localhost" -H "Authorization: Bearer ${VERCEL_OIDC_TOKEN}"
assert_status "Accept request with valid Vercel OIDC token (raw)" "200" "whoami.localhost" -H "Authorization: ${VERCEL_OIDC_TOKEN}"
assert_status "Reject valid token when projectName does not match" "401" "wrong-project.localhost" -H "Authorization: Bearer ${VERCEL_OIDC_TOKEN}"
assert_status "Reject valid token when audience does not match" "401" "wrong-audience.localhost" -H "Authorization: Bearer ${VERCEL_OIDC_TOKEN}"

echo "All E2E checks passed."
