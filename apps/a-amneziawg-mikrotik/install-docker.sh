#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

DEFAULT_REPO_URL="https://github.com/aligorov/routeros-aligorov.git"
DEFAULT_BRANCH="main"
DEFAULT_PROJECT="amneziawg-docker"
DEFAULT_CONTAINER="amneziawg-mikrotik"
DEFAULT_MODE="pull"
DEFAULT_IMAGE_TAG="stable"
DEFAULT_WEB_PORT="8092"
DEFAULT_WG_PORT="51821"
DEFAULT_TZ="UTC"
DEFAULT_IPV6_MODE="auto"

TMP_FILES=()
cleanup() {
  local f
  for f in "${TMP_FILES[@]:-}"; do
    if [[ -n "$f" && -e "$f" ]]; then
      rm -f -- "$f"
    fi
  done
}
trap cleanup EXIT INT TERM

info() {
  printf '[INFO] %s\n' "$*"
}

warn() {
  printf '[WARN] %s\n' "$*" >&2
}

die() {
  printf '[ERROR] %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

default_install_dir() {
  local uid
  uid="${EUID:-$(id -u)}"
  if [[ "$uid" -eq 0 ]]; then
    printf '/opt/amneziawg-docker\n'
  else
    printf '%s/amneziawg-docker\n' "${HOME:-/tmp}"
  fi
}

default_tz() {
  if [[ -n "${TZ:-}" ]]; then
    printf '%s\n' "$TZ"
    return
  fi
  if [[ -r /etc/timezone ]]; then
    local tz
    tz="$(tr -d '[:space:]' < /etc/timezone || true)"
    if [[ -n "$tz" ]]; then
      printf '%s\n' "$tz"
      return
    fi
  fi
  printf '%s\n' "$DEFAULT_TZ"
}

usage() {
  cat <<EOF
Install or update A-amneziawg-mikrotik in plain Docker from Git.

Usage:
  $(basename "$0") [options]
  curl -fsSL https://raw.githubusercontent.com/aligorov/routeros-aligorov/main/apps/a-amneziawg-mikrotik/install-docker.sh | bash -s -- [options]

Options:
  --dir PATH            Install directory (default: /opt/amneziawg-docker as root, ~/amneziawg-docker otherwise)
  --repo URL            Git repository URL or local path (default: ${DEFAULT_REPO_URL})
  --branch BRANCH       Git branch or tag (default: ${DEFAULT_BRANCH})
  --mode MODE           pull | build (default: ${DEFAULT_MODE})
                          pull:  pull prebuilt multi-arch image from GHCR (recommended, fast)
                          build: build Docker image locally from Git sources
  --tag TAG             GHCR image tag for --mode pull (default: ${DEFAULT_IMAGE_TAG})
  --apk-mirror URL      Alpine APK mirror URL for --mode build (e.g. http://dl-cdn.alpinelinux.org/alpine or https://mirror.yandex.ru/mirrors/alpine)
  --build-network NET   Docker build network mode for --mode build (e.g. host)
  --platform PLATFORM   Target Docker platform, e.g. linux/amd64 or linux/arm64 (default: host arch)
  --project NAME        Docker Compose project name (default: ${DEFAULT_PROJECT})
  --name NAME           Container name (default: ${DEFAULT_CONTAINER}, or project name when --project differs)
  --web-port PORT       Host port for Web UI and /health (default: ${DEFAULT_WEB_PORT})
  --wg-port PORT        Host UDP port for AmneziaWG/WireGuard (default: ${DEFAULT_WG_PORT})
  --health-port PORT    Optional host TCP port for strict tunnel health :8081/health
  --dns-port PORT       Optional host UDP/TCP port for built-in DNS forwarder :53
  --bind IP             Bind host ports only to this IP (e.g. 127.0.0.1 or LAN IP)
  --tz TZ               Container timezone (default: system / ${DEFAULT_TZ})
  --ipv6                Force-enable IPv6 sysctls and AWG_ENABLE_IPV6=on
  --no-ipv6             Disable IPv6 sysctls and set AWG_ENABLE_IPV6=off
  --no-start            Prepare files and image without starting the container
  -h, --help            Show this help

Examples:
  # Fast install from GHCR multi-arch image (x64 & arm64):
  $(basename "$0")

  # Install with optional DNS port 5353 and Linux x64 explicit platform:
  $(basename "$0") --platform linux/amd64 --dns-port 5353

  # Build from Git sources using host build network & Alpine mirror:
  $(basename "$0") --mode build --build-network host --apk-mirror https://mirror.yandex.ru/mirrors/alpine --no-ipv6
EOF
}

validate_port() {
  local label="$1" value="$2"
  [[ "$value" =~ ^[0-9]+$ ]] || die "Invalid ${label}: '${value}' (expected 1..65535)"
  (( 10#$value >= 1 && 10#$value <= 65535 )) || die "Invalid ${label}: '${value}' (expected 1..65535)"
}

validate_identifier() {
  local label="$1" value="$2"
  [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die "Invalid ${label}: '${value}'"
}

validate_branch() {
  local value="$1"
  [[ -n "$value" && "$value" =~ ^[a-zA-Z0-9._/-]+$ && "$value" != -* && "$value" != *".."* ]] || \
    die "Invalid branch/tag: '${value}'"
}

validate_repo_url() {
  local value="$1"
  [[ -n "$value" && "$value" != -* && "$value" != *[[:space:]]* ]] || \
    die "Invalid repository URL/path: '${value}'"
}

validate_platform() {
  local value="$1"
  [[ "$value" =~ ^[a-zA-Z0-9._-]+/[a-zA-Z0-9._/-]+$ ]] || \
    die "Invalid platform: '${value}' (expected e.g. linux/amd64)"
}

validate_tz() {
  local value="$1"
  [[ -n "$value" && "$value" =~ ^[a-zA-Z0-9._:+/-]+$ ]] || \
    die "Invalid timezone: '${value}'"
}

validate_apk_mirror() {
  local value="$1"
  [[ "$value" =~ ^https?://[a-zA-Z0-9._:/-]+$ ]] || \
    die "Invalid --apk-mirror URL: '${value}'"
}

normalize_bind_addr() {
  local value="$1"
  if [[ -z "$value" ]]; then
    printf '\n'
    return
  fi
  if [[ "$value" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf '%s\n' "$value"
    return
  fi
  if [[ "$value" =~ ^\[[0-9a-fA-F:]+\]$ ]]; then
    printf '%s\n' "$value"
    return
  fi
  if [[ "$value" =~ ^[0-9a-fA-F:]+$ && "$value" == *:* ]]; then
    printf '[%s]\n' "$value"
    return
  fi
  die "Invalid bind address: '${value}'"
}

make_temp_file() {
  local tmp
  tmp="$(mktemp "$1")"
  TMP_FILES+=("$tmp")
  printf '%s\n' "$tmp"
}

check_prereqs() {
  local start_stack="$1"
  need_cmd git
  need_cmd docker
  docker compose version >/dev/null 2>&1 || \
    die "Docker Compose v2 ('docker compose') is required."

  if ! docker info >/dev/null 2>&1; then
    die "Cannot connect to Docker daemon. Ensure Docker is running and you have permission (try sudo or adding user to 'docker' group)."
  fi

  if [[ "$start_stack" -eq 1 && "$(uname -s)" == "Linux" && ! -e /dev/net/tun ]]; then
    die "TUN device /dev/net/tun not found on Linux host. Run 'sudo modprobe tun' or enable TUN/TAP on your VPS."
  fi
}

sync_repo() {
  local repo_url="$1" branch="$2" repo_dir="$3"
  if [[ -d "$repo_dir/.git" ]]; then
    info "Updating existing Git checkout in ${repo_dir}..."
    if [[ -n "$(git -C "$repo_dir" status --porcelain)" ]]; then
      die "Git checkout ${repo_dir} has local modifications. Clean or remove it before retrying."
    fi
    git -C "$repo_dir" remote set-url origin -- "$repo_url"
    if [[ -d "$repo_url" ]]; then
      git -C "$repo_dir" fetch origin -- "$branch"
    else
      git -C "$repo_dir" fetch --depth 1 origin -- "$branch"
    fi
    git -C "$repo_dir" checkout -B "$branch" FETCH_HEAD
  else
    if [[ -e "$repo_dir" ]]; then
      if [[ -n "$(ls -A "$repo_dir" 2>/dev/null || true)" ]]; then
        die "Target path ${repo_dir} exists and is not an empty directory or Git repo."
      fi
    fi
    info "Cloning ${repo_url} (branch: ${branch}) into ${repo_dir}..."
    if [[ -d "$repo_url" ]]; then
      git clone --branch "$branch" -- "$repo_url" "$repo_dir"
    else
      git clone --branch "$branch" --depth 1 -- "$repo_url" "$repo_dir"
    fi
  fi

  [[ -f "${repo_dir}/apps/a-amneziawg-mikrotik/docker-compose.yml" ]] || \
    die "Missing apps/a-amneziawg-mikrotik/docker-compose.yml in ${repo_dir}"
  [[ -f "${repo_dir}/apps/a-amneziawg-mikrotik/image/Dockerfile" ]] || \
    die "Missing apps/a-amneziawg-mikrotik/image/Dockerfile in ${repo_dir}"
}

detect_ipv6() {
  local ipv6_mode="$1"
  case "$ipv6_mode" in
    on) return 0 ;;
    off) return 1 ;;
    auto)
      if [[ "$(uname -s)" == "Linux" ]]; then
        [[ -e /proc/sys/net/ipv6/conf/all/forwarding && -e /proc/sys/net/ipv6/conf/all/disable_ipv6 ]]
        return $?
      fi
      return 0
      ;;
    *)
      die "Invalid IPv6 mode: ${ipv6_mode}"
      ;;
  esac
}

write_override_file() {
  local override_file="$1" platform="$2" bind_addr="$3" health_port="$4" dns_port="$5" \
        mode="$6" apk_mirror="$7" build_network="$8"
  local include_build=0
  if [[ "$mode" == "build" && ( -n "$apk_mirror" || -n "$build_network" ) ]]; then
    include_build=1
  fi
  if [[ -z "$platform" && -z "$health_port" && -z "$dns_port" && "$include_build" -eq 0 ]]; then
    rm -f -- "$override_file"
    return 1
  fi

  local tmp bind_prefix=""
  if [[ -n "$bind_addr" ]]; then
    bind_prefix="${bind_addr}:"
  fi

  tmp="$(make_temp_file "${override_file}.XXXXXX")"
  {
    printf 'services:\n'
    printf '  amneziawg:\n'
    if [[ -n "$platform" ]]; then
      printf '    platform: "%s"\n' "$platform"
    fi
    if [[ "$include_build" -eq 1 ]]; then
      printf '    build:\n'
      if [[ -n "$build_network" ]]; then
        printf '      network: "%s"\n' "$build_network"
      fi
      if [[ -n "$apk_mirror" ]]; then
        printf '      args:\n'
        printf '        ALPINE_MIRROR: "%s"\n' "$apk_mirror"
      fi
    fi
    if [[ -n "$health_port" || -n "$dns_port" ]]; then
      printf '    ports:\n'
      if [[ -n "$health_port" ]]; then
        printf '      - "%s%s:8081/tcp"\n' "$bind_prefix" "$health_port"
      fi
      if [[ -n "$dns_port" ]]; then
        printf '      - "%s%s:53/udp"\n' "$bind_prefix" "$dns_port"
        printf '      - "%s%s:53/tcp"\n' "$bind_prefix" "$dns_port"
      fi
    fi
  } > "$tmp"
  chmod 644 "$tmp"
  mv -f -- "$tmp" "$override_file"
  return 0
}

write_env_file() {
  local env_file="$1" project="$2" compose_files="$3" image="$4" container="$5" \
        bind_addr="$6" web_port="$7" wg_port="$8" tz="$9"

  local tmp
  tmp="$(make_temp_file "${env_file}.XXXXXX")"
  {
    printf '# Generated by install-docker.sh\n'
    printf 'COMPOSE_PROJECT_NAME=%s\n' "$project"
    printf 'COMPOSE_PATH_SEPARATOR=:\n'
    printf 'COMPOSE_FILE=%s\n' "$compose_files"
    printf 'AWG_IMAGE=%s\n' "$image"
    printf 'AWG_CONTAINER_NAME=%s\n' "$container"
    printf 'AWG_BIND_ADDR=%s\n' "$bind_addr"
    printf 'AWG_WEB_PORT=%s\n' "$web_port"
    printf 'AWG_WG_PORT=%s\n' "$wg_port"
    printf 'TZ=%s\n' "$tz"
  } > "$tmp"
  chmod 644 "$tmp"
  mv -f -- "$tmp" "$env_file"
}

run_compose() {
  local install_dir="$1"
  shift
  (
    cd -- "$install_dir"
    COMPOSE_BAKE=false docker compose "$@"
  )
}

wait_for_ready() {
  local install_dir="$1"
  local cid="" status="" attempt

  for (( attempt = 1; attempt <= 45; attempt++ )); do
    cid="$(run_compose "$install_dir" ps -q amneziawg 2>/dev/null || true)"
    if [[ -n "$cid" ]]; then
      status="$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || true)"
      if [[ "$status" == "exited" || "$status" == "dead" ]]; then
        run_compose "$install_dir" logs --tail 40 amneziawg >&2 || true
        die "Container stopped unexpectedly (status: ${status}). See logs above."
      fi
      if [[ "$status" == "running" ]] && \
         docker exec "$cid" /bin/sh -c 'url=$(/usr/bin/awg-ctl config health-url) && wget -q -T 3 -O /dev/null "$url"' >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 1
  done

  run_compose "$install_dir" logs --tail 40 amneziawg >&2 || true
  die "Timed out waiting for container readiness check (/health)."
}

main() {
  local install_dir repo_url branch project container mode image_tag platform \
        web_port wg_port health_port dns_port bind_addr tz ipv6_mode start_stack \
        apk_mirror build_network container_explicit=0

  install_dir="${AWG_INSTALL_DIR:-$(default_install_dir)}"
  repo_url="${AWG_REPO_URL:-$DEFAULT_REPO_URL}"
  branch="${AWG_BRANCH:-$DEFAULT_BRANCH}"
  project="${AWG_PROJECT_NAME:-$DEFAULT_PROJECT}"
  if [[ -n "${AWG_CONTAINER_NAME:-}" ]]; then
    container="$AWG_CONTAINER_NAME"
    container_explicit=1
  else
    container="$DEFAULT_CONTAINER"
  fi
  mode="${AWG_INSTALL_MODE:-$DEFAULT_MODE}"
  image_tag="${AWG_IMAGE_TAG:-$DEFAULT_IMAGE_TAG}"
  platform="${AWG_PLATFORM:-}"
  web_port="${AWG_WEB_PORT:-$DEFAULT_WEB_PORT}"
  wg_port="${AWG_WG_PORT:-$DEFAULT_WG_PORT}"
  health_port="${AWG_HEALTH_PORT:-}"
  dns_port="${AWG_DNS_PORT:-}"
  bind_addr="${AWG_BIND_ADDR:-}"
  tz="$(default_tz)"
  ipv6_mode="${AWG_IPV6_MODE:-$DEFAULT_IPV6_MODE}"
  apk_mirror="${AWG_APK_MIRROR:-}"
  build_network="${AWG_BUILD_NETWORK:-}"
  start_stack=1

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dir=*) install_dir="${1#*=}"; shift ;;
      --dir) [[ $# -ge 2 ]] || die "Missing value for --dir"; install_dir="$2"; shift 2 ;;
      --repo=*) repo_url="${1#*=}"; shift ;;
      --repo) [[ $# -ge 2 ]] || die "Missing value for --repo"; repo_url="$2"; shift 2 ;;
      --branch=*) branch="${1#*=}"; shift ;;
      --branch) [[ $# -ge 2 ]] || die "Missing value for --branch"; branch="$2"; shift 2 ;;
      --mode=*) mode="${1#*=}"; shift ;;
      --mode) [[ $# -ge 2 ]] || die "Missing value for --mode"; mode="$2"; shift 2 ;;
      --tag=*) image_tag="${1#*=}"; shift ;;
      --tag) [[ $# -ge 2 ]] || die "Missing value for --tag"; image_tag="$2"; shift 2 ;;
      --apk-mirror=*) apk_mirror="${1#*=}"; shift ;;
      --apk-mirror) [[ $# -ge 2 ]] || die "Missing value for --apk-mirror"; apk_mirror="$2"; shift 2 ;;
      --build-network=*) build_network="${1#*=}"; shift ;;
      --build-network) [[ $# -ge 2 ]] || die "Missing value for --build-network"; build_network="$2"; shift 2 ;;
      --platform=*) platform="${1#*=}"; shift ;;
      --platform) [[ $# -ge 2 ]] || die "Missing value for --platform"; platform="$2"; shift 2 ;;
      --project=*) project="${1#*=}"; shift ;;
      --project) [[ $# -ge 2 ]] || die "Missing value for --project"; project="$2"; shift 2 ;;
      --name=*) container="${1#*=}"; container_explicit=1; shift ;;
      --name) [[ $# -ge 2 ]] || die "Missing value for --name"; container="$2"; container_explicit=1; shift 2 ;;
      --web-port=*) web_port="${1#*=}"; shift ;;
      --web-port) [[ $# -ge 2 ]] || die "Missing value for --web-port"; web_port="$2"; shift 2 ;;
      --wg-port=*) wg_port="${1#*=}"; shift ;;
      --wg-port) [[ $# -ge 2 ]] || die "Missing value for --wg-port"; wg_port="$2"; shift 2 ;;
      --health-port=*) health_port="${1#*=}"; shift ;;
      --health-port) [[ $# -ge 2 ]] || die "Missing value for --health-port"; health_port="$2"; shift 2 ;;
      --dns-port=*) dns_port="${1#*=}"; shift ;;
      --dns-port) [[ $# -ge 2 ]] || die "Missing value for --dns-port"; dns_port="$2"; shift 2 ;;
      --bind=*) bind_addr="${1#*=}"; shift ;;
      --bind) [[ $# -ge 2 ]] || die "Missing value for --bind"; bind_addr="$2"; shift 2 ;;
      --tz=*) tz="${1#*=}"; shift ;;
      --tz) [[ $# -ge 2 ]] || die "Missing value for --tz"; tz="$2"; shift 2 ;;
      --ipv6) ipv6_mode="on"; shift ;;
      --no-ipv6) ipv6_mode="off"; shift ;;
      --no-start) start_stack=0; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "Unknown option: $1 (use --help for usage)" ;;
    esac
  done

  if [[ "$container_explicit" -eq 0 && "$project" != "$DEFAULT_PROJECT" ]]; then
    container="$project"
  fi

  [[ -n "$install_dir" && "$install_dir" != *[[:cntrl:]]* ]] || die "Invalid install directory."
  validate_repo_url "$repo_url"
  validate_branch "$branch"
  validate_identifier "project name" "$project"
  validate_identifier "container name" "$container"
  validate_port "web port" "$web_port"
  validate_port "wg port" "$wg_port"
  [[ -z "$health_port" ]] || validate_port "health port" "$health_port"
  [[ -z "$dns_port" ]] || validate_port "dns port" "$dns_port"
  [[ -z "$platform" ]] || validate_platform "$platform"
  [[ -z "$apk_mirror" ]] || validate_apk_mirror "$apk_mirror"
  [[ -z "$build_network" ]] || validate_identifier "build network" "$build_network"
  validate_tz "$tz"
  bind_addr="$(normalize_bind_addr "$bind_addr")"

  case "$mode" in
    build|pull) ;;
    *) die "Invalid --mode '${mode}' (expected 'build' or 'pull')" ;;
  esac
  validate_identifier "image tag" "$image_tag"

  check_prereqs "$start_stack"

  if [[ -d "$repo_url" ]]; then
    repo_url="$(cd -- "$repo_url" && pwd -P)"
  fi
  mkdir -p -- "$install_dir"
  install_dir="$(cd -- "$install_dir" && pwd -P)"
  local repo_dir env_file override_file compose_files image ipv6_enabled=0
  repo_dir="${install_dir%/}/repo"
  env_file="${install_dir%/}/.env"
  override_file="${install_dir%/}/docker-compose.override.yml"

  sync_repo "$repo_url" "$branch" "$repo_dir"

  compose_files="${repo_dir}/apps/a-amneziawg-mikrotik/docker-compose.yml"
  if detect_ipv6 "$ipv6_mode"; then
    ipv6_enabled=1
    compose_files="${compose_files}:${repo_dir}/apps/a-amneziawg-mikrotik/docker-compose.ipv6.yml"
    info "IPv6 kernel support detected (mode: ${ipv6_mode}); IPv6 sysctls enabled."
  else
    warn "IPv6 disabled (mode: ${ipv6_mode} or host lacks /proc/sys/net/ipv6); configuring AWG_ENABLE_IPV6=off."
  fi

  if write_override_file "$override_file" "$platform" "$bind_addr" "$health_port" "$dns_port" "$mode" "$apk_mirror" "$build_network"; then
    compose_files="${compose_files}:${override_file}"
  fi

  if [[ "$mode" == "build" ]]; then
    local project_lc
    project_lc="$(printf '%s' "$project" | tr '[:upper:]' '[:lower:]')"
    image="amneziawg-mikrotik:${project_lc}"
  else
    image="ghcr.io/aligorov/routeros-aligorov/amneziawg-mikrotik:${image_tag}"
  fi

  write_env_file \
    "$env_file" \
    "$project" \
    "$compose_files" \
    "$image" \
    "$container" \
    "$bind_addr" \
    "$web_port" \
    "$wg_port" \
    "$tz"

  if [[ "$mode" == "build" ]]; then
    info "Building Docker image (${image}${platform:+, platform=${platform}})..."
    run_compose "$install_dir" build amneziawg
  else
    info "Pulling Docker image (${image}${platform:+, platform=${platform}})..."
    run_compose "$install_dir" pull amneziawg
  fi

  if [[ "$ipv6_enabled" -eq 0 || "$ipv6_mode" == "on" ]]; then
    local running_cid ipv6_setting="off"
    if [[ "$ipv6_enabled" -eq 1 ]]; then
      ipv6_setting="on"
    fi
    running_cid="$(run_compose "$install_dir" ps -q amneziawg 2>/dev/null || true)"
    if [[ -n "$running_cid" ]]; then
      run_compose "$install_dir" stop amneziawg >/dev/null
    fi
    info "Setting startup option AWG_ENABLE_IPV6=${ipv6_setting} in SQLite config..."
    run_compose "$install_dir" run --rm --no-deps -T amneziawg config init >/dev/null
    printf '{"AWG_ENABLE_IPV6":"%s"}\n' "$ipv6_setting" | \
      run_compose "$install_dir" run --rm --no-deps -T amneziawg config update-startup >/dev/null
  fi

  if [[ "$start_stack" -eq 0 ]]; then
    info "Prepared installation in ${install_dir} (--no-start set)."
    printf 'To start: cd "%s" && docker compose up -d --no-build\n' "$install_dir"
    exit 0
  fi

  info "Starting ${container}..."
  run_compose "$install_dir" up -d --no-build --remove-orphans
  wait_for_ready "$install_dir"

  local display_host="${bind_addr:-<host-ip>}"
  if [[ "$display_host" == "0.0.0.0" ]]; then
    display_host="<host-ip>"
  fi

  printf '\n'
  info "A-amneziawg-mikrotik is running and ready."
  printf '  Install dir : %s\n' "$install_dir"
  printf '  Container   : %s (%s)\n' "$container" "$image"
  printf '  Web UI      : http://%s:%s/\n' "$display_host" "$web_port"
  printf '  Health (UI) : http://%s:%s/health\n' "$display_host" "$web_port"
  if [[ -n "$health_port" ]]; then
    printf '  Health (tun): http://%s:%s/health\n' "$display_host" "$health_port"
  fi
  if [[ -n "$dns_port" ]]; then
    printf '  DNS listener: %s:%s (udp/tcp)\n' "$display_host" "$dns_port"
  fi
  printf '  AWG UDP port: %s/udp\n' "$wg_port"
  printf '\n'
  printf 'Useful commands:\n'
  printf '  cd "%s" && docker compose ps\n' "$install_dir"
  printf '  cd "%s" && docker compose logs -f\n' "$install_dir"
  printf '  cd "%s" && docker compose down    # keeps awg-config volume\n' "$install_dir"
}

main "$@"
