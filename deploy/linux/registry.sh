# Where updates are downloaded from, and what to say when that does not work. Functions only:
# update.sh and upgrade.sh source this file, and update-windows.ps1 sends it into the machine, so
# it uses nothing from common.sh. It is part of a block to paste: no backticks, ASCII only.
# shellcheck shell=sh

# <host>/<path>, without https:// and without a / at the end.
registry_valid() {
  case "$1" in *[!A-Za-z0-9./:_-]*) return 1 ;; esac
  printf '%s\n' "$1" | LC_ALL=C grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)+$'
}

# A registry can hold its repository name in the path or in front of the host. The same address in
# the other form, or nothing when there is none:
#   registry.example.com/ghcr-io/lazare2/sbom  <->  ghcr-io.registry.example.com/lazare2/sbom
registry_other_form() {
  of_host="${1%%/*}"; of_path="${1#*/}"
  case "$of_host/$of_path" in
    # The name is in both places already: once is enough.
    "${of_path%%/*}".*/*/*/*) printf '%s' "$of_host/${of_path#*/}"; return ;;
  esac
  case "$of_path" in
    */*/*) printf '%s' "${of_path%%/*}.$of_host/${of_path#*/}" ;;
    *) of_rest="${of_host#*.}"
      case "$of_rest" in "$of_host") ;; *.*) printf '%s' "$of_rest/${of_host%%.*}/$of_path" ;; esac ;;
  esac
}

# What Docker's message in the file $1 means, as one word.
registry_why() {
  if grep -q 'unable to load CA cert' "$1"; then echo ca-damaged
  elif grep -q 'signed by unknown authority' "$1"; then echo untrusted
  elif grep -Eq 'x509:|failed to verify certificate' "$1"; then echo certificate
  elif grep -Eqi 'no such host|server misbehaving|name resolution' "$1"; then echo name
  elif grep -Eqi 'unauthorized|denied|authentication required|no basic auth|authorization failed|403 forbidden' "$1"; then echo login
  elif grep -Eqi 'not found|manifest unknown|name unknown' "$1"; then echo path
  elif grep -Eqi 'timeout|timed out|refused|unreachable|no route|deadline exceeded|proxyconnect|connection reset|EOF' "$1"; then echo unreachable
  else echo other; fi
}

# registry_explain <word from registry_why> <host/path>
registry_explain() {
  ex_host="${2%%/*}"
  case "$1" in
    name) echo "NAME NOT FOUND: this machine cannot find $ex_host. Check the spelling, and the DNS server of this machine." ;;
    unreachable) echo "NOT REACHABLE: $ex_host does not answer. The firewall must allow HTTPS from this machine to it."
      [ "$ex_host" != ghcr.io ] || echo "For ghcr.io, also to pkg-containers.githubusercontent.com. Or use a registry of your own: --registry (Windows: -Registry)."
      echo "Docker does not read the proxy in .env: README.md, 'Updating from the registry'." ;;
    untrusted) echo "CERTIFICATE NOT TRUSTED: this machine does not know the CA that signed the certificate of $ex_host."
      echo "On Windows Server: update-windows -Registry $2 offers to take it from Windows. On Linux: update.sh --registry $2 --registry-ca <file from IT>." ;;
    ca-damaged) echo "DAMAGED CA FILE: Docker cannot read /etc/docker/certs.d/$ex_host/ca.crt."
      echo "On Windows Server: update-windows -Registry $2 replaces it. On Linux: update.sh --registry $2 --registry-ca <file from IT>." ;;
    certificate) echo "CERTIFICATE NOT ACCEPTED: the certificate of $ex_host is expired or made for another name. Docker's message above says which. A CA file does not help: the registry needs a new certificate, or another address." ;;
    login) echo "LOGIN NEEDED: $ex_host does not give this image without a login, or the account may not read it."
      echo "Use an account that may only read. On Windows Server: update-windows -Registry $2 asks for it. On Linux: sudo docker login $ex_host" ;;
    path) echo "PATH NOT FOUND: $ex_host answers, but has no such image at $2."
      ex_other="$(registry_other_form "$2")"
      if [ "$ex_host" != ghcr.io ]; then
        echo "The address needs the name of the repository, in one of two forms: <name>.<host>/lazare2/sbom or <host>/<name>/lazare2/sbom."
        [ -z "$ex_other" ] || echo "Yours in the other form: $ex_other"
        echo "If the address is right: the repository must be of the type Docker and point to https://ghcr.io, and the registry itself must reach ghcr.io and pkg-containers.githubusercontent.com. Artifactory says 'not found' for all of these."
      fi ;;
    *) echo "The download failed. Docker's message above says why." ;;
  esac
  echo "Nothing was changed."
}

# Downloads an image. Only a connection that fails is tried again.
pull_image() {
  pi_log="$(mktemp)"; pi_try=1
  while :; do
    { docker pull "$1" 2>&1; echo "exit $?"; } | tee "$pi_log" | sed '/^exit [0-9]*$/d'
    if grep -q '^exit 0$' "$pi_log"; then rm -f "$pi_log"; return 0; fi
    pi_why="$(registry_why "$pi_log")"
    if [ "$pi_why" != unreachable ] || [ "$pi_try" -ge 3 ]; then break; fi
    pi_try=$((pi_try + 1)); sleep 5
  done
  rm -f "$pi_log"
  registry_explain "$pi_why" "${1%/*}" >&2
  exit 1
}

# Every certificate in a PEM file: subject, end date, SHA-256. Fails when one cannot be read.
registry_ca_show() {
  cs_dir="$(mktemp -d)"
  tr -d '\r' < "$1" | awk -v d="$cs_dir" '/-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/" n)}'
  cs_n=0; cs_bad=0
  while [ -f "$cs_dir/$((cs_n + 1))" ]; do
    cs_n=$((cs_n + 1))
    openssl x509 -in "$cs_dir/$cs_n" -noout -checkend 0 >/dev/null 2>&1 &&
      openssl x509 -in "$cs_dir/$cs_n" -noout -subject -enddate -fingerprint -sha256 2>/dev/null || cs_bad=1
  done
  rm -rf "$cs_dir"
  [ "$cs_n" -gt 0 ] && [ "$cs_bad" -eq 0 ]
}

# registry_set <installation> <host/path> <version or latest> [<CA file>] [login]
#
# Tries the address by downloading the small release package. Only when that works are the address
# (.env), the CA file (/etc/docker/certs.d/<host>/ca.crt) and the login kept. Otherwise all three
# are put back as they were. login: "ask" lets docker login ask in this terminal; "given" uses
# SBOM_LOGIN_USER and SBOM_LOGIN_PASSWORD, which go to Docker as input and are written nowhere else.
#
# Exit: 0 saved, 2 not an address, 10 untrusted, 11 damaged CA file, 12 login needed, 1 other.
registry_set() (
  home="$1"; reg="$2"; tag="${3:-latest}"; ca="${4:-}"; login="${5:-}"
  host="${reg%%/*}"; dir="/etc/docker/certs.d/$host"; config="${DOCKER_CONFIG:-${HOME:-/root}/.docker}/config.json"
  if ! registry_valid "$reg"; then
    echo "Not an address: $reg. It must look like registry.example.com/ghcr-io/lazare2/sbom: no https://, no / at the end. Nothing was changed."; exit 2
  fi
  [ -f "$home/.env" ] || { echo "$home/.env not found. Nothing was changed."; exit 1; }
  umask 077
  old="$(mktemp -d)"; kept=0; made=""
  for f in "$dir" "${dir%/*}"; do [ -d "$f" ] || made="$made $f"; done
  for f in "$dir/ca.crt" "$config" "$home/.env"; do [ ! -f "$f" ] || cp -p "$f" "$old/$(basename "$f")"; done
  put_back() {
    if [ "$kept" -eq 0 ]; then
      for f in "$dir/ca.crt" "$config" "$home/.env"; do
        if [ -f "$old/$(basename "$f")" ]; then cmp -s "$old/$(basename "$f")" "$f" || cp -p "$old/$(basename "$f")" "$f"; else rm -f "$f"; fi
      done
      rm -f "$dir/ca.new" "$home/.env.new"
      for f in $made; do rmdir "$f" 2>/dev/null || true; done
    fi
    rm -rf "$old"
  }
  # PIPE: when the connection to this machine breaks, the next message must not end this before put_back.
  trap put_back EXIT; trap 'exit 1' HUP INT TERM; trap '' PIPE

  if [ -n "$ca" ]; then
    command -v openssl >/dev/null 2>&1 || { echo "openssl is not installed, so the CA file cannot be checked. Nothing was changed."; exit 1; }
    registry_ca_show "$ca" >/dev/null || { echo "The CA file cannot be read by openssl, or a certificate in it has expired. Nothing was changed."; exit 1; }
    mkdir -p "$dir" && chmod 0755 /etc/docker/certs.d "$dir"
    tr -d '\r' < "$ca" > "$dir/ca.new" && chmod 0644 "$dir/ca.new" && mv -f "$dir/ca.new" "$dir/ca.crt"
  fi

  log="$old/log"; ok=1
  case "$login" in
    ask) docker login "$host" </dev/tty || { echo "The login did not work. Nothing was changed."; exit 1; } ;;
    given) printf '%s' "$SBOM_LOGIN_PASSWORD" | docker login --username "$SBOM_LOGIN_USER" --password-stdin "$host" >"$log" 2>&1 || ok=0 ;;
  esac
  [ "$ok" -eq 0 ] || docker pull "$reg/release:$tag" </dev/null >"$log" 2>&1 || ok=0
  if [ "$ok" -eq 0 ]; then
    grep -v '^$' "$log" | tail -n 3
    why="$(registry_why "$log")"
    if [ "$why" = untrusted ] && [ -n "$ca" ]; then echo "The CA file did not help: it is not the CA of this registry."; fi
    registry_explain "$why" "$reg"
    case "$why" in untrusted) exit 10 ;; ca-damaged) exit 11 ;; login) exit 12 ;; *) exit 1 ;; esac
  fi

  # A line that Docker cannot read keeps the whole platform from starting, so that is checked too.
  cp -p "$home/.env" "$home/.env.new"
  { grep -v 'SBOM_REGISTRY=' "$home/.env" || true; printf 'SBOM_REGISTRY=%s\n' "$reg"; } > "$home/.env.new"
  mv -f "$home/.env.new" "$home/.env"
  if ! ( cd "$home" && docker compose config -q ) >"$log" 2>&1; then
    tail -n 2 "$log"; echo "Docker cannot read $home/.env with the new line. Nothing was changed."; exit 1
  fi
  kept=1
  echo "Updates now come from $reg (SBOM_REGISTRY in $home/.env)."
)
