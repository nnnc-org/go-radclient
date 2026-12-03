#!/usr/bin/env bash
#
# radius-mschapv2-zabbix.sh: run an MSCHAPv2 probe (PEAP-MSCHAPv2 by default)
# with `radius-client --json` and push the result to Zabbix with zabbix_sender.
#
# Pairs with template_radius_mschapv2.yaml. This script parses nothing: it
# sends the whole JSON document to one trapper item, and the template's
# dependent items pull the metrics out of it with JSONPath.
#
# Three values are sent in one zabbix_sender call:
#
#   <prefix>.json              the radius-client document (only if it is JSON)
#   <prefix>.probe.exit_code   radius-client's exit code, or 124 on timeout
#   <prefix>.wrapper.error     why no document was sent, or "" when one was
#
# radius-client exits 0 whenever the probe ran, even if the server rejected
# the credentials or timed out; that is data in the document. Exit 2 means the
# probe could not run, and the document still comes through with
# probe.ran=false.
#
# The key prefix differs from the EAP-TLS wrapper's (radius.eaptls), so both
# templates can be linked to the same Zabbix host.
#
# Requires: bash 4+, jq, zabbix_sender, coreutils `timeout`.

set -uo pipefail

prog=${0##*/}

usage() {
	cat <<EOF
Usage: $prog [options] [-- extra radius-client flags]

RADIUS target (MSCHAPv2):
  --target ADDR            RADIUS server address (required)
  --protocol PROTO         peap-ms-chapv2 (default), eap-ttls-eap-ms-chapv2,
                           or eap-ms-chapv2 (no TLS tunnel)
  --transport udp|tls      RADIUS/UDP (default) or RADIUS/TLS (RadSec)
  --secret-file FILE       File holding the RADIUS shared secret (udp). The
                           RADIUS_SECRET environment variable is used if unset.
  --username NAME          Inner identity, the account to authenticate (required)
  --password-file FILE     File holding its password. The RADIUS_PASSWORD
                           environment variable is used if unset.
  --anonymous-username ID  Outer identity, e.g. anonymous@example.org. Must
                           carry the realm for roaming (eduroam) to route it.
  --tunnel-ca-cert FILE    CA that issued the server's tunnel certificate
                           (required for peap/ttls unless --insecure)
  --server-name NAME       Expected server certificate name; enables the
                           name_match check (strongly recommended: it is what
                           stops a rogue server harvesting the credentials)
  --tls-version 1.2|1.3    Tunnel TLS version (radius-client default: 1.2)
  --radsec-ca FILE         RadSec server CA (--transport tls only; required
                           unless --insecure)
  --radsec-cert FILE       RadSec client cert+key (--transport tls only)
  --insecure               Do not verify server certificates at any layer
                           (passes --insecure to radius-client). Expiry is
                           still reported, but chain_valid and valid become
                           null, so triggers on them never fire. Without
                           verification a rogue server can harvest the
                           password: for testing only.

Zabbix:
  --zabbix-server HOST     Zabbix server or proxy (or use --zabbix-config)
  --zabbix-port PORT       Trapper port (default 10051)
  --zabbix-config FILE     Agent config to take Server/Hostname/TLS from
  --zabbix-host NAME       Host name as configured in Zabbix (required unless
                           the --zabbix-config file sets Hostname)
  --key-prefix PREFIX      Item key prefix (default radius.mschapv2)
  --sender-arg ARG         Extra zabbix_sender argument, repeatable, e.g.
                           --sender-arg --tls-connect --sender-arg psk

Runtime:
  --radius-client PATH     radius-client binary (default: radius-client on PATH)
  --timeout SECONDS        Hard limit on the probe (default 25)
  --dry-run                Print the zabbix_sender input instead of sending
  -v, --verbose            Show radius-client stderr and zabbix_sender output
  -h, --help               This help

Anything after "--" is passed to radius-client unchanged, e.g.
  -- --udp-timeout 2s --udp-retries 2 --attrs-to-send "Service-Type:Login"

Example:
  $prog --target radius.example.org --secret-file /etc/zabbix/radius.secret \\
      --username probe@example.org --password-file /etc/zabbix/probe.password \\
      --anonymous-username anonymous@example.org \\
      --tunnel-ca-cert /etc/zabbix/server-ca.pem --server-name radius.example.org \\
      --zabbix-server zabbix.example.org --zabbix-host radius.example.org
EOF
}

die() {
	echo "$prog: $*" >&2
	exit 2
}

# First line of a file, trailing CR stripped.
read_secret_file() {
	local v=""
	[[ -r $1 ]] || die "cannot read $1"
	IFS= read -r v <"$1" || true
	printf '%s' "${v%$'\r'}"
}

# --- options ---------------------------------------------------------------

target=""
protocol="peap-ms-chapv2"
transport="udp"
secret_file=""
username=""
password_file=""
anonymous_username=""
tunnel_ca=""
server_name=""
tls_version=""
radsec_ca=""
radsec_cert=""
insecure=0
zbx_server=""
zbx_port=""
zbx_config=""
zbx_host=""
key_prefix="radius.mschapv2"
sender_args=()
radius_client="radius-client"
probe_timeout=25
dry_run=0
verbose=0
extra_args=()

need_arg() {
	[[ $# -ge 2 && -n $2 ]] || die "$1 needs a value"
}

while [[ $# -gt 0 ]]; do
	case $1 in
	--target) need_arg "$@"; target=$2; shift 2 ;;
	--protocol) need_arg "$@"; protocol=$2; shift 2 ;;
	--transport) need_arg "$@"; transport=$2; shift 2 ;;
	--secret-file) need_arg "$@"; secret_file=$2; shift 2 ;;
	--username) need_arg "$@"; username=$2; shift 2 ;;
	--password-file) need_arg "$@"; password_file=$2; shift 2 ;;
	--anonymous-username) need_arg "$@"; anonymous_username=$2; shift 2 ;;
	--tunnel-ca-cert) need_arg "$@"; tunnel_ca=$2; shift 2 ;;
	--server-name) need_arg "$@"; server_name=$2; shift 2 ;;
	--tls-version) need_arg "$@"; tls_version=$2; shift 2 ;;
	--radsec-ca) need_arg "$@"; radsec_ca=$2; shift 2 ;;
	--radsec-cert) need_arg "$@"; radsec_cert=$2; shift 2 ;;
	--insecure) insecure=1; shift ;;
	--zabbix-server) need_arg "$@"; zbx_server=$2; shift 2 ;;
	--zabbix-port) need_arg "$@"; zbx_port=$2; shift 2 ;;
	--zabbix-config) need_arg "$@"; zbx_config=$2; shift 2 ;;
	--zabbix-host) need_arg "$@"; zbx_host=$2; shift 2 ;;
	--key-prefix) need_arg "$@"; key_prefix=$2; shift 2 ;;
	--sender-arg) need_arg "$@"; sender_args+=("$2"); shift 2 ;;
	--radius-client) need_arg "$@"; radius_client=$2; shift 2 ;;
	--timeout) need_arg "$@"; probe_timeout=$2; shift 2 ;;
	--dry-run) dry_run=1; shift ;;
	-v | --verbose) verbose=1; shift ;;
	-h | --help) usage; exit 0 ;;
	--) shift; extra_args=("$@"); break ;;
	*) die "unknown option: $1 (see --help)" ;;
	esac
done

# --- validation ------------------------------------------------------------
#
# Mistakes in this script's own configuration exit 2 without sending: there is
# nothing meaningful to report, and the template's nodata trigger notices.

[[ -n $target ]] || die "--target is required"
[[ -n $username ]] || die "--username is required"
[[ $probe_timeout =~ ^[0-9]+$ && $probe_timeout -gt 0 ]] || die "--timeout must be a positive integer"

case $protocol in
peap-ms-chapv2 | eap-ttls-eap-ms-chapv2)
	[[ -n $tunnel_ca || $insecure -eq 1 ]] || die "--tunnel-ca-cert is required for $protocol (or --insecure)"
	;;
eap-ms-chapv2)
	[[ -z $tunnel_ca ]] || die "--tunnel-ca-cert does not apply to eap-ms-chapv2, which has no TLS tunnel"
	[[ -z $server_name ]] || die "--server-name does not apply to eap-ms-chapv2, which has no TLS tunnel"
	;;
*)
	die "--protocol must be peap-ms-chapv2, eap-ttls-eap-ms-chapv2 or eap-ms-chapv2"
	;;
esac

if [[ $dry_run -eq 0 ]]; then
	[[ -n $zbx_server || -n $zbx_config ]] || die "--zabbix-server or --zabbix-config is required"
	command -v zabbix_sender >/dev/null || die "zabbix_sender not found on PATH"
fi
[[ -n $zbx_host || -n $zbx_config ]] || die "--zabbix-host is required (or a --zabbix-config that sets Hostname)"

command -v jq >/dev/null || die "jq not found on PATH"
command -v timeout >/dev/null || die "timeout (coreutils) not found on PATH"
command -v "$radius_client" >/dev/null || die "radius-client not found: $radius_client"

password=${RADIUS_PASSWORD:-}
[[ -n $password_file ]] && password=$(read_secret_file "$password_file")
# radius-client would prompt on a terminal; a probe must never do that.
[[ -n $password ]] || die "no password: use --password-file or RADIUS_PASSWORD"

secret=""

# Build the radius-client command line.
cmd=("$radius_client" --json)
case $transport in
udp)
	secret=${RADIUS_SECRET:-}
	[[ -n $secret_file ]] && secret=$(read_secret_file "$secret_file")
	[[ -n $secret ]] || die "no shared secret: use --secret-file or RADIUS_SECRET"
	cmd+=(auth udp "$target" "$secret" "$protocol")
	;;
tls)
	[[ -n $radsec_cert ]] || die "--radsec-cert is required with --transport tls"
	[[ -n $radsec_ca || $insecure -eq 1 ]] || die "--radsec-ca is required with --transport tls (or --insecure)"
	# radius-client still takes the SERVER_CA argument under --insecure but
	# never reads it, so any placeholder will do.
	cmd+=(auth tls "$target" "${radsec_ca:-/dev/null}" "$radsec_cert" "$protocol")
	;;
*)
	die "--transport must be udp or tls"
	;;
esac

cmd+=(--username "$username" --password "$password")
[[ -n $anonymous_username ]] && cmd+=(--anonymous-username "$anonymous_username")
[[ -n $tunnel_ca ]] && cmd+=(--tunnel-ca-cert "$tunnel_ca")
[[ -n $server_name ]] && cmd+=(--server-name "$server_name")
[[ -n $tls_version ]] && cmd+=(--tls-version "$tls_version")
[[ $insecure -eq 1 ]] && cmd+=(--insecure)
cmd+=("${extra_args[@]}")

# Remove the password and shared secret from anything we print or send.
# radius-client already redacts them inside the document.
redact() {
	local s=$1
	[[ -n $password ]] && s=${s//"$password"/***}
	[[ -n $secret ]] && s=${s//"$secret"/***}
	printf '%s' "$s"
}

# --- run the probe ---------------------------------------------------------

workdir=$(mktemp -d "${TMPDIR:-/tmp}/$prog.XXXXXX") || die "cannot create a temporary directory"
trap 'rm -rf "$workdir"' EXIT

out=$workdir/stdout
err=$workdir/stderr
input=$workdir/sender-input

# stdin from /dev/null so radius-client can never find a terminal to prompt
# on; --kill-after makes sure a hung probe really goes away.
timeout --kill-after=5 "$probe_timeout" "${cmd[@]}" </dev/null >"$out" 2>"$err"
rc=$?

if [[ $verbose -eq 1 && -s $err ]]; then
	while IFS= read -r line; do
		echo "radius-client: $(redact "$line")" >&2
	done <"$err"
fi

doc=""
wrapper_error=""
if [[ $rc -eq 124 || $rc -eq 137 ]]; then
	rc=124
	wrapper_error="radius-client was killed after ${probe_timeout}s; lower --udp-timeout/--udp-retries/--retries or raise --timeout"
elif ! doc=$(jq -ce 'select(type == "object" and has("schema_version"))' "$out" 2>/dev/null); then
	doc=""
	last=$(tail -n 1 "$err" 2>/dev/null)
	wrapper_error="radius-client (exit $rc) produced no JSON document${last:+: $(redact "$last")}"
fi

# --- send ------------------------------------------------------------------

# zabbix_sender --input-file format: <host> <key> <value>, each field
# double-quoted with \" and \\ escapes.
quote() {
	local s=${1//\\/\\\\}
	s=${s//\"/\\\"}
	printf '"%s"' "$s"
}

# "-" tells zabbix_sender to use the Hostname from --zabbix-config.
host_field=${zbx_host:--}
{
	if [[ -n $doc ]]; then
		printf '%s %s %s\n' "$(quote "$host_field")" "$(quote "$key_prefix.json")" "$(quote "$doc")"
	fi
	printf '%s %s %s\n' "$(quote "$host_field")" "$(quote "$key_prefix.probe.exit_code")" "$(quote "$rc")"
	printf '%s %s %s\n' "$(quote "$host_field")" "$(quote "$key_prefix.wrapper.error")" "$(quote "$wrapper_error")"
} >"$input"

if [[ $dry_run -eq 1 ]]; then
	cat "$input"
	[[ -n $wrapper_error ]] && echo "$prog: $wrapper_error" >&2
	exit 0
fi

sender=(zabbix_sender)
[[ -n $zbx_config ]] && sender+=(--config "$zbx_config")
[[ -n $zbx_server ]] && sender+=(--zabbix-server "$zbx_server")
[[ -n $zbx_port ]] && sender+=(--port "$zbx_port")
[[ -n $zbx_host ]] && sender+=(--host "$zbx_host")
sender+=("${sender_args[@]}" --input-file "$input")

sender_out=$("${sender[@]}" 2>&1)
sender_rc=$?

if [[ $verbose -eq 1 || $sender_rc -ne 0 ]]; then
	while IFS= read -r line; do
		echo "zabbix_sender: $line" >&2
	done <<<"$sender_out"
fi

# zabbix_sender exits 2 when some values were rejected, usually because an
# item does not exist on the host: the template is not linked, or the key
# prefix does not match.
case $sender_rc in
0) ;;
2) echo "$prog: Zabbix rejected some values; is the template linked to host '${zbx_host:-<from config>}'?" >&2 ;;
*) echo "$prog: zabbix_sender failed (exit $sender_rc)" >&2 ;;
esac

[[ -n $wrapper_error ]] && echo "$prog: $wrapper_error" >&2

# Our exit code reports delivery, not probe health: probe health is in Zabbix.
exit $((sender_rc == 0 ? 0 : 1))
