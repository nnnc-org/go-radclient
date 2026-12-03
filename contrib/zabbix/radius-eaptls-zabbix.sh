#!/usr/bin/env bash
#
# radius-eaptls-zabbix.sh: run an EAP-TLS probe with `radius-client --json`
# and push the result to Zabbix with zabbix_sender.
#
# Pairs with template_radius_eaptls.yaml. This script parses nothing: it sends
# the whole JSON document to one trapper item, and the template's dependent
# items pull the metrics out of it with JSONPath. That keeps a single source of
# truth for field paths and avoids one sender round trip per metric.
#
# Three values are sent in one zabbix_sender call:
#
#   <prefix>.json              the radius-client document (only if it is JSON)
#   <prefix>.probe.exit_code   radius-client's exit code, or 124 on timeout
#   <prefix>.wrapper.error     why no document was sent, or "" when one was
#
# radius-client exits 0 whenever the probe ran, even if the server rejected
# us or timed out; that is data in the document. Exit 2 means the probe could
# not run (bad flag, unreadable certificate), and the document still comes
# through with probe.ran=false. Exit code and error are sent separately so the
# template can still alert when no usable document arrives at all.
#
# Requires: bash 4+, jq, zabbix_sender, coreutils `timeout`.

set -uo pipefail

prog=${0##*/}

usage() {
	cat <<EOF
Usage: $prog [options] [-- extra radius-client flags]

RADIUS target (EAP-TLS):
  --target ADDR            RADIUS server address (required)
  --transport udp|tls      RADIUS/UDP (default) or RADIUS/TLS (RadSec)
  --secret-file FILE       File holding the RADIUS shared secret (udp). The
                           RADIUS_SECRET environment variable is used if unset.
  --client-cert FILE       PEM with the probe's certificate and private key (required)
  --ca-cert FILE           CA that issued the EAP server certificate (required
                           unless --insecure)
  --server-name NAME       Expected EAP server certificate name; enables the
                           name_match check (recommended)
  --identity NAME          EAP identity (passed as --username)
  --tls-version 1.2|1.3    EAP-TLS version (radius-client default: 1.2)
  --radsec-ca FILE         RadSec server CA (--transport tls only; required
                           unless --insecure)
  --radsec-cert FILE       RadSec client cert+key (--transport tls only;
                           defaults to --client-cert)
  --insecure               Do not verify server certificates at any layer
                           (passes --insecure to radius-client). Expiry is
                           still reported, but chain_valid and valid become
                           null, so triggers on them never fire. For testing
                           only: point the probe at the real CA for monitoring.

Zabbix:
  --zabbix-server HOST     Zabbix server or proxy (or use --zabbix-config)
  --zabbix-port PORT       Trapper port (default 10051)
  --zabbix-config FILE     Agent config to take Server/Hostname/TLS from
  --zabbix-host NAME       Host name as configured in Zabbix (required unless
                           the --zabbix-config file sets Hostname)
  --key-prefix PREFIX      Item key prefix (default radius.eaptls)
  --sender-arg ARG         Extra zabbix_sender argument, repeatable, e.g.
                           --sender-arg --tls-connect --sender-arg psk

Runtime:
  --radius-client PATH     radius-client binary (default: radius-client on PATH)
  --timeout SECONDS        Hard limit on the probe (default 25)
  --dry-run                Print the zabbix_sender input instead of sending
  -v, --verbose            Show radius-client stderr and zabbix_sender output
  -h, --help               This help

Anything after "--" is passed to radius-client unchanged, e.g.
  -- --udp-timeout 2s --udp-retries 2 --retries 1

Example:
  $prog --target radius.example.org --secret-file /etc/zabbix/radius.secret \\
      --client-cert /etc/zabbix/probe.pem --ca-cert /etc/zabbix/server-ca.pem \\
      --server-name radius.example.org \\
      --zabbix-server zabbix.example.org --zabbix-host radius.example.org
EOF
}

die() {
	echo "$prog: $*" >&2
	exit 2
}

# --- options ---------------------------------------------------------------

target=""
transport="udp"
secret_file=""
client_cert=""
ca_cert=""
server_name=""
identity=""
tls_version=""
radsec_ca=""
radsec_cert=""
insecure=0
zbx_server=""
zbx_port=""
zbx_config=""
zbx_host=""
key_prefix="radius.eaptls"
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
	--transport) need_arg "$@"; transport=$2; shift 2 ;;
	--secret-file) need_arg "$@"; secret_file=$2; shift 2 ;;
	--client-cert) need_arg "$@"; client_cert=$2; shift 2 ;;
	--ca-cert) need_arg "$@"; ca_cert=$2; shift 2 ;;
	--server-name) need_arg "$@"; server_name=$2; shift 2 ;;
	--identity) need_arg "$@"; identity=$2; shift 2 ;;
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
# Mistakes in this script's own configuration exit 2 without sending, like
# radius-client does: there is nothing meaningful to report to Zabbix, and the
# template's nodata trigger notices the silence.

[[ -n $target ]] || die "--target is required"
[[ -n $client_cert ]] || die "--client-cert is required"
[[ -n $ca_cert || $insecure -eq 1 ]] || die "--ca-cert is required (or --insecure)"
[[ $probe_timeout =~ ^[0-9]+$ && $probe_timeout -gt 0 ]] || die "--timeout must be a positive integer"

if [[ $dry_run -eq 0 ]]; then
	[[ -n $zbx_server || -n $zbx_config ]] || die "--zabbix-server or --zabbix-config is required"
	command -v zabbix_sender >/dev/null || die "zabbix_sender not found on PATH"
fi
# Without a host name, zabbix_sender falls back to Hostname from the config.
[[ -n $zbx_host || -n $zbx_config ]] || die "--zabbix-host is required (or a --zabbix-config that sets Hostname)"

command -v jq >/dev/null || die "jq not found on PATH"
command -v timeout >/dev/null || die "timeout (coreutils) not found on PATH"
command -v "$radius_client" >/dev/null || die "radius-client not found: $radius_client"

# Build the radius-client command line.
cmd=("$radius_client" --json)
case $transport in
udp)
	secret=${RADIUS_SECRET:-}
	if [[ -n $secret_file ]]; then
		[[ -r $secret_file ]] || die "cannot read --secret-file $secret_file"
		# First line only, trailing CR/LF stripped.
		IFS= read -r secret <"$secret_file" || true
		secret=${secret%$'\r'}
	fi
	[[ -n $secret ]] || die "no shared secret: use --secret-file or RADIUS_SECRET"
	cmd+=(auth udp "$target" "$secret" eap-tls)
	;;
tls)
	[[ -n $radsec_ca || $insecure -eq 1 ]] || die "--radsec-ca is required with --transport tls (or --insecure)"
	# radius-client still takes the SERVER_CA argument under --insecure but
	# never reads it, so any placeholder will do.
	cmd+=(auth tls "$target" "${radsec_ca:-/dev/null}" "${radsec_cert:-$client_cert}" eap-tls)
	;;
*)
	die "--transport must be udp or tls"
	;;
esac

cmd+=(--client-cert "$client_cert")
[[ -n $ca_cert ]] && cmd+=(--ca-cert "$ca_cert")
[[ $insecure -eq 1 ]] && cmd+=(--insecure)
[[ -n $server_name ]] && cmd+=(--server-name "$server_name")
[[ -n $identity ]] && cmd+=(--username "$identity")
[[ -n $tls_version ]] && cmd+=(--tls-version "$tls_version")
cmd+=("${extra_args[@]}")

# --- run the probe ---------------------------------------------------------

workdir=$(mktemp -d "${TMPDIR:-/tmp}/$prog.XXXXXX") || die "cannot create a temporary directory"
trap 'rm -rf "$workdir"' EXIT

out=$workdir/stdout
err=$workdir/stderr
input=$workdir/sender-input

# stdin from /dev/null: radius-client only prompts for passwords, which
# EAP-TLS has none of, but a probe must never be able to block on a terminal.
# --kill-after makes sure a hung probe really goes away.
timeout --kill-after=5 "$probe_timeout" "${cmd[@]}" </dev/null >"$out" 2>"$err"
rc=$?

if [[ $verbose -eq 1 && -s $err ]]; then
	sed "s/^/radius-client: /" "$err" >&2
fi

doc=""
wrapper_error=""
if [[ $rc -eq 124 || $rc -eq 137 ]]; then
	rc=124
	wrapper_error="radius-client was killed after ${probe_timeout}s; lower --udp-timeout/--udp-retries/--retries or raise --timeout"
elif ! doc=$(jq -ce 'select(type == "object" and has("schema_version"))' "$out" 2>/dev/null); then
	doc=""
	# The last stderr line is the most likely explanation. Strip the secret in
	# case it was echoed back in an argument error.
	last=$(tail -n 1 "$err" 2>/dev/null)
	[[ -n ${secret:-} ]] && last=${last//"$secret"/***}
	wrapper_error="radius-client (exit $rc) produced no JSON document${last:+: $last}"
fi

# --- send ------------------------------------------------------------------

# zabbix_sender --input-file format: <host> <key> <value>, whitespace
# separated, each field optionally double-quoted with \" and \\ escapes.
# Everything is quoted, so spaces in the host name or the value are safe.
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
	sed "s/^/zabbix_sender: /" <<<"$sender_out" >&2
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
