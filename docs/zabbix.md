# Monitoring with Zabbix

The `--json` document is designed for the master item / dependent item pattern:
one item runs the probe and stores the whole document, and dependent items pull
individual metrics out of it with JSONPath. The probe runs once per interval no
matter how many metrics you track.

See [json-output.md](./json-output.md) for the full field reference.

## Ready-made EAP-TLS template (push with zabbix_sender)

[`contrib/zabbix/`](../contrib/zabbix/) has a complete push-based setup for
EAP-TLS, as an alternative to the external check described below:

- `template_radius_eaptls.yaml`: a Zabbix 7.0 template, *RADIUS EAP-TLS by
  radius-client*. Import it under *Data collection → Templates → Import* and
  link it to one host per probed RADIUS server.
- `radius-eaptls-zabbix.sh`: runs the probe and sends the document with
  `zabbix_sender`. Needs `jq`, `zabbix_sender` and coreutils `timeout`.

```bash
# /etc/cron.d/radius-eaptls: every 5 minutes
*/5 * * * * zabbix /usr/local/bin/radius-eaptls-zabbix.sh \
    --target radius.example.org --secret-file /etc/zabbix/radius.secret \
    --client-cert /etc/zabbix/probe.pem --ca-cert /etc/zabbix/server-ca.pem \
    --server-name radius.example.org \
    --zabbix-server zabbix.example.org --zabbix-host radius.example.org \
    -- --udp-timeout 2s --udp-retries 2
```

Try it with `--dry-run -v` first: that prints the `zabbix_sender` input and
the probe's stderr instead of sending.

The wrapper sends three trapper values in one call: the whole document
(`radius.eaptls.json`), the probe's exit code (`radius.eaptls.probe.exit_code`,
with `124` meaning the wrapper's `--timeout` killed it), and
`radius.eaptls.wrapper.error`, which explains why no document was sent when
none was. Every other item is a dependent item using JSONPath on the document,
so the field paths are defined in one place, the template.

The template's EAP-TLS triggers:

- The server is not answering, sent an Access-Reject, failed the TLS
  handshake, or rejected the probe's certificate with a TLS alert. There is
  also a catch-all failure trigger that is suppressed while one of these more
  specific ones explains the failure.
- The server certificate is expired, expiring (30/7 days), fails to chain to
  `--ca-cert`, does not match `--server-name`, has a new issuer, or has changed.
- A CA certificate the server sends is expiring. These come from a low-level
  discovery rule over the presented chain.
- The probe's own certificate is expiring (14/3 days by default, because
  SCEP-issued probe certificates tend to be short-lived), is expired, or its
  key does not match.
- A deprecated TLS version was negotiated, authentication is slow, a retry was
  needed, or replies were mismatched.
- No data has arrived for `{$RADIUS.EAPTLS.NODATA}` (default 1h; override the macro per host to change it), the probe could not run,
  or the probe is not running EAP-TLS or speaks an unexpected `schema_version`.

Expiry triggers compute `expires_at - now()` on the Zabbix side, so they keep
counting down while the server is unreachable. All thresholds are template
macros; override them per host.

### MSCHAPv2 (PEAP, EAP-TTLS, bare EAP)

`template_radius_mschapv2.yaml` (*RADIUS MSCHAPv2 by radius-client*) and
`radius-mschapv2-zabbix.sh` do the same for password-based MSCHAPv2. The
default protocol is `peap-ms-chapv2`; the wrapper's `--protocol` option also
accepts `eap-ttls-eap-ms-chapv2` and `eap-ms-chapv2`. Item keys use the
`radius.mschapv2.*` prefix, so both templates can be linked to the same host.

```bash
*/5 * * * * zabbix /usr/local/bin/radius-mschapv2-zabbix.sh \
    --target radius.example.org --secret-file /etc/zabbix/radius.secret \
    --username probe@example.org --password-file /etc/zabbix/probe.password \
    --anonymous-username anonymous@example.org \
    --tunnel-ca-cert /etc/zabbix/server-ca.pem --server-name radius.example.org \
    --zabbix-server zabbix.example.org --zabbix-host radius.example.org \
    -- --udp-timeout 2s --udp-retries 2
```

Here is how it differs from the EAP-TLS template:

- **Certificates.** There are no client-certificate items. The server
  certificate items describe the PEAP/TTLS tunnel certificate, the one a
  supplicant has to validate before it sends credentials.
- **Access-Reject** is read as rejected credentials: a wrong or expired
  password, a locked account, or a directory outage behind the RADIUS server.
- **Server name check.** A separate trigger warns when the probe is run
  without `--server-name`. Without it, the name-mismatch trigger can never
  fire, and for MSCHAPv2 the name check is what stops a rogue server from
  harvesting credentials.
- **Account.** Use a dedicated monitoring account. A failing probe can lock
  out the account it uses.

The shared secret is read from a file so it stays out of crontabs and process
listings of the wrapper. `radius-client` itself still takes it as a positional
argument, so it is visible in `ps` on the probe host while the probe runs. The same goes
for the MSCHAPv2 password, which `radius-client` accepts only as `--password`.

Both wrappers accept `--insecure`, which they pass on to `radius-client`. It
makes `--ca-cert`, `--tunnel-ca-cert` and `--radsec-ca` optional, which is
handy for a first test against a server whose CA you do not have yet. Do not
leave it on: the chain-validity triggers go silent (see
[below](#recommended-invocation)), and for MSCHAPv2 an unverified server can
harvest the probe account's password.

### Running the wrappers with Nix

The flake packages both wrappers as `radius-eaptls-zabbix` and
`radius-mschapv2-zabbix`. In each package, `radius-client`, `jq`, coreutils and
`zabbix_sender` (Zabbix 7.0) come from the Nix store, so nothing needs to be on
the host's PATH:

```bash
nix run github:nnnc-org/go-radclient#radius-eaptls-zabbix -- \
    --target radius.example.org --secret-file /etc/zabbix/radius.secret \
    --client-cert /etc/zabbix/probe.pem --ca-cert /etc/zabbix/server-ca.pem \
    --server-name radius.example.org \
    --zabbix-server zabbix.example.org --zabbix-host radius.example.org \
    --dry-run -v

nix run .#radius-mschapv2-zabbix -- --help   # from a checkout
```

The first `--` ends `nix run`'s own options. Put a second `--` after the
wrapper's options to pass flags through to `radius-client`, as in the cron
examples above.

For cron or a systemd timer, use a fixed store path instead of `nix run`:
`nix build .#radius-eaptls-zabbix` and point the job at
`result/bin/radius-eaptls-zabbix`. On NixOS, add
`go-radclient.packages.${system}.radius-eaptls-zabbix` to the job's `path` or to
`environment.systemPackages`.

## Recommended invocation

```bash
radius-client --json --udp-timeout 2s --udp-retries 2 \
    auth udp "$RADIUS_SERVER" "$SHARED_SECRET" eap-tls \
    --client-cert /etc/zabbix/probe.pem --ca-cert /etc/zabbix/server-ca.pem
```

Keep the total runtime inside the item timeout. The worst case is roughly
`--udp-timeout` × `--udp-retries` × (`--retries` + 1), plus the TLS handshake,
so the 5s default timeout with retries can exceed a 30s item timeout once
`--retries` is involved. `--json` already drops the send jitter to zero.

Pass the shared secret from a Zabbix macro (`{$RADIUS.SECRET}`) marked as a
secret macro, not as literal text in the item key. The same goes for
`--password`, which is **required** for password-based protocols here: an item
has no terminal, so the probe cannot prompt and reports a `config_error`
instead of hanging until the item times out. Running the same command by hand
in a terminal will prompt instead, which is handy for checking a probe before
wiring it up.

Do not use `--insecure` for monitoring. It still reports certificate expiry,
but `chain_valid` and `valid` become `null` because there is no trust anchor,
so any trigger on them can never fire. Point the probe at the real CA.

## Master item

Create an **external check** or **script** item:

- Type: *External check* (or *Script*)
- Key: `radius-client[...]` with the arguments above
- Type of information: *Text*
- Update interval: `5m` for a full authentication; `1m` is reasonable for a
  cheap `pap` probe

The item stores the whole document. Nothing else is written to stdout, so no
preprocessing is needed to isolate it.

## Dependent items

Each dependent item takes one preprocessing step, *JSONPath*, and a type of
information matching the value.

| Metric | JSONPath | Type |
|---|---|---|
| Authentication succeeded | `$.auth.success` | Numeric (unsigned) |
| Result | `$.auth.result` | Character |
| Failure stage | `$.auth.failure_stage` | Character |
| Error detail | `$.auth.error_message` | Text |
| RADIUS response code | `$.auth.response_code` | Character |
| Authentication duration | `$.auth.duration_ms` | Numeric (float) |
| Attempts needed | `$.auth.attempts` | Numeric (unsigned) |
| Probe ran | `$.probe.ran` | Numeric (unsigned) |
| Probe version | `$.probe.version` | Character |
| Total probe runtime | `$.probe.duration_ms` | Numeric (float) |
| Packets sent | `$.radius.packets_sent` | Numeric (unsigned) |
| Packets received | `$.radius.packets_received` | Numeric (unsigned) |
| Identifier mismatches | `$.radius.identifier_mismatches` | Numeric (unsigned) |
| TLS version | `$.tls.layers.eap.version` | Character |
| TLS handshake duration | `$.tls.layers.eap.handshake_duration_ms` | Numeric (float) |
| Session resumed | `$.tls.layers.eap.session_resumed` | Numeric (unsigned) |
| Server cert status | `$.tls.layers.eap.server_cert.status` | Character |
| Server cert valid | `$.tls.layers.eap.server_cert.valid` | Numeric (unsigned) |
| Server cert chain valid | `$.tls.layers.eap.server_cert.chain_valid` | Numeric (unsigned) |
| Server cert name match | `$.tls.layers.eap.server_cert.name_match` | Numeric (unsigned) |
| Server cert expires at | `$.tls.layers.eap.server_cert.expires_at` | Numeric (unsigned) |
| Server cert time remaining | `$.tls.layers.eap.server_cert.expires_in_seconds` | Numeric (float) |
| Server cert fingerprint | `$.tls.layers.eap.server_cert.sha256` | Character |
| Server cert subject | `$.tls.layers.eap.server_cert.subject` | Character |
| Chain expiry (excl. anchor) | `$.tls.layers.eap.server_cert.chain_expires_at` | Numeric (unsigned) |
| Client cert time remaining | `$.client_cert.expires_in_seconds` | Numeric (float) |
| Client cert valid now | `$.client_cert.valid_now` | Numeric (unsigned) |
| Client cert key match | `$.client_cert.key_match` | Numeric (unsigned) |

Replace `eap` with `radsec` for the transport certificate on the `tls`
subcommand, or `eap_inner` for the inner handshake of `eap-ttls-eap-tls`. The
layer keys are always present, so a path never stops resolving when you change
protocol — the layer simply reports `not_applicable`.

### Booleans and nulls

JSON `true`/`false` need a second preprocessing step, *Boolean to decimal*, on
numeric items.

A field that was not observed is `null`, which will not convert to a number.
That is intentional: after a timeout, `server_cert.valid` is `null` rather than
`false`, because nothing was learned about the certificate. On those items add
*Custom on fail → Discard value*, so the last good value is retained rather
than a timeout being recorded as an invalid certificate. Gate the trigger on
`$.tls.layers.eap.server_cert.status` instead, which is always a string.

## Triggers

**The server is not answering.** Catches outages without firing on a rejected
password.

```
last(/RADIUS/radius.auth.result)="timeout" or
last(/RADIUS/radius.auth.result)="connection_error"
```

**The authentication is failing for a real reason.** `auth.success` can be
false while the server returned an `Access-Accept` — the `--attrs-to-recv`
check and the session-key verification both run after acceptance — so include
the stage rather than triggering on `success` alone.

```
last(/RADIUS/radius.auth.success)=0 and
last(/RADIUS/radius.auth.response_code)<>"Access-Accept"
```

To catch the post-acceptance cases separately:

```
last(/RADIUS/radius.auth.response_code)="Access-Accept" and
last(/RADIUS/radius.auth.success)=0
```

**The server certificate is expiring.** Warn at 30 days, high at 7.

```
last(/RADIUS/radius.server_cert.expires_in_seconds)<30*86400
```

**The probe's own certificate is expiring.** The one that is easy to forget,
and it keeps working while the server is down.

```
last(/RADIUS/radius.client_cert.expires_in_seconds)<30*86400
```

**The certificate chain stopped validating.** Gated on status so that a
timeout, which leaves validity unknown, cannot fire it.

```
last(/RADIUS/radius.server_cert.status)="observed" and
last(/RADIUS/radius.server_cert.chain_valid)=0
```

**The certificate changed.** Useful for spotting an unplanned reissue.

```
change(/RADIUS/radius.server_cert.sha256)<>0
```

**The probe itself is broken.** Distinct from a server problem, and it needs an
operator rather than a network engineer. Note that exit code 2 also makes the
master item unsupported, so Zabbix's internal triggers will report it too; this
catches it from the data side when the document does get through.

```
last(/RADIUS/radius.probe.ran)=0
```

**Authentication got slow.** Compare against the trend rather than a fixed
threshold.

```
last(/RADIUS/radius.auth.duration_ms)>3*avg(/RADIUS/radius.auth.duration_ms,7d)
```

**Retries are needed.** An early warning of packet loss, before it becomes an
outage.

```
last(/RADIUS/radius.auth.attempts)>1
```

## A note on exit codes

Zabbix marks an item unsupported and discards stdout when the command exits
non-zero. This client exits 0 whenever the probe ran, including for a timeout
or a rejection, so that data always reaches the master item. Exit code 2 is
reserved for a probe that could not run, where an unsupported item is the
correct and visible outcome — but it does mean the explanatory document is only
visible when you run the command by hand.
