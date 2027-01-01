# Operations

## Audit log

Every decision emits one JSON line on stdout (`log/slog`):

- `certificate_issued` — the matched rule, principals, key ID, TTL, the
  client key fingerprint, and well-known identity claims (`repository`,
  `ref`, `run_id`, ...).
- `certificate_denied` — a stable machine-readable `reason` code plus a
  human-readable detail, with the same identity attributes when the token
  was verified.

Both carry the `request_id` returned to the caller, so a support request
("my deploy was denied, request_id …") maps to exactly one audit event.
The key ID embeds the repository / run ID, so an sshd log entry on a
target server can be traced back to the exact GitHub Actions run.

Deny reason codes:

| Reason | Meaning |
|---|---|
| `bad_request` | malformed body, body too large, or wrong method |
| `invalid_public_key` | key unparsable, wrong type, or a certificate |
| `missing_token` | no usable `Authorization: Bearer` header |
| `token_invalid` | JWT verification failed (signature, issuer, expiry, ...) |
| `no_rule_matched` | deny by default: nothing matched |
| `multiple_rules_matched` | exactly-one-match violated; the detail lists the rules |
| `key_id_invalid` | key ID expansion failed (missing claim, bad characters, too long) |
| `policy_disabled` | emergency stop is active |
| `signing_error` | internal signing failure |

Where the log ends up: journald (systemd), `docker compose logs`
(Compose), CloudWatch Logs (Lambda), Cloud Logging (Cloud Run).

## Policy reload

`SIGHUP` reloads the policy file. If the new file is invalid, the server
keeps the current policy and logs an error — a broken reload neither stops
nor loosens issuance.

```bash
systemctl reload oidc-ssh-ca                  # systemd
docker compose kill -s HUP oidc-ssh-ca        # docker compose
kill -HUP <pid>                               # anywhere else
```

Lambda and Cloud Run have no reload; deploying a new zip / revision is the
equivalent, with the same fail-safe (a bad policy fails the new instance,
the old one keeps serving).

## Emergency stop

To stop all issuance immediately:

1. Set `disabled: true` at the top of `policy.yaml` and reload. The server
   answers `503` to every request while staying up. (Platform shortcuts:
   reserved concurrency 0 on Lambda; removing the `allUsers` invoker
   binding on Cloud Run.)
2. Wait out `defaults.max_valid_for_seconds` (default 900 s / 15 minutes).
   After that, no valid certificate exists anywhere — there is nothing to
   revoke.
3. Only if the CA key itself may have leaked: remove the CA public key
   from `TrustedUserCAKeys` on the target servers and rotate the key.

## CA key rotation

`TrustedUserCAKeys` may list multiple keys, so rotation is zero-downtime:

1. Generate the new CA key; append its public key to the target servers'
   `TrustedUserCAKeys` file (both keys are now trusted).
2. Swap the key on the CA and restart.
3. After the old certificates' TTL has passed, remove the old public key
   from the servers.

## Migrating to a post-quantum CA key

The CA accepts `ssh-mldsa44-ed25519` keys, a hybrid of ML-DSA-44 and
Ed25519, next to plain ed25519. The CA key is the one to migrate first: it
is long-lived, and whoever recovers it can mint certificates for every
server that trusts it, however short each certificate lives.

The move is a CA key rotation with one extra precondition: **every SSH
client and server that touches these certificates must understand the
hybrid algorithm.** A certificate embeds the CA public key, so an older
`ssh` cannot load a certificate signed by a hybrid CA even when the client
key itself is ed25519.

| Where | Needs |
|---|---|
| Target servers (`sshd`) | OpenSSH 10.6p2 or later |
| Callers (`ssh`, e.g. the CI runner) | OpenSSH 10.6 or later |
| Generating the key (`ssh-keygen`) | OpenSSH 10.6 or later |

Check with `ssh -V`; `ssh -Q key` must list `ssh-mldsa44-ed25519`. As of
January 2027 the GitHub-hosted `ubuntu-latest` image ships OpenSSH 10.2,
which does not qualify, so workflows there have to install a newer `ssh`
first or stay on an ed25519 CA.

1. Upgrade OpenSSH on all target servers and callers.
2. Generate the new key: `ssh-keygen -t mldsa44-ed25519 -N "" -f ca_key_pq`.
3. Append its public key **after** the ed25519 line in `TrustedUserCAKeys`.
4. Swap the key on the CA, restart, and confirm that a deploy logs in.
5. After the old certificates' TTL has passed, **remove the ed25519 CA
   key** from the servers. Until then a forged ed25519 signature is still
   accepted, and the migration has gained nothing.

```{warning}
The order in step 3 matters. An `sshd` that does not know the hybrid
algorithm stops reading `TrustedUserCAKeys` at that line, so a hybrid key
placed *above* the ed25519 one makes a server you forgot to upgrade reject
every certificate, including the ed25519-signed ones.
```

Client keys are separate and less urgent, since they live for a single
run: add `ssh-mldsa44-ed25519` to
[`defaults.allowed_public_key_types`](policy.md#defaultsallowed_public_key_types)
and generate them with `ssh-keygen -t mldsa44-ed25519`.
