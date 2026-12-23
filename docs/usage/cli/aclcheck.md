# aclcheck

`aclcheck` is a tool bundled with Aerleon that checks which terms in a single policy file would match a specific packet, and what action or actions the generated ACL would take. Use it to verify policy correctness, troubleshoot connectivity issues, and understand the impact of policy changes.

## Flags

<div class="flag-table" markdown>

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-p`, `--policy-file`, `--policy_file` | — | The policy file to check. Required. |
| `--definitions-directory`, `--definitions_directory` | `./def` | Directory of network and service definition files. Subdirectories are not searched. |
| `--base-directory`, `--base_directory` | `./policies` | Directory that relative include paths in the policy are resolved against. |
| `--config-file`, `--config_file` | — | Read options from this file instead of `./aerleon.yml`. |
| `-s`, `--source` | `any` | Source IP address or network. |
| `-d`, `--destination` | `200.1.1.1` | Destination IP address or network. |
| `--proto`, `--protocol` | `any` | Protocol, such as `tcp`, `udp` or `icmp`. |
| `--sport`, `--source-port`, `--source_port` | `1025` | Source port. |
| `--dport`, `--destination-port`, `--destination_port` | `80` | Destination port. |
| `--source-zone`, `--source_zone` | — | Source zone, written exactly as in the policy (case-sensitive). Only terms with no `source-zone` or with this zone can match. |
| `--destination-zone`, `--destination_zone` | — | Destination zone, written exactly as in the policy (case-sensitive). Only terms with no `destination-zone` or with this zone can match. |
| `--icmp-type`, `--icmp_type` | — | ICMP type of the packet, such as `echo-request`. Terms whose `icmp-type` does not include it are skipped. |
| `--icmp-code`, `--icmp_code` | — | ICMP code of the packet, a number. Terms whose `icmp-code` does not include it are skipped. `--icmp-code 0` is currently ignored, so terms are not filtered by code. |
| `--tcp-flags`, `--tcp_flags` | — | Comma-separated TCP flags set on the packet, such as `syn,ack`. Only used with `--proto tcp`; otherwise ignored. Terms whose flag options the packet does not satisfy are skipped (see _[Reading the output](#reading-the-output)_). |

</div>

`base_directory` and `definitions_directory` can also be set in `aerleon.yml`. See _[Configuration file](index.md#configuration-file)_.

## Reading the output

For each filter in the policy, `aclcheck` prints the filter name, then the terms that match the packet in policy order, each followed by its action. The list stops at the first definite match, because the ACL never reaches the terms after it. Any term listed before that one is a possible match, or a term whose action is `next`.

A possible match is marked `(possible match)` and its action reads `<action> if [<reasons>]`. The reasons are what the arguments given can't settle:

| Reason | The term |
| ------ | -------- |
| `source-ip`, `destination-ip` | Matches only part of the network given with `--source` or `--destination`. |
| `tcp-est`, `est` | Uses `option: tcp-established` or `option: established`, so it only matches replies. Give `--protocol tcp` and `--tcp-flags` to settle it. |
| `first-frag`, `frag-offset`, `packet-length` | Matches on fragmentation or packet length, which a check can't express. |
| `ip-opts`, `ttl`, `hop-limit` | Matches on IP options, TTL or hop limit, which a check can't express. |

The _[Examples](#examples)_ show each kind of result.

### TCP flags and ICMP

With `--protocol tcp --tcp-flags`, a term's flag options are checked against the flags given:

- A flag option (`syn`, `ack`, `rst`, `fin`, `psh`, `urg`) requires that flag to be set.
- `initial` and `tcp-initial` require `syn` set with `ack`, `rst` and `fin` clear.
- `tcp-established`, and `established` for a TCP packet, require `ack` set, or `rst` set with `syn`, `fin` and `ack` clear.

!!! warning "`--tcp-flags` needs `--protocol tcp`"
    With any other protocol, including the default `any`, `--tcp-flags` is ignored without a message. A term can then be reported as a definite match even though the flags don't satisfy it: `--tcp-flags fin` on its own still matches a term with `option: syn`.

Without `--icmp-type`, `icmp-type` is not evaluated and a term matches whatever its `icmp-type`.

## Examples

The examples below use `acl/policies/lab/pol/internet.yaml` from the _[example project](example.md)_ and run from its top folder, so `aerleon.yml` tells `aclcheck` where the definitions are.

??? example "Example project"

    --8<-- "docs/usage/cli/example.md:example-project"

=== "Definite match"

    DNS to `8.8.8.8` matches `accept-to-honestdns`. It is a definite match, so the list stops there:

    ```bash
    aclcheck --policy-file acl/policies/lab/pol/internet.yaml \
             --destination 8.8.8.8 \
             --protocol udp \
             --dport 53
    ```

    ```
      filter: allowtointernet
              term: accept-to-honestdns
                    accept
    ```

=== "Possible match"

    TCP from `192.168.1.10` to `10.0.0.1` on port `80` might be a reply. `accept-tcp-replies` accepts it only if it is (`tcp-est`); if not, `deny-to-internal` denies it:

    ```bash
    aclcheck --policy-file acl/policies/lab/pol/internet.yaml \
             --source 192.168.1.10 \
             --destination 10.0.0.1 \
             --protocol tcp \
             --dport 80
    ```

    ```
      filter: allowtointernet
              term: accept-tcp-replies (possible match)
                    accept if ['tcp-est']
              term: deny-to-internal
                    deny
    ```

=== "TCP flags"

    Giving the packet's flags settles the possible match. A reply has `ack` set, so `accept-tcp-replies` accepts it:

    ```bash
    aclcheck --policy-file acl/policies/lab/pol/internet.yaml \
             --destination 10.0.0.1 \
             --protocol tcp \
             --dport 80 \
             --tcp-flags ack
    ```

    ```
      filter: allowtointernet
              term: accept-tcp-replies
                    accept
    ```

    A new connection has only `syn` set, so it falls through to `deny-to-internal`:

    ```bash
    aclcheck --policy-file acl/policies/lab/pol/internet.yaml \
             --destination 10.0.0.1 \
             --protocol tcp \
             --dport 80 \
             --tcp-flags syn
    ```

    ```
      filter: allowtointernet
              term: deny-to-internal
                    deny
    ```

=== "Part of a network"

    `10.0.0.0/7` is wider than `INTERNAL`, so `deny-to-internal` matches only part of it (`destination-ip`). The rest of the network reaches `default-permit`:

    ```bash
    aclcheck --policy-file acl/policies/lab/pol/internet.yaml \
             --destination 10.0.0.0/7 \
             --protocol udp \
             --dport 80
    ```

    ```
      filter: allowtointernet
              term: deny-to-internal (possible match)
                    deny if ['destination-ip']
              term: default-permit
                    accept
    ```

=== "Detailed"

    Check UDP traffic from `10.1.1.1`, source port `12345`, to port `53` in `172.16.1.0/24`, naming the definitions directory explicitly:

    ```bash
    aclcheck --policy-file acl/policies/lab/pol/internet.yaml \
             --definitions-directory acl/def \
             --source 10.1.1.1 \
             --destination 172.16.1.0/24 \
             --protocol udp \
             --dport 53 \
             --sport 12345
    ```

    ```
      filter: allowtointernet
              term: deny-to-internal
                    deny
    ```

To call AclCheck from Python, see _[AclCheck API](../../aclcheck_api.md)_.
