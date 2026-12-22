# aclcheck

`aclcheck` is a tool bundled with Aerleon that checks which terms in a single policy file would match a specific packet, and what action or actions the generated ACL would take. Use it to verify policy correctness, troubleshoot connectivity issues, and understand the impact of policy changes.

## Flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-p`, `--policy-file`, `--policy_file` | — | The policy file to check. Required. |
| `--definitions-directory`, `--definitions_directory` | `./def` | Directory of network and service definition files. Subdirectories are not searched. |
| `--base-directory`, `--base_directory` | `./policies` | Directory that relative include paths in the policy are resolved against. |
| `--config-file`, `--config_file` | — | Read the config from this YAML file instead of `aerleon.yml` in the current directory. |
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

`base_directory` and `definitions_directory` can also be set in `aerleon.yml`. See _[Config file](index.md#config-file)_.

## Reading the output

The output shows the terms in the policy that match the specified traffic and the action (for example `accept`, `deny`, `next`) taken by those terms.

A term marked "possible match" might apply but can't be confirmed from the arguments given. The bracketed list gives the reasons: in the _[Basic example](#examples)_, `tcp-est` means the term only accepts established TCP traffic (replies), and without `--tcp-flags` the check can't tell whether the packet belongs to an established connection. The other reasons are `source-ip` or `destination-ip` (only part of the given network matched the term), `first-frag`, `frag-offset`, `packet-length`, `est`, `ip-opts`, `ttl` and `hop-limit`. A term with no reasons is a definite match.

Without `--icmp-type`, `icmp-type` is not evaluated and a term matches whatever its `icmp-type`. `--tcp-flags` is only used when `--proto tcp` is also given. With any other protocol, including the default `any`, it is ignored without a message, so a term can be reported as a definite match even though the flags don't satisfy it: `--tcp-flags fin` on its own still matches a term with `option: syn`. With `--proto tcp --tcp-flags`, a flag option (`syn`, `ack`, `rst`, `fin`, `psh`, `urg`) requires that flag to be set; `initial` and `tcp-initial` require `syn` set with `ack`, `rst` and `fin` clear; and `tcp-established` (and `established` for a TCP packet) require `ack` set, or `rst` set with `syn`, `fin` and `ack` clear. Without `--tcp-flags`, or without `--proto tcp`, these options are not evaluated and `tcp-established` is reported as a possible match.

## Examples

=== "Basic"

    From the repository root, check whether the sample Cisco policy allows traffic from `192.168.1.10` to `10.0.0.1` on TCP port `80`:

    ```bash
    aclcheck --policy-file ./policies/pol/sample_cisco_lab_yaml.yaml --source 192.168.1.10 --destination 10.0.0.1 --protocol tcp --dport 80
    ```

    ```
      filter: allowtointernet
              term: accept-tcp-replies (possible match)
                    accept if ['tcp-est']
              term: deny-to-internal
                    deny
    ```

=== "Detailed"

    From the repository root, check UDP traffic from `10.1.1.1`, source port `12345`, to port `53` in `172.16.1.0/24`, naming the definitions directory explicitly:

    ```bash
    aclcheck --policy-file ./policies/pol/sample_cisco_lab_yaml.yaml \
             --definitions-directory ./def \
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
