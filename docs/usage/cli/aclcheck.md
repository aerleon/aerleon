# aclcheck

`aclcheck` is a tool bundled with Aerleon that checks which terms in a single policy file would match a specific packet, and what action or actions the generated ACL would take. Use it to verify policy correctness, troubleshoot connectivity issues, and understand the impact of policy changes.

## Basic Example

To check whether traffic from `192.168.1.10` to `10.0.0.1` on TCP port `80` is allowed by the sample Cisco policy, run this from the repository root:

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

The output shows the terms in the policy that match the specified traffic and the action (for example `accept`, `deny`, `next`) taken by those terms.

A term marked "possible match" might apply but can't be confirmed from the arguments given. The bracketed list gives the reasons: here `tcp-est` means the term only accepts established TCP traffic (replies), and without `--tcp-flags` the check can't tell whether the packet belongs to an established connection. The other reasons are `source-ip` or `destination-ip` (only part of the given network matched the term), `first-frag`, `frag-offset`, `packet-length` and `est`. A term with no reasons is a definite match.

## Flags

```
usage: aclcheck [-h] -p POL [--definitions-directory DEFINITIONS_DIRECTORY]
                [--base-directory BASE_DIRECTORY] [--config-file CONFIG_FILE] [-d DESTINATION_IP]
                [-s SOURCE_IP] [--proto PROTOCOL] [--dport DESTINATION_PORT] [--sport SOURCE_PORT]
                [--source-zone SOURCE_ZONE] [--destination-zone DESTINATION_ZONE]
                [--icmp-type ICMP_TYPE] [--icmp-code ICMP_CODE] [--tcp-flags TCP_FLAGS]

Check where hosts, ports and protocols match in a NAC policy.

options:
  -h, --help            show this help message and exit
  -p, --policy-file, --policy_file POL
                        The policy file to examine.
  --definitions-directory, --definitions_directory DEFINITIONS_DIRECTORY
                        The directory where network and service definition files can be found.
  --base-directory, --base_directory BASE_DIRECTORY
                        The base directory to use when resolving policy include paths.
  --config-file, --config_file CONFIG_FILE
                        Change the location searched for the configuration YAML file.
  -d, --destination DESTINATION_IP
                        Destination IP address or network.
  -s, --source SOURCE_IP
                        Source IP address or network.
  --proto, --protocol PROTOCOL
                        Protocol (tcp, udp, icmp, etc.)
  --dport, --destination-port, --destination_port DESTINATION_PORT
                        Destination port.
  --sport, --source-port, --source_port SOURCE_PORT
                        Source port.
  --source-zone, --source_zone SOURCE_ZONE
                        Source security/zone identifier. When provided, `AclCheck` will only match terms that either have no `source-zone` constraint or explicitly match this zone. Use the exact zone name as used in your policy (case-sensitive).
  --destination-zone, --destination_zone DESTINATION_ZONE
                        Destination security/zone identifier. When provided, `AclCheck` will only match terms that either have no `destination-zone` constraint or explicitly match this zone. Use the exact zone name as used in your policy (case-sensitive).
  --icmp-type, --icmp_type ICMP_TYPE
                        ICMP type of the packet, e.g. echo-request. When provided, `AclCheck` will skip terms whose `icmp-type` does not include it.
  --icmp-code, --icmp_code ICMP_CODE
                        ICMP code of the packet. When provided, `AclCheck` will skip terms whose `icmp-code` does not include it.
  --tcp-flags, --tcp_flags TCP_FLAGS
                        Comma-separated TCP flags set on the packet, e.g. syn,ack. When provided, `AclCheck` will skip terms whose flag options (syn, ack, rst, fin, psh, urg, initial, tcp-initial) the packet does not satisfy.
```

Without `--icmp-type`, `icmp-type` is not evaluated and a term matches whatever its `icmp-type`. With `--tcp-flags`, a flag option (`syn`, `ack`, `rst`, `fin`, `psh`, `urg`) requires that flag to be set; `initial` and `tcp-initial` require `syn` set with `ack`, `rst` and `fin` clear; and `tcp-established` (and `established` for a TCP packet) require `ack` set, or `rst` set with `syn`, `fin` and `ack` clear. Without `--tcp-flags`, these options are not evaluated and `tcp-established` is reported as a possible match.

Options shared with other tools: _[Common Options](index.md#common-options)_.

### Defaults

| Flag | Default |
|---|---|
| `-d`, `--destination` | `200.1.1.1` |
| `-s`, `--source` | `any` |
| `--proto`, `--protocol` | `any` |
| `--dport`, `--destination-port` | `80` |
| `--sport`, `--source-port` | `1025` |
| `--definitions-directory` | `./def` |
| `--base-directory` | `./policies` |

## Detailed Example

This example uses several options. Run it from the repository root:

```bash
aclcheck --policy-file ./policies/pol/sample_cisco_lab_yaml.yaml \
         --definitions-directory ./def \
         --source 10.1.1.1 \
         --destination 172.16.1.0/24 \
         --protocol udp \
         --dport 53 \
         --sport 12345
```

This checks the `sample_cisco_lab_yaml.yaml` policy, using definitions from the `./def` directory, for traffic from `10.1.1.1` (source port `12345`) to `172.16.1.0/24` (destination port `53`) using the UDP protocol. The output indicates which terms in the policy match this traffic and what action or actions are taken.

```
  filter: allowtointernet
          term: deny-to-internal
                deny
```

To call AclCheck from Python, see _[AclCheck API](../../aclcheck_api.md)_.
