# PcapFilter

Renders a pcap/BPF filter expression (for `tcpdump`, Wireshark, etc.) that matches the traffic the policy would **accept**. pcap isn't a firewall language, so this is for analysis, not enforcement.

## Header Format

```yaml
targets:
    pcap: [filter name] {inet|inet6|mixed} {in|out}
```

| Option | Description | Notes |
|---|---|---|
| `filter name` | Name of the filter. | Not used in the output. |
| `inet` | IPv4 only. | Wraps the filter in `ip and (...)`. Addresses and exclusions of the other family are dropped, and a term whose addresses are all IPv6 is skipped. |
| `inet6` | IPv6 only. | Wraps the filter in `ip6 and (...)`, as above. |
| `mixed` | IPv4 and IPv6. | Default. No family test. |
| `in` | Only match traffic to this host. | Wraps the filter in `dst net localhost and (...)`, so terms without conditions match inbound traffic only. Replace `localhost` with the host's real addresses before use; `tcpdump` rejects the filter until you do. |
| `out` | Only match traffic from this host. | Wraps the filter in `src net localhost and (...)`. Replace as above. |

Give at most one address family and one of `in` or `out`; more raise an error. With both, the family comes first: `(ip and dst net localhost and (...))`.

Several headers are joined with `or`.

## Term Format

### Common tokens

These tokens are included from the _[Common](common.md)_ page.

!!! warning "Not supported on PcapFilter"
    PcapFilter doesn't support `logging` or `verbatim`. A term that uses either raises an error.

--8<-- "docs/reference/generators/common.md:common-tokens"

### PcapFilter tokens

PcapFilter also reads:

| Token | Description | Example | Notes |
|---|---|---|---|
| `icmp-code` | ICMP code to match. | `icmp-code: 0` | Adds `icmp[icmpcode] == <code>`, or `icmp6[icmp6code] == <code>` for `icmpv6`. |

* Terms are matched in order, and the first matching term decides, as on a firewall. The `-accept` file matches packets whose first matching term is `accept`; the `-deny` file matches packets whose first matching term is `deny` or `reject`.
* A file that matches no packets renders `(len < 0)`, since libpcap has no keyword for false.
* Exclusions render as `and not (src net …)` / `and not (dst net …)`.
* `icmp-type` renders `icmp[icmptype] == <type>` for `icmp` and `icmp6[icmp6type] == <type>` for `icmpv6`.
* Protocols without a pcap keyword render by number, so `gre` renders `proto 47`.
* Duplicate term names raise `DuplicateTermError`.
* Port ranges render as `portrange <start>-<end>`.

## Actions

| Action | Rendered as | Notes |
|---|---|---|
| `accept` | The "match" side of the filter | |
| `deny`, `reject` | The "and not" side of the filter | |
| `next` | — | Accepted, but the term is dropped. |

## Option

| Option | Description | Example | Notes |
|---|---|---|---|
| `syn`, `ack`, `fin`, `rst`, `urg`, `psh` | Match TCP packets with these flags set. | `option: syn` | Combined into one test: `tcp[tcpflags] & (tcp-syn) == (tcp-syn)`. |
| `all` | Match TCP packets with all six flags set. | `option: all` | |
| `none` | Match TCP packets with no flags set. | `option: none` | Tests all six flags against `0`. |
| `tcp-established` | Match TCP packets with ACK set. | `option: tcp-established` | |
| `established` | TCP: match packets with ACK set. UDP: match destination ports 1024-65535. | `option: established` | UDP only adds the port range when the term sets no `destination-port`. With `protocol: tcp udp`, each protocol gets its own test. |

* TCP flag options and `tcp-established` need `protocol: tcp` or no protocol; `established` needs `tcp`, `udp` or both. Other protocols raise an error.
* Flags are read with `tcp[tcpflags]` for IPv4 and `ip6[53]` for IPv6 (libpcap's `tcp[]` only reads IPv4). A `mixed` filter tests both: `((tcp[tcpflags] & …) or (ip6[6] == 6 and ip6[53] & …))`.

## Output

Each policy file renders to `-accept.pcap` and `-deny.pcap` files, so `sample.yaml` renders `sample-accept.pcap` and `sample-deny.pcap`.

### Examples

=== "Sample policy"

    The _[sample policy](../generators.md#sample-policy)_ used on every generator page, rendered by `aclgen`.

    ```yaml title="sample.yaml"
    filters:
      - header:
          targets:
            pcap: edge-inbound inet
    --8<-- "docs/reference/generators.md:sample-terms"
    ```

    ```text title="sample-accept.pcap"
    (ip and ((src net 10.0.0.0/24 or src net 192.168.10.0/24) and (proto \tcp) and (dst port 22)))
    ```

    ```text title="sample-deny.pcap"
    (ip and not ((src net 10.0.0.0/24 or src net 192.168.10.0/24) and (proto \tcp) and (dst port 22)))
    ```

=== "Inbound with a catch-all term"

    With `in`, the direction applies to every term, including a catch-all term that has no conditions of its own.

    ```yaml title="inbound.yaml"
    filters:
      - header:
          targets:
            pcap: host-inbound inet in
        terms:
          - name: deny-telnet
            protocol: tcp
            destination-port: TELNET
            action: deny
          - name: allow-all
            action: accept
    ```

    ```text title="inbound-accept.pcap"
    (ip and dst net localhost and not ((proto \tcp) and (dst port 23)))
    ```

    ```text title="inbound-deny.pcap"
    (ip and dst net localhost and ((proto \tcp) and (dst port 23)))
    ```

=== "IPv6 with ICMPv6 and established"

    ICMPv6 types and codes use the `icmp6[]` fields, and TCP flags in IPv6 packets are read at `ip6[53]`.

    ```yaml title="ipv6.yaml"
    filters:
      - header:
          targets:
            pcap: v6-hosts inet6
        terms:
          - name: allow-ping
            protocol: icmpv6
            icmp-type: echo-request
            action: accept
          - name: allow-replies
            protocol: tcp udp
            option: established
            action: accept
          - name: default-deny
            action: deny
    ```

    ```text title="ipv6-accept.pcap"
    (ip6 and (((icmp6) and (icmp6[icmp6type] == 128)) or ((proto \tcp or proto \udp) and (((proto \tcp) and (ip6[6] == 6 and ip6[53] & (tcp-ack) == (tcp-ack))) or ((proto \udp) and (dst portrange 1024-65535))))))
    ```

    ```text title="ipv6-deny.pcap"
    (ip6 and not (((icmp6) and (icmp6[icmp6type] == 128)) or ((proto \tcp or proto \udp) and (((proto \tcp) and (ip6[6] == 6 and ip6[53] & (tcp-ack) == (tcp-ack))) or ((proto \udp) and (dst portrange 1024-65535))))))
    ```

## Known Issues

!!! bug "Known issues"
    * **TCP flags aren't matched in IPv6 packets with extension headers.** libpcap's `tcp[]` only reads IPv4, so IPv6 flags are read at a fixed offset (`ip6[53]`), which assumes the TCP header follows the 40-byte IPv6 header directly.
