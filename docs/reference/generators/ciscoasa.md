# CiscoASA

Renders Cisco ASA access lists.

## Header Format

```yaml
targets:
    ciscoasa: [filter name] {enable_dsmo}
```

| Option | Description | Notes |
|---|---|---|
| `filter name` | Name of the access list. | |
| `enable_dsmo` | Turn on discontinuous subnet mask summarization. | Optional. |

## Term Format

### Common tokens

These tokens are included from the _[Common](common.md)_ page.

--8<-- "docs/reference/generators/common.md:common-tokens"

### CiscoASA tokens

The following tokens are specific to CiscoASA:

| Token | Description | Example | Notes |
|---|---|---|---|
| `logging` | Log matching packets. | `logging: true` | Adds `log`. Use `logging: disable` to render `log disable`. |
| `owner` | Owner of the term, for record-keeping. | `owner: netops@example.com` | Added as a `remark`. |

## Actions

| Action | Rendered as | Notes |
|---|---|---|
| `accept` | `permit` | |
| `deny` | `deny` | |
| `next` | `! next` | Rendered as a comment. |
| `reject` | `deny` | |
| `reject-with-tcp-rst` | `deny` | TCP reset is not supported. |

## Option

| Option | Description | Example | Notes |
|---|---|---|---|
| `established` | Match established TCP connections. | `option: established` | Adds `established` to TCP rules only. Unlike Cisco, no high ports are added for UDP. |
| `tcp-established` | Match established TCP connections. | `option: tcp-established` | Adds `established` to TCP rules. |

## Output

Each policy file renders to one file with the same name and a `.asa` extension, so `sample.yaml` renders `sample.asa`.

### Address merging

Two things merge addresses whether or not `aclgen` runs with `--optimize` (see _[Optimizing addresses](../../usage/cli/aclgen.md#optimizing-addresses)_):

- **Excludes.** `source-exclude` and `destination-exclude` are subtracted from the term's addresses, and what is left is merged. With `10.1.1.0/25` and `10.1.1.128/25` as the destination and `10.1.1.200/32` excluded, the term gets eight networks: `10.1.1.0/25`, then seven smaller ones covering the rest of `10.1.1.128/25`. With an exclude that overlaps neither network, the two are merged into `10.1.1.0/24`.
- **`enable_dsmo`.** Addresses are summarized with discontiguous masks where that shortens the list. For example, `10.1.1.0/24` and `10.1.3.0/24` become one entry, `10.1.1.0 255.255.253.0`.

### Examples

=== "Sample policy"

    The _[sample policy](../generators.md#sample-policy)_ used on every generator page, rendered by `aclgen`.

    ```yaml title="sample.yaml"
    filters:
      - header:
          targets:
            ciscoasa: edge-inbound
    --8<-- "docs/reference/generators.md:sample-terms"
    ```

    ```text title="sample.asa"
    clear configure access-list edge-inbound
    access-list edge-inbound remark $Id:$
    access-list edge-inbound remark $Date:$
    access-list edge-inbound remark $Revision:$


    access-list edge-inbound remark allow-ssh
    access-list edge-inbound remark Allow SSH from the management network.
    access-list edge-inbound extended permit tcp 10.0.0.0 255.255.255.0 any eq ssh
    access-list edge-inbound extended permit tcp 192.168.10.0 255.255.255.0 any eq ssh


    access-list edge-inbound remark default-deny
    access-list edge-inbound extended deny ip any any
    ```
