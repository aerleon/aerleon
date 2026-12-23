# aclgen

`aclgen` generates ACL files from your policy files. It is the primary Aerleon program.

## Flags

<div class="flag-table" markdown>

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--base_directory` | `./policies` | Where `aclgen` looks for policy files, searching recursively (see _[Finding policy files](#finding-policy-files)_). Relative paths in includes are resolved against this directory, also when `--policy_file` is used. |
| `--definitions_directory` | `./def` | Where `aclgen` reads network and service definitions. Every definition file directly in this directory is loaded; subdirectories are not searched. |
| `--output_directory` | `./` | Where `aclgen` writes the generated ACLs (see _[Output file naming](#output-file-naming)_). |
| `--policy_file` | — | Render only this policy file instead of searching `base_directory` (see _[Finding policy files](#finding-policy-files)_). The file must be under `base_directory`. |
| `--ignore_directories` | `DEPRECATED,def` | Comma-separated list of directory patterns. Some `pol` directories under a matching directory are skipped (see _[Finding policy files](#finding-policy-files)_). |
| `-o`, `--[no]optimize` | `False` | Merge neighbouring networks and drop overlapping addresses in each term. Without it, addresses are only sorted (see _[Optimizing addresses](#optimizing-addresses)_). |
| `--[no]shade_check` | `false` | Log a warning when a term is completely shaded by a prior term. The policy is still rendered. |
| `--exp_info` | `2` | Log a message for each term that expires within this many weeks. |
| `--max_renderers` | `10` | Maximum number of processes that render policies in parallel. Not used with `--policy_file`. |
| `--[no]debug` | `false` | Log detailed messages. |
| `--[no]verbose` | — | Unused. Use `--debug` instead. |
| `--[no]recursive` | — | Unused. The search under `base_directory` is always recursive. |
| `--config_file` | — | Read options from this file instead of `./aerleon.yml`. Repeat the flag to read several files; later files override earlier ones. |

</div>

Every flag in this table except `--config_file` can also be set in `aerleon.yml`, using its name without the dashes (and without `[no]`). See _[Configuration file](index.md#configuration-file)_.

## Finding policy files

`aclgen` renders the `*.pol`, `*.yaml` and `*.yml` files found directly inside every directory named `pol` under `base_directory` with the following exceptions:

- Files in subdirectories of a `pol` directory 
- `pol` directories directly inside or one level below a directory matching the `--ignore_directories` flag

For an example, see _[Ignoring directories](#directory-options-ignoring-directories)_.

## Output file naming

Each output file is written to `output_directory`, then the path of the `pol` directory's parent relative to `base_directory`, then the policy file name without its extension plus the generator's suffix (see the File suffix column in the _[Generators Overview](../../reference/generators.md#generators)_). For example, `policies/site-a/pol/core.yaml` becomes `out/site-a/core.acl` for the Cisco target and `out/site-a/core.jcl` for the Juniper target.

!!! note
    A file given with `--policy_file` follows the same rule, so it must be under `base_directory`.

## Optimizing addresses

By default, `aclgen` writes each term's source and destination addresses as they are defined, only sorted. With `--optimize`, it first shortens each list:

- Neighbouring networks that together make up a larger one are merged into it. For example, `10.1.1.0/25` and `10.1.1.128/25` become `10.1.1.0/24`.
- An address that falls inside another address in the same list is dropped. For example, `10.1.1.10/32` is dropped when `10.1.1.0/24` is also in the list.

The ACL matches the same traffic either way; it just has fewer entries. When a term has `source-exclude` or `destination-exclude`, a merge that would change what the exclude leaves out is skipped.

Ports are merged with or without `--optimize`.

Some generators also merge addresses without `--optimize`: _[SRX](../../reference/generators/srx.md#address-merging)_ in its address book, and several generators when a term has an exclude or the filter uses `enable_dsmo`. The Address merging section of each generator's Reference page, under Output, says when. It is on the pages for _[Cisco](../../reference/generators/cisco.md#address-merging)_ and its variants, _[Cisco ASA](../../reference/generators/ciscoasa.md#address-merging)_, _[Iptables](../../reference/generators/iptables.md#address-merging)_ and Speedway, _[Juniper](../../reference/generators/juniper.md#address-merging)_ and its variants, _[NSXv](../../reference/generators/nsxv.md#address-merging)_, _[Proxmox](../../reference/generators/proxmox.md#address-merging)_ and SRX. For IPSet, see its _[Differences from Iptables](../../reference/generators/ipset.md#differences-from-iptables)_.

With these definitions:

```yaml
networks:
  WEB_SERVERS:
    values:
      - address: 10.1.1.0/25
      - address: 10.1.1.128/25
  ADMIN_HOSTS:
    values:
      - address: 10.1.1.10/32
      - address: 192.168.5.0/24
```

and a term with `destination-address: WEB_SERVERS ADMIN_HOSTS`, HTTPS and `action: accept`, the Cisco ACL is:

=== "Without --optimize"

    ```
     permit tcp any 10.1.1.0 0.0.0.127 eq 443
     permit tcp any host 10.1.1.10 eq 443
     permit tcp any 10.1.1.128 0.0.0.127 eq 443
     permit tcp any 192.168.5.0 0.0.0.255 eq 443
    ```

=== "With --optimize"

    ```
     permit tcp any 10.1.1.0 0.0.0.255 eq 443
     permit tcp any 192.168.5.0 0.0.0.255 eq 443
    ```

    The two halves of `WEB_SERVERS` are merged into `10.1.1.0/24`, and `10.1.1.10` is dropped because it is inside that network.

## Examples

The examples below use the _[example project](example.md)_ and run from its top folder, so `aerleon.yml` sets the policy and definitions directories and sends output to `out/`.

??? example "Example project"

    --8<-- "docs/usage/cli/example.md:example-project"

Log output is trimmed to the lines that matter, and each line's timestamp and thread ID are shortened to `…`.

### Directory options

=== "Directories"

    These flags set the same directories as `aerleon.yml`, apart from the output directory, and override the file. They are what to use when there is no `aerleon.yml`. `DEPRECATED` is skipped by default:

    ```bash
    aclgen --base_directory acl/policies \
           --definitions_directory acl/def \
           --output_directory build
    ```

    ```
    build/edge-inbound.acl
    build/edge-inbound.jcl
    build/lab/internet.acl
    build/lab/test.acl
    build/site-a/core.acl
    build/site-a/core.jcl
    ```

=== "Single policy file"

    This renders only `core.yaml`:

    ```bash
    aclgen --policy_file acl/policies/site-a/pol/core.yaml
    ```

    ```
    out/site-a/core.acl
    out/site-a/core.jcl
    ```

=== "Ignoring directories"

    By default, `aclgen` skips `DEPRECATED` and `def`. `--ignore_directories` replaces that list rather than adding to it, so include `DEPRECATED` to keep skipping it. This skips both `DEPRECATED` and `lab`:

    ```bash
    aclgen --ignore_directories DEPRECATED,lab
    ```

    ```
    out/edge-inbound.acl
    out/edge-inbound.jcl
    out/site-a/core.acl
    out/site-a/core.jcl
    ```

    With `--ignore_directories lab` alone, `DEPRECATED` is no longer skipped and `out/DEPRECATED/old.acl` is written too.


### Other options

=== "Shade check"

    In `test.yaml`, the first term accepts everything to `INTERNAL`, so the two terms after it can never match:

    ```yaml
    terms:
      - name: allow-internal
        destination-address: INTERNAL
        action: accept
      - name: allow-web
        destination-address: WEB_SERVERS
        destination-port: HTTPS
        protocol: tcp
        action: accept
      - name: temp-ssh
        destination-address: INTERNAL
        destination-port: SSH
        protocol: tcp
        action: accept
        expiration: 2027-01-10
    ```

    `--shade_check` logs a warning for each one. The ACL is still written:

    ```bash
    aclgen --policy_file acl/policies/lab/pol/test.yaml --shade_check
    ```

    ```
    W … policy.py:288] allow-web is shaded by allow-internal
    W … policy.py:288] temp-ssh is shaded by allow-internal
    I … aclgen.py:353] writing file: out/lab/test.acl
    ```

=== "Expiring terms"

    `temp-ssh` in `test.yaml` (see _Shade check_) expires on 2027-01-10. Run on 2026-12-23, that is more than the default two weeks away, so nothing is logged. With `--exp_info 4`, it is reported:

    ```bash
    aclgen --policy_file acl/policies/lab/pol/test.yaml --exp_info 4
    ```

    ```
    I … aclgenerator.py:577] INFO: Term temp-ssh in policy test expires in less than two weeks.
    ```

    !!! bug "Known issue"
        The message always says "less than two weeks", whatever `--exp_info` is set to.

    A term that has already expired is left out of the ACL, with a warning, whatever `--exp_info` is.

=== "Parallel rendering"

    `aclgen` renders up to 10 policies at a time. To render one at a time, for example on a small CI runner:

    ```bash
    aclgen --max_renderers 1
    ```

    The files written are the same; only the number of policies rendered at once changes. `--max_renderers` has no effect with `--policy_file`, which renders a single file.
