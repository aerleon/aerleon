# pol2yaml

`pol2yaml` converts .pol, .inc, .svc, and .net files to equivalent YAML files. It is a separate Node.js tool, not part of the Aerleon Python package. It lives in [its own repository](https://github.com/aerleon/pol2yaml) and is documented here. Run it with `npx`, which downloads and runs it without a permanent install.

Tested with pol2yaml 1.2.1.

## Flags

<div class="flag-table" markdown>

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--base_directory` | `./policies` | Convert the `.pol` and `.inc` files in this directory and its subdirectories. The original files are left in place. |
| `--definitions_directory` | `./def` | Convert the `.net` and `.svc` files in this directory and its subdirectories. The original files are left in place. |
| `--output_directory` | `.` | Write the YAML files under this directory, mirroring the input tree: `policies/pol/x.pol` becomes `out/policies/pol/x.yaml` with `--output_directory out`. With the default and relative input directories, each YAML file is written next to its source. An absolute input path is also recreated under this directory, so by default `/srv/policies` is written to `./srv/policies`. |
| `-c`, `--config_file` | — | Read `base_directory` and `definitions_directory` from this file instead of `./aerleon.yml`. |
| `--no_collapse` | `false` | In `.pol` and `.inc` output, write every list with one item per line. Without it, lists are written as space-separated values on one line where possible. Definition files are not affected. |
| `--no_fix_include` | `false` | Keep the `.inc` extension in include file names. Without it, `.inc` becomes `.yaml` in the output. The usage line of `--help` spells this `--no-fix-include`, which is silently ignored. |
| `-s`, `--sanity_check` | `false` | Run `aclgen` on both the original and the YAML files and compare the results. Needs Aerleon or `pipx`. An `aclgen` error is not reported: if `aclgen` writes nothing for both sets of files, the check still passes. If it fails on only one set, the outputs differ and the check fails. |

</div>

`base_directory` and `definitions_directory` can also be set in `aerleon.yml`; `pol2yaml` reads no other keys from it. See _[Configuration file](index.md#configuration-file)_.

## Migrating a Capirca project

This walkthrough converts a small Capirca-format project to YAML, checks that `aclgen` output is unchanged, and removes the original files. The _[shared example project](example.md)_ is already YAML, so this page uses its own. Every output below was pasted from a real run.

### Starting project

`aerleon.yml` tells both `pol2yaml` and `aclgen` where the files are. Commands run from the folder that holds it.

=== "Folder Structure"

    ```text
    .
    ├── aerleon.yml
    ├── def
    │   ├── NETWORK.net
    │   └── SERVICES.svc
    └── policies
        ├── includes
        │   └── default-deny.inc
        └── pol
            └── edge-inbound.pol
    ```

=== "aerleon.yml"

    ```yaml title="aerleon.yml"
    base_directory: ./policies
    definitions_directory: ./def
    ```

The service, network, and policy files:

=== "NETWORK.net"

    ```text title="def/NETWORK.net"
    MGMT = 10.0.0.0/24
            192.168.10.0/24
    ```

=== "SERVICES.svc"

    ```text title="def/SERVICES.svc"
    SSH = 22/tcp
    HTTPS = 443/tcp
    ```

=== "default-deny.inc"

    ```text title="policies/includes/default-deny.inc"
    term default-deny {
      action:: deny
    }
    ```

=== "edge-inbound.pol"

    ```text title="policies/pol/edge-inbound.pol"
    header {
      target:: cisco edge-inbound extended
      target:: juniper edge-inbound inet
    }

    term allow-mgmt {
      comment:: "Allow SSH and HTTPS from management."
      source-address:: MGMT
      protocol:: tcp
      destination-port:: SSH HTTPS
      action:: accept
    }

    #include 'includes/default-deny.inc'
    ```

### Converting

`-s` runs `aclgen` on the original files and on the YAML files and compares the results. To run `aclgen` it tries `python3 -m aerleon`, then `python3 -m pipx run aerleon`, then `aclgen`, and uses the first that works.

```bash title="input"
npx --yes pol2yaml@1.2.1 -s
```

```bash title="output"
Converting policies/pol/edge-inbound.pol
Converting policies/includes/default-deny.inc
Converting def/SERVICES.svc
Converting def/NETWORK.net
Running sanity check...
Running original files through aclgen...
Running YAML files through aclgen...
Comparing aclgen outputs...
Sanity check passed
```

The original files are left in place, and each YAML file is written next to its source. The include in `edge-inbound.yaml` now names `includes/default-deny.yaml`. See _[Policy File Spec](../../reference/policy_files.md#includes)_ and _[Definitions Spec](../../reference/definitions.md)_ for the formats.

=== "NETWORK.yaml"

    ```yaml title="def/NETWORK.yaml"
    networks:
      MGMT:
        values:
          - address: 10.0.0.0/24
          - address: 192.168.10.0/24
    ```

=== "SERVICES.yaml"

    ```yaml title="def/SERVICES.yaml"
    services:
      SSH:
        - port: 22
          protocol: tcp
      HTTPS:
        - port: 443
          protocol: tcp
    ```

=== "default-deny.yaml"

    ```yaml title="policies/includes/default-deny.yaml"
    terms:
      - name: default-deny
        action: deny
    ```

=== "edge-inbound.yaml"

    ```yaml title="policies/pol/edge-inbound.yaml"
    filters:
      - header:
          targets:
            cisco: edge-inbound extended
            juniper: edge-inbound inet
        terms:
          - name: allow-mgmt
            comment: |-
              Allow SSH and HTTPS from management.
            source-address: MGMT
            protocol: tcp
            destination-port: SSH HTTPS
            action: accept
          - include: includes/default-deny.yaml
    ```

### Removing the originals

Delete the `.pol`, `.inc`, `.net` and `.svc` files once you are happy with the YAML. Then `aclgen` writes the Cisco and Juniper files to the working directory:

```bash title="input"
aclgen
```

```bash title="output"
… --> policies/pol (1 pol files found)
… writing 2 files to disk...
… writing file: edge-inbound.jcl
… writing file: edge-inbound.acl
```

!!! warning "Don't keep both formats"
    Aerleon reads `.net` and `.yaml` definitions together. With both in `def/`, it finds `MGMT` defined twice and stops. The `aclgen` error ends with:

    ```bash title="output"
    aerleon.lib.naming.NamespaceCollisionError:
    Multiple definitions found for network: MGMT
    ```

    A `.pol` policy and its converted `.yaml` raise no error. `aclgen` renders both, which write to the same output names, so one set of files silently overwrites the other. With both copies of `edge-inbound` present, `aclgen` reports `2 pol files found` and `writing 4 files to disk`, but only `edge-inbound.acl` and `edge-inbound.jcl` result.

### Other options

Each example starts from the _[starting project](#starting-project)_.

=== "Directories"

    Without `aerleon.yml`, name the input directories on the command line. `--output_directory` writes the YAML files to a separate tree and leaves the source folders untouched:

    ```bash title="input"
    npx --yes pol2yaml@1.2.1 \
        --base_directory policies \
        --definitions_directory def \
        --output_directory out
    ```

    ```bash title="output"
    out/def/NETWORK.yaml
    out/def/SERVICES.yaml
    out/policies/includes/default-deny.yaml
    out/policies/pol/edge-inbound.yaml
    ```

=== "One item per line"

    `--no_collapse` writes every list in policy files with one item per line. Compare `destination-port` with the _[default output](#converting-edge-inboundyaml)_:

    ```bash title="input"
    npx --yes pol2yaml@1.2.1 --no_collapse
    ```

    ```yaml title="policies/pol/edge-inbound.yaml"
    filters:
      - header:
          targets:
            cisco: edge-inbound extended
            juniper: edge-inbound inet
        terms:
          - name: allow-mgmt
            comment: |-
              Allow SSH and HTTPS from management.
            source-address: MGMT
            protocol: tcp
            destination-port:
              - SSH
              - HTTPS
            action: accept
          - include: includes/default-deny.yaml
    ```

    Definition files are written the same way with or without it.

=== "Keeping .inc names"

    `--no_fix_include` leaves the include name as it was:

    ```bash title="input"
    npx --yes pol2yaml@1.2.1 --no_fix_include
    ```

    The include is still converted to `default-deny.yaml`, but `edge-inbound.yaml` now has:

    ```yaml title="edge-inbound.yaml"
          - include: includes/default-deny.inc
    ```

    `aclgen` refuses an include that is not YAML, even while the original `.inc` file is still there. Rename the include in your policies before running `aclgen`. The error ends with:

    ```bash title="output"
    aerleon.lib.yaml.PolicyTypeError: Policy include source
    includes/default-deny.inc must end in ".yaml" or ".yml".
    File=policies/pol/edge-inbound.yaml, Line=14.
    ```
