# pol2yaml

`pol2yaml` converts .pol, .inc, .svc, and .net files to equivalent YAML files. It is a separate Node.js tool, not part of the Aerleon Python package. It lives in [its own repository](https://github.com/aerleon/pol2yaml) and is documented here. Run it with `npx`, which downloads and runs it without a permanent install.

Tested with pol2yaml 1.2.1.

## Flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--base_directory` | `./policies` | Convert the `.pol` and `.inc` files in this directory and its subdirectories. The original files are left in place. |
| `--definitions_directory` | `./def` | Convert the `.net` and `.svc` files in this directory and its subdirectories. The original files are left in place. |
| `--output_directory` | `.` | Write the YAML files under this directory, mirroring the input tree: `policies/pol/x.pol` becomes `out/policies/pol/x.yaml` with `--output_directory out`. With the default and relative input directories, each YAML file is written next to its source. An absolute input path is also recreated under this directory, so by default `/srv/policies` is written to `./srv/policies`. |
| `-c`, `--config_file` | — | Read `base_directory` and `definitions_directory` from this YAML file instead of `aerleon.yml` in the current directory. |
| `--no_collapse` | `false` | In `.pol` and `.inc` output, write every list with one item per line. Without it, lists are written as space-separated values on one line where possible. Definition files are not affected. |
| `--no_fix_include` | `false` | Keep the `.inc` extension in include file names. Without it, `.inc` becomes `.yaml` in the output. The usage line of `--help` spells this `--no-fix-include`, which is silently ignored. |
| `-s`, `--sanity_check` | `false` | Run `aclgen` on both the original and the YAML files and compare the results. Needs Aerleon or `pipx`. An `aclgen` error is not reported: if `aclgen` writes nothing for both sets of files, the check still passes. If it fails on only one set, the outputs differ and the check fails. |

`base_directory` and `definitions_directory` can also be set in `aerleon.yml`; `pol2yaml` reads no other keys from it. See _[Config file](index.md#config-file)_.

## Examples

=== "Migrating a Capirca project"

    This walkthrough converts a small Capirca-style project to YAML and checks that the output is unchanged. Every output block below was pasted from a real run.

    1. **Starting layout.** The project has two definitions files, one policy and one include:

        ```
        def/NETWORK.net
        def/SERVICES.svc
        policies/includes/default-deny.inc
        policies/pol/edge-inbound.pol
        aerleon.yml
        ```

        `def/NETWORK.net`:

        ```
        MGMT = 10.0.0.0/24
               192.168.10.0/24
        ```

        `def/SERVICES.svc`:

        ```
        SSH = 22/tcp
        ```

        `policies/includes/default-deny.inc`:

        ```
        term default-deny {
          action:: deny
        }
        ```

        `policies/pol/edge-inbound.pol`:

        ```
        header {
          target:: cisco edge-inbound extended
          target:: juniper edge-inbound inet
        }

        term allow-ssh {
          comment:: "Allow SSH from management."
          source-address:: MGMT
          protocol:: tcp
          destination-port:: SSH
          action:: accept
        }

        #include 'includes/default-deny.inc'
        ```

    2. **Configure the directories.** `aerleon.yml` tells both `pol2yaml` and `aclgen` where to look:

        ```yaml
        base_directory: ./policies
        definitions_directory: ./def
        ```

    3. **Convert and sanity-check.** `-s` runs `aclgen` on the original files and on the YAML files and compares the results. To do this it tries several ways to run `aclgen`, including `python3 -m aerleon`, then `python3 -m pipx run aerleon`, then `aclgen`, and uses the first that works.

        ```
        $ npx --yes pol2yaml@1.2.1 -s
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

        The original files are left in place, and each YAML file is written next to its source.

    4. **Review the generated YAML.** The `.inc` include became `include: includes/default-deny.yaml`: the file name now ends in `.yaml`. See _[Policy File Spec](../../reference/policy_files.md#includes)_ and _[Definitions Spec](../../reference/definitions.md)_ for the formats.

        `def/NETWORK.yaml`:

        ```yaml
        networks:
          MGMT:
            values:
              - address: 10.0.0.0/24
              - address: 192.168.10.0/24
        ```

        `def/SERVICES.yaml`:

        ```yaml
        services:
          SSH:
            - port: 22
              protocol: tcp
        ```

        `policies/includes/default-deny.yaml`:

        ```yaml
        terms:
          - name: default-deny
            action: deny
        ```

        `policies/pol/edge-inbound.yaml`:

        ```yaml
        filters:
          - header:
              targets:
                cisco: edge-inbound extended
                juniper: edge-inbound inet
            terms:
              - name: allow-ssh
                comment: |-
                  Allow SSH from management.
                source-address: MGMT
                protocol: tcp
                destination-port: SSH
                action: accept
              - include: includes/default-deny.yaml
        ```

    5. **Remove the originals.** Delete the `.pol`, `.inc`, `.net` and `.svc` files once you are happy with the YAML.

        !!! warning
            Do not leave both formats in `def/`. Aerleon reads the `.net` and `.yaml` definitions together, finds `MGMT` defined twice, and stops. The last lines of the `aclgen` error are:

            ```
            aerleon.lib.naming.NamespaceCollisionError:
            Multiple definitions found for network: MGMT
            ```

            Do not leave both the `.pol` and the converted `.yaml` policy in `pol/` either. `aclgen` raises no error: it renders both files, which write to the same output names, so one set of output files silently overwrites the other. With `edge-inbound.pol` and `edge-inbound.yaml` both present, `aclgen` reports `2 pol files found` and `writing 4 files to disk`, but only `edge-inbound.acl` and `edge-inbound.jcl` result.

    6. **Run `aclgen`.** With only the YAML files left, `aclgen` succeeds and writes the Cisco and Juniper files to the current directory:

        ```
        ./edge-inbound.acl
        ./edge-inbound.jcl
        ```
