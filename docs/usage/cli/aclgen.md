# aclgen

`aclgen` generates ACL files from your policy files. It is the primary Aerleon program.

## Flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--base_directory` | `./policies` | Where `aclgen` looks for policy files, searching recursively (see _[Finding policy files](#finding-policy-files)_). Relative paths in includes are resolved against this directory, also when `--policy_file` is used. |
| `--definitions_directory` | `./def` | Where `aclgen` reads network and service definitions. Every definition file directly in this directory is loaded; subdirectories are not searched. |
| `--output_directory` | `./` | Where `aclgen` writes the generated ACLs (see _[Output file naming](#output-file-naming)_). |
| `--policy_file` | — | Render only this policy file instead of searching `base_directory` (see _[Finding policy files](#finding-policy-files)_). The file must be under `base_directory`. |
| `--ignore_directories` | `DEPRECATED,def` | Comma-separated list of directory patterns. Some `pol` directories under a matching directory are skipped (see _[Finding policy files](#finding-policy-files)_). |
| `-o`, `--[no]optimize` | `False` | Merge and collapse the addresses in each term. Without it, addresses are only sorted. |
| `--[no]shade_check` | `false` | Log a warning when a term is completely shaded by a prior term. The policy is still rendered. |
| `--exp_info` | `2` | Log a message for each term that expires within this many weeks. |
| `--max_renderers` | `10` | Maximum number of processes that render policies in parallel. Not used with `--policy_file`. |
| `--[no]debug` | `false` | Log detailed messages. |
| `--[no]verbose` | — | Unused. Use `--debug` instead. |
| `--[no]recursive` | — | Unused. The search under `base_directory` is always recursive. |
| `--config_file` | — | Read options from this YAML file instead of `aerleon.yml` in the current directory. Repeat the flag to read several files; later files override earlier ones. |

Every flag in this table except `--config_file` can also be set in `aerleon.yml`, using its name without the dashes (and without `[no]`). See _[Config file](index.md#config-file)_.

## Finding policy files

`aclgen` renders the `*.pol`, `*.yaml` and `*.yml` files found directly inside every directory named `pol` under `base_directory`. Files in subdirectories of a `pol` directory aren't rendered. `pol` directories are skipped when they sit directly inside (`def/pol`) or one level below (`def/a/pol`) a directory matching one of the glob patterns in `--ignore_directories`; deeper ones (`def/a/b/pol`) are still found. The default is `DEPRECATED,def`, and the flag takes a comma-separated list. The _[Examples](#examples)_ below use this project:

```
def/
  definitions.yaml
policies/
  pol/
    edge-inbound.yaml
  site-a/
    pol/
      core.yaml
```

## Output file naming

Each output file is written to `output_directory`, then the path of the `pol` directory's parent relative to `base_directory`, then the policy file name without its extension plus the generator's suffix (see the File suffix column in the _[Generators Overview](../../reference/generators.md#generators)_). For example, `policies/site-a/pol/core.yaml` becomes `out/site-a/core.acl` for the Cisco target and `out/site-a/core.jcl` for the Juniper target.

!!! note
    A file given with `--policy_file` follows the same rule, so it must be under `base_directory`.

## Examples

=== "Render everything"

    With a Cisco and a Juniper target in each policy, this renders every policy under `./policies`, reading definitions from `./def`, into `out/`:

    ```bash
    aclgen --output_directory out
    ```

    ```
    out/edge-inbound.acl
    out/edge-inbound.jcl
    out/site-a/core.acl
    out/site-a/core.jcl
    ```

=== "Single policy file"

    This renders only `core.yaml`, into `out2/`:

    ```bash
    aclgen --output_directory out2 --policy_file policies/site-a/pol/core.yaml
    ```

    ```
    out2/site-a/core.acl
    out2/site-a/core.jcl
    ```
