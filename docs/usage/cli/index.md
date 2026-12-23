# Command Line Usage

Aerleon contains three command line programs:

* _[aclgen](aclgen.md)_ generates ACL files from your policy files (the primary program)
* _[aclcheck](aclcheck.md)_ checks where hosts, ports and protocols are matched in a single policy file
* _[cgrep](cgrep.md)_ answers queries about addresses, ports and protocols found in the definition files

A fourth program, _[pol2yaml](pol2yaml.md)_, converts .pol, .inc, .svc, and .net files to equivalent YAML files. It can be found in [its own repository](https://github.com/aerleon/pol2yaml) but is documented here.

## Configuration file

`aclgen`, `aclcheck` and `pol2yaml` read default option values from `aerleon.yml` in the working directory, if that file exists. This saves repeating the same options on every command. To use a different configuration file, pass `--config_file PATH`.

The file is flat YAML: one `key: value` per line.

!!! info "Relative paths"
    Relative paths in the configuration file are resolved against the working directory, not the directory that holds the configuration file. This also applies to a file given with `--config_file`.

Command-line options override the configuration file.

!!! bug "Known issue"
    In `aclgen` and `aclcheck`, a false, zero or empty value on the command line does not override the configuration file. For example, `--nodebug`, `--noshade_check` and `--exp_info 0` leave `debug`, `shade_check` and `exp_info` as set in `aerleon.yml`.

Each tool reads only some keys. A key has the same name and meaning as the command line flag; see the *Flags* section of each tool's page. The Default column shows the value used when neither the command line nor the configuration file sets the key. Relative paths are relative to the working directory.

Key | Default | _[aclgen](aclgen.md#flags)_ | _[aclcheck](aclcheck.md#flags)_ | _[pol2yaml](pol2yaml.md#flags)_ | *cgrep*
---- | ------- | :---: | :---: | :---: | :---:
`base_directory` | `./policies` | ✔ | ✔ | ✔ | 
`definitions_directory` | `./def` | ✔ | ✔ | ✔ | 
`output_directory` | `./` | ✔ | | | 
`policy_file` | — | ✔ | | | 
`ignore_directories` | `[DEPRECATED, def]` | ✔ | | | 
`optimize` | `false` | ✔ | | | 
`shade_check` | `false` | ✔ | | | 
`exp_info` | `2` | ✔ | | | 
`max_renderers` | `10` | ✔ | | | 
`debug` | `false` | ✔ | | | 
`verbose` | `false` | ✔ | | | 
`recursive` | `true` | ✔ | | | 

In the config file, `ignore_directories` is a YAML list. `aclgen` accepts `verbose` and `recursive`, but they make no practical difference.

!!! warning "cgrep ignores aerleon.yml"
    `cgrep` does not read `aerleon.yml`. It looks for definitions in `./def` unless you pass `-d`, even if `aerleon.yml` sets `definitions_directory`. To search the same definitions the other tools use, pass the directory explicitly: `cgrep -d ./defs …`.

### Examples

#### Examples Folder Structure

These examples use a project that keeps its policies and definitions under `acl/`, rather than in the default `./policies` and `./def`. Every command runs from the top of the project:

```text
.
├── aerleon.yml
├── ci.yml
└── acl
    ├── def
    │   └── naming.yaml
    └── policies
        ├── pol
        │   └── edge-inbound.yaml
        └── site-a
            └── pol
                └── core.yaml
```

#### Example Configuration Files

This `aerleon.yml` tells the tools where the project's files are, and sends `aclgen` output to `out/`:

```yaml title="aerleon.yml"
base_directory: ./acl/policies
definitions_directory: ./acl/def
output_directory: ./out
```

This `ci.yml` changes only the output directory to `build/` and turns on `optimize`:

```yaml title="ci.yml"
output_directory: ./build
optimize: true
```

#### Example Policies

```yaml title="acl/policies/pol/edge-inbound.yaml"
filters:
  - header:
      targets:
        cisco: edge-inbound
        juniper: edge-inbound
    terms:
      - name: allow-web
        destination-address: INTERNAL
        protocol: tcp
        destination-port: HTTPS
        action: accept
```

```yaml title="acl/policies/site-a/pol/core.yaml"
filters:
  - header:
      targets:
        cisco: core
        juniper: core
    terms:
      - name: allow-ssh
        source-address: INTERNAL
        protocol: tcp
        destination-port: SSH
        action: accept
```

=== "Project settings"

    Running `aclgen` without any options reads default option values from `aerleon.yml` in the working directory:

    ```bash title="input"
    aclgen
    ```

    ```title="output"
    out/edge-inbound.acl
    out/edge-inbound.jcl
    out/site-a/core.acl
    out/site-a/core.jcl
    ```

=== "Overriding one setting"

    With the same `aerleon.yml`, a flag on the command line replaces that one setting. The other settings still come from the file. This writes to `staging/` instead of `out/`:

    ```bash title="input"
    aclgen --output_directory staging
    ```

    ```title="output"
    staging/edge-inbound.acl
    staging/edge-inbound.jcl
    staging/site-a/core.acl
    staging/site-a/core.jcl
    ```

=== "Layered files"

    `aclgen` accepts `--config_file` more than once. Later files override earlier ones, key by key.

    List `aerleon.yml` first, then `ci.yml`:

    ```bash title="input"
    aclgen --config_file aerleon.yml --config_file ci.yml
    ```

    ```title="output"
    build/edge-inbound.acl
    build/edge-inbound.jcl
    build/site-a/core.acl
    build/site-a/core.jcl
    ```

    !!! info "--config_file flag overrides default configuration"
        `--config_file` replaces `./aerleon.yml` rather than adding to it. With `--config_file ci.yml` alone, `aclgen` falls back to the default `./def` and fails, because that directory doesn't exist.

=== "Settings shared with aclcheck"

    `aclcheck` reads `base_directory` and `definitions_directory` from the same `aerleon.yml`, so it finds the definitions in `acl/def` without `--definitions_directory`. This checks HTTPS traffic to an internal host at `10.1.1.1`:

    ```bash title="input"
    aclcheck --policy-file acl/policies/pol/edge-inbound.yaml --destination 10.1.1.1 --protocol tcp --dport 443
    ```

    ```title="output"
      filter: edge-inbound
              term: allow-web
                    accept
    ```

    Without `aerleon.yml`, `aclcheck` looks for definitions in `./def` and fails.
