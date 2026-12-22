# Command Line Usage

Aerleon contains three command line programs:

* _[aclgen](aclgen.md)_ generates ACL files from your policy files (the primary program)
* _[aclcheck](aclcheck.md)_ checks where hosts, ports and protocols are matched in a single policy file
* _[cgrep](cgrep.md)_ answers queries about addresses, ports and protocols found in the definition files

A fourth program, _[pol2yaml](pol2yaml.md)_, converts .pol, .inc, .svc, and .net files to equivalent YAML files. It can be found in [its own repository](https://github.com/aerleon/pol2yaml) but is documented here.

## Configuration file

`aclgen`, `aclcheck` and `pol2yaml` read default option values from `aerleon.yml` in the working directory, if that file exists. This saves repeating the same options on every command. To use a different file, pass `--config_file PATH`.

The file is flat YAML: one `key: value` per line.

!!! info "Relative paths"
    Relative paths in the configuration file are resolved against the working directory, not the directory that holds the configuration file. This also applies to a file given with `--config_file`.

Command-line options override the configuration file.

!!! bug "Known issue"
    In `aclgen` and `aclcheck`, a false, zero or empty value on the command line does not override the configuration file. For example, `--nodebug`, `--noshade_check` and `--exp_info 0` leave `debug`, `shade_check` and `exp_info` as set in `aerleon.yml`.

Each tool reads only some keys. A key has the same name and meaning as the command line flag; see the *Flags* section of each tool's page.

Key | _[aclgen](aclgen.md#flags)_ | _[aclcheck](aclcheck.md#flags)_ | _[pol2yaml](pol2yaml.md#flags)_
---- | :---: | :---: | :---:
`base_directory` | ✔ | ✔ | ✔
`definitions_directory` | ✔ | ✔ | ✔
`output_directory` | ✔ | |
`policy_file` | ✔ | |
`ignore_directories` | ✔ | |
`optimize` | ✔ | |
`shade_check` | ✔ | |
`exp_info` | ✔ | |
`max_renderers` | ✔ | |
`debug` | ✔ | |
`verbose` | ✔ | |
`recursive` | ✔ | |

In the config file, `ignore_directories` is a YAML list. `aclgen` accepts `verbose` and `recursive`, but they make no practical difference.

!!! warning "cgrep ignores aerleon.yml"
    `cgrep` does not read `aerleon.yml`. It looks for definitions in `./def` unless you pass `-d`, even if `aerleon.yml` sets `definitions_directory`. To search the same definitions the other tools use, pass the directory explicitly: `cgrep -d ./defs …`.

For example:

```yaml
base_directory: ./policies
definitions_directory: ./def
exp_info: 2
max_renderers: 10
```
