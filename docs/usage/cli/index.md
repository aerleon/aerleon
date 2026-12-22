# Command Line Usage

Aerleon contains three command line programs:

* _[aclgen](aclgen.md)_ generates ACL files from your policy files (the primary program)
* _[aclcheck](aclcheck.md)_ checks where hosts, ports and protocols are matched in a single policy file
* _[cgrep](cgrep.md)_ answers queries about addresses, ports and protocols found in the definition files

A fourth program, _[pol2yaml](pol2yaml.md)_, converts .pol, .inc, .svc, and .net files to equivalent YAML files. It can be found in [its own repository](https://github.com/aerleon/pol2yaml) but is documented here.

## Config file

`aclgen`, `aclcheck` and `pol2yaml` look for a config file named `aerleon.yml` in the current directory, so that you don't have to repeat options on every command. It is a flat YAML file of keys and values. It is not an error if there is no `aerleon.yml`. Use `--config_file` to read a different file.

An option given on the command line takes precedence over the same key in the config file. `aclgen` and `aclcheck` have one exception: a false, zero or empty value on the command line is ignored, and the value from the config file (or the default) is used instead. For example, `--nodebug`, `--noshade_check` and `--exp_info 0` do not override `debug`, `shade_check` or `exp_info` set in `aerleon.yml`.

Each tool reads only some keys. A key has the same name and meaning as the command line flag; see the Flags section of each tool's page.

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

`cgrep` does not read `aerleon.yml`.

For example:

```yaml
base_directory: ./policies
definitions_directory: ./def
exp_info: 2
max_renderers: 10
```
