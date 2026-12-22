# cgrep

`cgrep` answers queries about the network and service definitions: which tokens contain an address, which addresses or ports a token expands to, and which service tokens contain a port. It reads definition files only; it takes no policy.

It reads definitions from `./def` by default. Use `-d` (`--def`, `--definitions_directory`) to read another directory. `cgrep` does not read `aerleon.yml` (see _[Configuration file](index.md#configuration-file)_).

Results from `-i`, `-t` and `-g` are log lines on stderr, prefixed `INFO:root:`. For `-o`, `-s` and `-p` the header is a log line on stderr and the list is printed on stdout. The examples below show both streams together.

## Flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-d`, `--def`, `--definitions_directory` | `./def` | Directory of network and service definition files. Subdirectories are not searched. Not read from `aerleon.yml`. |
| `-i`, `--ip` | — | List the network tokens that contain each given IP address or network. Takes one or more. |
| `-t`, `--token` | — | Say whether the address given with `-i` is in this network token. Needs `-i`. If `-i` has several addresses, only the last one is reported. |
| `-c`, `--cmp` | — | Compare two network tokens. Currently fails (see the warning below). |
| `-g`, `--gmp` | — | Compare the tokens that two IP addresses belong to. Under each address, lines starting with `+` are tokens that address is in and the other is not; lines starting with `-` are tokens only the other address is in. |
| `-o`, `--obj` | — | List the addresses in each given network token. Takes one or more. |
| `-s`, `--svc` | — | List the ports in each given service token. Takes one or more. |
| `-p`, `--port` | — | List the service tokens that contain a port and protocol, given as `PORT PROTO`. |

`-c`, `-g`, `-o`, `-s` and `-p` are mutually exclusive: use one of them at a time. `-i` is used on its own or with `-t`, not with any of those five.

!!! warning
    `cgrep -c` currently fails with `AttributeError: 'list' object has no attribute 'version'` for every pair of tokens.

## Example definitions

The examples on this page run from a directory whose `def/` subdirectory holds this file. See the _[Definitions Spec](../../reference/definitions.md)_ for the file format.

```yaml
networks:
  MGMT:
    values:
      - address: 10.0.0.0/24
      - address: 192.168.10.0/24
  WEB_SERVERS:
    values:
      - address: 10.0.1.10/32
        comment: web1
      - address: 10.0.1.11/32
        comment: web2
  INTERNAL:
    values:
      - name: MGMT
      - name: WEB_SERVERS
      - address: 10.0.0.0/8
services:
  SSH:
    - port: 22
      protocol: tcp
  HTTP:
    - port: 80
      protocol: tcp
  HTTPS:
    - port: 443
      protocol: tcp
  WEB:
    - name: HTTP
    - name: HTTPS
```

## Examples

=== "Which tokens contain an IP"

    List every token that contains `10.0.1.10`, with the path through the tokens that include it:

    ```bash
    cgrep -i 10.0.1.10
    ```

    ```
    INFO:root:Results for IP: 10.0.1.10
    INFO:root:INTERNAL  ['10.0.1.10/32', '10.0.0.0/8']
    INFO:root:INTERNAL -> WEB_SERVERS  ['10.0.1.10/32']
    INFO:root:
    ```

=== "Is an IP in a token"

    Ask whether `10.0.1.10` is in `WEB_SERVERS`, and then whether it is in `MGMT`:

    ```bash
    cgrep -i 10.0.1.10 -t WEB_SERVERS
    ```

    ```
    INFO:root:10.0.1.10 is in WEB_SERVERS
    INFO:root:
    ```

    ```bash
    cgrep -i 10.0.1.10 -t MGMT
    ```

    ```
    INFO:root:10.0.1.10 is _not_ in MGMT
    INFO:root:
    ```

=== "Compare where two IPs sit"

    Show the tokens that `10.0.0.5` and `10.0.1.10` belong to, and how they differ:

    ```bash
    cgrep -g 10.0.0.5 10.0.1.10
    ```

    ```
    INFO:root:IP: 10.0.0.5
    INFO:root:  INTERNAL
    INFO:root:+ INTERNAL -> MGMT
    INFO:root:- INTERNAL -> WEB_SERVERS
    INFO:root:
    INFO:root:IP: 10.0.1.10
    INFO:root:  INTERNAL
    INFO:root:+ INTERNAL -> WEB_SERVERS
    INFO:root:- INTERNAL -> MGMT
    INFO:root:
    ```

=== "List a network token's addresses"

    List the addresses in `WEB_SERVERS`:

    ```bash
    cgrep -o WEB_SERVERS
    ```

    ```
    INFO:root:WEB_SERVERS:
    ['10.0.1.10/32',
     '10.0.1.11/32']
    INFO:root:
    ```

=== "List a service token's ports"

    List the ports in `WEB`:

    ```bash
    cgrep -s WEB
    ```

    ```
    INFO:root:WEB:
    ['443/tcp',
     '80/tcp']
    INFO:root:
    ```

=== "Which service tokens contain a port"

    List the service tokens that contain TCP port 443:

    ```bash
    cgrep -p 443 tcp
    ```

    ```
    INFO:root:443/tcp:
    ['HTTPS',
     'WEB']
    INFO:root:
    ```

=== "Compare two network tokens"

    Compare `MGMT` with `WEB_SERVERS`; this currently fails, and the traceback ends with the line shown:

    ```bash
    cgrep -c MGMT WEB_SERVERS
    ```

    ```
    AttributeError: 'list' object has no attribute 'version'
    ```
