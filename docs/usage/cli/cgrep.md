# cgrep

`cgrep` answers queries about the network and service definitions: which tokens contain an address, which addresses or ports a token expands to, and which service tokens contain a port. It reads definition files only; it takes no policy.

It reads definitions from `./def` by default. Use `-d` (`--def`, `--definitions_directory`) to read another directory. `cgrep` does not read `aerleon.yml` (see _[Configuration file](index.md#configuration-file)_).

Results are printed on stdout. Errors, such as a token that isn't defined, are printed on stderr, prefixed `cgrep:`. The exit code is `0` when every lookup succeeds, `1` when a lookup fails, and `2` when the arguments are invalid. `-o` and `-s` report a failed token and go on to the next one, then exit `1`.

## Flags

<div class="flag-table" markdown>

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-d`, `--def`, `--definitions_directory` | `./def` | Directory of network and service definition files. Subdirectories are not searched. Not read from `aerleon.yml`. |
| `-i`, `--ip` | — | List the network tokens that contain each given IP address or network. Takes one or more. Each line is a chain of tokens, from the token that includes the address down to the token that lists it, followed by the entries that contain it. The closest matches come first. |
| `-t`, `--token` | — | Say whether each address given with `-i` is in this network token, directly or through the tokens it includes. Needs `-i`. Prints one line per address. |
| `-c`, `--cmp` | — | Compare two network tokens. Prints the addresses of both, then each address marked with two spaces (in both), `+` (in the first only) or `-` (in the second only), then whether either token fully contains the other. An address counts as in a token when one of the token's networks contains it. |
| `-g`, `--gmp` | — | Compare the tokens that two IP addresses belong to. Under each address, lines starting with two spaces are tokens both addresses are in, lines starting with `+` are tokens that address is in and the other is not, and lines starting with `-` are tokens only the other address is in. |
| `-o`, `--obj` | — | List the addresses in each given network token. Takes one or more. |
| `-s`, `--svc` | — | List the ports in each given service token. Takes one or more. |
| `-p`, `--port` | — | List the service tokens that contain a port and protocol, given as `PORT PROTO`. |

</div>

`-c`, `-g`, `-o`, `-s` and `-p` are mutually exclusive: use one of them at a time. `-i` is used on its own or with `-t`, not with any of those five. `cgrep` rejects any other combination with an error and exit code `2`.

## Examples

The examples below use the definitions in the _[example project](example.md)_ and run from its top folder. `cgrep` doesn't read `aerleon.yml`, so every command names the definitions directory with `-d acl/def`. See the _[Definitions Spec](../../reference/definitions.md)_ for the file format.

??? example "Example project"

    --8<-- "docs/usage/cli/example.md:example-project"

### Listing

=== "List a network token's addresses"

    List the addresses in `WEB_SERVERS`:

    ```bash
    cgrep -d acl/def -o WEB_SERVERS
    ```

    ```
    WEB_SERVERS:
    ['10.0.1.10/32',
     '10.0.1.11/32']
    ```

=== "List a service token's ports"

    List the ports in `WEB`:

    ```bash
    cgrep -d acl/def -s WEB
    ```

    ```
    WEB:
    ['443/tcp',
     '80/tcp']
    ```

### Matching

=== "Which tokens contain an IP"

    List every token that contains `10.0.1.10`, with the path through the tokens that include it. `WEB_SERVERS` lists the address itself. `INTERNAL` includes it through `WEB_SERVERS`, and also contains it in its own `10.0.0.0/8` entry:

    ```bash
    cgrep -d acl/def -i 10.0.1.10
    ```

    ```
    Results for IP: 10.0.1.10
    WEB_SERVERS  ['10.0.1.10/32']
    INTERNAL -> WEB_SERVERS  ['10.0.1.10/32']
    INTERNAL  ['10.0.0.0/8']
    ```

=== "Is an IP in a token"

    Ask whether `10.0.1.10` and `10.0.0.5` are in `WEB_SERVERS`:

    ```bash
    cgrep -d acl/def -i 10.0.1.10 10.0.0.5 -t WEB_SERVERS
    ```

    ```
    10.0.1.10 is in WEB_SERVERS
    10.0.0.5 is _not_ in WEB_SERVERS
    ```

=== "Which service tokens contain a port"

    List the service tokens that contain TCP port 443:

    ```bash
    cgrep -d acl/def -p 443 tcp
    ```

    ```
    443/tcp:
    ['HTTPS',
     'WEB']
    ```

### Comparing

=== "Compare where two IPs sit"

    Show the tokens that `10.0.0.5` and `10.0.1.10` belong to, and how they differ:

    ```bash
    cgrep -d acl/def -g 10.0.0.5 10.0.1.10
    ```

    ```
    IP: 10.0.0.5
      INTERNAL
    + MGMT
    - WEB_SERVERS

    IP: 10.0.1.10
      INTERNAL
    + WEB_SERVERS
    - MGMT
    ```

=== "Compare two network tokens"

    Compare `WEB_SERVERS` with `INTERNAL`. Both web servers are inside `INTERNAL`'s `10.0.0.0/8` entry, so they are marked as in both, and `INTERNAL` fully contains `WEB_SERVERS`:

    ```bash
    cgrep -d acl/def -c WEB_SERVERS INTERNAL
    ```

    ```
    Union of WEB_SERVERS and INTERNAL:
     10.0.0.0/8
     10.0.0.0/24
     10.0.1.10/32
     10.0.1.11/32
     172.16.0.0/12
     192.168.0.0/16
     192.168.10.0/24

    Diff of WEB_SERVERS and INTERNAL:
    - 10.0.0.0/8
    - 10.0.0.0/24
      10.0.1.10/32
      10.0.1.11/32
    - 172.16.0.0/12
    - 192.168.0.0/16
    - 192.168.10.0/24

    INTERNAL fully encapsulates WEB_SERVERS
    WEB_SERVERS does _not_ fully encapsulate INTERNAL
    ```
