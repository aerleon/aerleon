The examples on these pages share one project. It keeps its policies and definitions under `acl/`, rather than in the default `./policies` and `./def`, and lists them in `aerleon.yml`.

<!-- --8<-- [start:example-project] -->
=== "Folder Structure"

    Every command runs from the top of the project, the folder that holds `aerleon.yml`:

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
            ├── site-a
            │   └── pol
            │       └── core.yaml
            ├── lab
            │   └── pol
            │       ├── internet.yaml
            │       └── test.yaml
            └── DEPRECATED
                └── pol
                    └── old.yaml
    ```

=== "aerleon.yml"

    This `aerleon.yml` tells the tools where the project's files are, and sends `aclgen` output to `out/`:

    ```yaml title="aerleon.yml"
    base_directory: ./acl/policies
    definitions_directory: ./acl/def
    output_directory: ./out
    ```

=== "ci.yml"

    This `ci.yml` changes only the output directory to `build/` and turns on `optimize`:

    ```yaml title="ci.yml"
    output_directory: ./build
    optimize: true
    ```

=== "naming.yaml"

    The network and service definitions the policies and the `cgrep` examples use:

    ```yaml title="acl/def/naming.yaml"
    networks:
      INTERNAL:
        values:
          - name: MGMT
          - name: WEB_SERVERS
          - address: 10.0.0.0/8
          - address: 172.16.0.0/12
          - address: 192.168.0.0/16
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
      GOOGLE_DNS:
        values:
          - address: 8.8.8.8/32
          - address: 8.8.4.4/32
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
      DHCP:
        - port: 67-68
          protocol: udp
      DNS:
        - port: 53
          protocol: udp
        - port: 53
          protocol: tcp
    ```

The policy files:

=== "edge-inbound.yaml"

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

=== "core.yaml"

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

=== "internet.yaml"

    Lets a lab network reach DHCP, DNS on `GOOGLE_DNS` and the internet, but not internal addresses, apart from replies to TCP connections opened from inside. The _[aclcheck examples](aclcheck.md#examples)_ use it.

    ```yaml title="acl/policies/lab/pol/internet.yaml"
    filters:
      - header:
          targets:
            cisco: allowtointernet
        terms:
          - name: accept-dhcp
            destination-port: DHCP
            protocol: udp
            action: accept
          - name: accept-to-honestdns
            destination-address: GOOGLE_DNS
            destination-port: DNS
            protocol: udp
            action: accept
          - name: accept-tcp-replies
            destination-address: INTERNAL
            protocol: tcp
            option: tcp-established
            action: accept
          - name: deny-to-internal
            destination-address: INTERNAL
            action: deny
          - name: default-permit
            action: accept
    ```

=== "test.yaml"

    A lab policy whose first term hides the two after it, and whose last term expires on 2027-01-10. The aclgen _[Shade check](aclgen.md#other-options-shade-check)_ and _[Expiring terms](aclgen.md#other-options-expiring-terms)_ examples use it.

    ```yaml title="acl/policies/lab/pol/test.yaml"
    filters:
      - header:
          targets:
            cisco: test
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

=== "old.yaml"

    A retired policy. `aclgen` skips the `DEPRECATED` directory by default.

    ```yaml title="acl/policies/DEPRECATED/pol/old.yaml"
    filters:
      - header:
          targets:
            cisco: old
        terms:
          - name: allow-telnet
            source-address: INTERNAL
            protocol: tcp
            destination-port: SSH
            action: accept
    ```
<!-- --8<-- [end:example-project] -->