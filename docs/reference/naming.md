# Introduction

The naming library is used by the Aerleon system to parse definitions of network
and service data. These definitions are based on 'tokens' that are used in the
high-level [policy language](yaml_reference.md).

## Basic Usage

**Create a directory to hold the definitions files**

```bash
mkdir /path/to/definitions/directory
```

**Create a definition YAML file**

```yaml
cat > /path/to/definitions/directory/definitions.yaml
networks:
  INTERNAL:
    values:
      - address: 10.0.0.0/8
        comment: "RFC1918"
      - address: 172.16.0.0/12
        comment: "RFC1918"
      - address: 192.168.0.0/16
        comment: "RFC1918"
  WEB_SERVERS:
    values:
      - address: 200.3.2.1/32
        comment: "webserver-1"
      - address: 200.3.2.4/32
        comment: "webserver-2"
  MAIL_SERVERS:
    values:
      - address: 200.3.2.5/32
        comment: "mailserver-1"
      - address: 200.3.2.6/32
        comment: "mailserver-2"
services:
  MAIL_SERVICES:
    - name: SMTP
    - name: ESMTP
    - name: SMTP_SSL
    - name: POP_SSL
  SMTP:
    - port: 25
      protocol: tcp
  DNS:
    - port: 53
      protocol: tcp
    - port: 53
      protocol: udp
  HTTP:
    - port: 80
      protocol: tcp
      comment: "web traffic"
  SMTP_SSL:
    - port: 465
      protocol: tcp
  ESMTP:
    - port: 587
      protocol: tcp
  POP_SSL:
    - port: 995
      protocol: tcp
^D
```

**Create a Naming object**

```python
from aerleon.lib import naming
defs = naming.Naming('/path/to/definitions/directory')
```

**Access Definitions From the Naming Object**

```python
defs.GetNet('INTERNAL')
defs.GetService('MAIL')
defs.GetServiceByProto('DNS','udp')
```

## JSON Schema

[`schemas/aerleon-definitions.schema.json`](https://github.com/aerleon/aerleon/blob/main/schemas/aerleon-definitions.schema.json)
is a JSON Schema for YAML definition files. A file has one or both of these
top-level keys:

| Top-level key | Contents                                                                   |
| ------------- | -------------------------------------------------------------------------- |
| `networks`    | Named networks: IP addresses, FQDNs and references to other networks.      |
| `services`    | Named services: port and protocol pairs, and references to other services. |

The schema only accepts network and service names made of letters, digits, `-`
and `_`, so an IP address or a domain name isn't a valid name. Aerleon itself
only logs an info message for such a name, but a reference to it from another
network can be silently ignored or read as an address.

The schema checks the structure of the file. It doesn't check that an address is
valid or that a referenced name is defined.

Editors that use [yaml-language-server](https://github.com/redhat-developer/yaml-language-server),
such as VS Code with the Red Hat YAML extension, validate a file against the
schema when its first line is:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/aerleon/aerleon/main/schemas/aerleon-definitions.schema.json
```

## Methods

### Network Query Methods

#### Naming.GetNet
::: aerleon.lib.naming.Naming.GetNet
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.GetIpParents
::: aerleon.lib.naming.Naming.GetIpParents
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.GetNetParents
::: aerleon.lib.naming.Naming.GetNetParents
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.GetNetChildren
::: aerleon.lib.naming.Naming.GetNetChildren
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.GetFQDN
::: aerleon.lib.naming.Naming.GetFQDN
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

### Service Query Methods

#### Naming.GetService
::: aerleon.lib.naming.Naming.GetService
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.GetServiceByProto
::: aerleon.lib.naming.Naming.GetServiceByProto
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.GetPortParents
::: aerleon.lib.naming.Naming.GetPortParents
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.GetServiceParents
::: aerleon.lib.naming.Naming.GetServiceParents
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

### Data Loading Methods

#### Naming.ParseYaml
::: aerleon.lib.naming.Naming.ParseYaml
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false

#### Naming.ParseDefinitionsObject
::: aerleon.lib.naming.Naming.ParseDefinitionsObject
    options:
      show_source: false
      show_root_heading: false
      show_root_toc_entry: false
