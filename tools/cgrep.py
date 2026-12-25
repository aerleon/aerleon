# Copyright 2011 Google Inc. All Rights Reserved.
# Modifications Copyright 2022-2023 Aerleon Project Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

"""Simple util to grep through network and service definitions.

Examples:
  To find out which tokens contain "10.4.3.1" use
  $ cgrep.py -i 10.4.3.1

  To find out if token 'FOO' includes ip "1.2.3.4" use
  $ cgrep.py -t FOO -i 1.2.3.4

  To find the difference and union of tokens 'FOO' and 'BAR' use
  $ cgrep.py -c FOO BAR

  To find the difference of network tokens to which 2 IPs belong use
  $ cgrep.py -g 1.1.1.1 2.2.2.2

  To find which IPs are in the 'FOO' network token use
  $ cgrep.py -o FOO

  To find which port & protocol pairs are in a service token 'FOO' use
  $ cgrep.py -s FOO

  To find which service tokens contain port '22' and protocol 'tcp' use
  $ cgrep.py -p 22 tcp
"""

import argparse
import pprint
import sys
import typing

from aerleon.lib import nacaddr, naming


class TokenComparison(typing.NamedTuple):
    """The result of comparing two network tokens.

    Attributes:
      union: the addresses of both tokens, sorted
      diff: a (marker, address) tuple per address in union, where the marker is
            '  ' (in both), '+ ' (first only) or '- ' (second only)
      first_in_second: True if the second token contains all of the first
      second_in_first: True if the first token contains all of the second
    """

    union: list[str]
    diff: list[tuple[str, str]]
    first_in_second: bool
    second_in_first: bool


class PortError(ValueError):
    """The port to look up is not a single port number."""


def is_valid_ip(arg):
    """Validates that a command line argument is an IP address or network.

    Args:
      arg: potential IP address as a string.

    Returns:
      arg, the same string

    Raises:
      argparse.ArgumentTypeError: if arg is not an IP
    """
    try:
        nacaddr.IP(arg)
    except ValueError:
        raise argparse.ArgumentTypeError(f'{arg} is an invalid ip address')
    return arg


def cli_options():
    """Builds the argparse options for cgrep.

    Returns:
      parser: the arguments, ready to be parsed.
    """

    parser = argparse.ArgumentParser(
        description='c[apirca]grep', formatter_class=argparse.RawTextHelpFormatter
    )

    parser.add_argument(
        '-d',
        '--def',
        '--definitions_directory',
        dest='defs',
        help='Network Definitions directory location. \n',
        default='./def',
    )

    # -i and -t can be used together, but not with any other option.
    ip_group = parser.add_argument_group()
    # take 1 or more IPs
    ip_group.add_argument(
        '-i',
        '--ip',
        dest='ip',
        nargs='+',
        type=is_valid_ip,
        help='Return list of definitions containing the IP(s).\nMultiple IPs permitted.',
    )

    ip_group.add_argument(
        '-t',
        '--token',
        dest='token',
        help=(
            'See if an IP is contained within the given token.\n'
            'Must be used in conjunction with -i/--ip [addr].'
        ),
    )

    exclusive_group = parser.add_mutually_exclusive_group()
    # the rest of the arguments are mutually exclusive with each other,
    # and -i / -t
    exclusive_group.add_argument(
        '-c',
        '--cmp',
        dest='cmp',
        nargs=2,
        metavar=('OBJ', 'OBJ'),
        help='Compare the two given network definition tokens',
    )

    exclusive_group.add_argument(
        '-g',
        '--gmp',
        dest='gmp',
        nargs=2,
        type=is_valid_ip,
        metavar=('IP', 'IP'),
        help='Diff the network objects to which the given IP(s) belong',
    )

    exclusive_group.add_argument(
        '-o',
        '--obj',
        dest='obj',
        nargs='+',
        help='Return list of IP(s) contained within the given token(s)',
    )

    exclusive_group.add_argument(
        '-s',
        '--svc',
        dest='svc',
        nargs='+',
        help='Return list of port(s) contained within given token(s)',
    )

    exclusive_group.add_argument(
        '-p',
        '--port',
        dest='port',
        nargs=2,
        metavar=('PORT', 'PROTO'),
        help='Returns a list of tokens containing the given port and protocol',
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """Runs the lookup selected by the arguments and prints its result.

    Results go to stdout and error messages to stderr.

    Args:
      argv: the command line arguments without the program name, or None to use
            sys.argv

    Returns:
      The exit code: 0, or 1 if a lookup failed.

    Raises:
      SystemExit: with code 2 if the arguments are invalid, or 0 after --help
    """
    parser = cli_options()
    options = parser.parse_args(argv)
    other_modes = [options.cmp, options.gmp, options.obj, options.svc, options.port]
    if options.ip and any(other_modes):
        parser.error('-i/--ip can only be combined with -t/--token')
    if options.token and not options.ip:
        parser.error('-t/--token needs -i/--ip')
    # if nothing is passed
    if not options.ip and not any(other_modes):
        parser.print_help()
        return 0

    try:
        db = naming.Naming(options.defs)
    except FileNotFoundError:
        _print_error(f'definitions directory {options.defs} not found')
        return 1
    except NotADirectoryError:
        _print_error(f'definitions directory {options.defs} is not a directory')
        return 1
    except naming.Error as e:
        _print_error(f'cannot load definitions from {options.defs}: {e}')
        return 1
    p = pprint.PrettyPrinter(indent=1, depth=4, width=1).pprint
    exit_code = 0

    try:
        # if -i and -t
        if options.token:
            # fail on an undefined or empty token
            db.GetNet(options.token)
            for result in compare_ip_token(db, options.ip, options.token):
                print(result)

        # if -i
        elif options.ip:
            for ip in options.ip:
                print(f'Results for IP: {ip}')
                # iterate and print the tokens we found.
                for name, networks in get_ip_parents(db, ip):
                    # print the group name [0], and the networks it was in [1]
                    print(f'{name}  {networks}')

        elif options.gmp:
            first_ip, second_ip = options.gmp
            common, diff1, diff2 = group_diff(db, first_ip, second_ip)
            print_diff(first_ip, common, diff1, diff2)
            print()
            print_diff(second_ip, common, diff2, diff1)

        # if -c
        elif options.cmp:
            first, second = options.cmp
            comparison = compare_tokens(db, first, second)
            print(f'Union of {first} and {second}:')
            for addr in comparison.union:
                print(f' {addr}')
            print()
            print(f'Diff of {first} and {second}:')
            for marker, addr in comparison.diff:
                print(f'{marker}{addr}')
            print()
            if comparison.first_in_second:
                print(f'{second} fully encapsulates {first}')
            else:
                print(f'{second} does _not_ fully encapsulate {first}')
            # check the other way around.
            if comparison.second_in_first:
                print(f'{first} fully encapsulates {second}')
            else:
                print(f'{first} does _not_ fully encapsulate {second}')

        # if -o
        elif options.obj:
            for obj in options.obj:
                try:
                    ips = db.GetNet(obj)
                except (
                    naming.UndefinedAddressError,
                    naming.EmptyDefinitionError,
                    naming.CyclicDefinitionError,
                ) as e:
                    # report it, and carry on with the other tokens
                    _print_error(_lookup_message(e))
                    exit_code = 1
                else:
                    print(f'{obj}:')
                    # convert list of ip objects to strings and sort them
                    p([str(x) for x in nacaddr.SortAddrList(ips)])

        # if -s
        elif options.svc:
            for service in options.svc:
                try:
                    results = get_ports(db, [service])
                except naming.UndefinedServiceError:
                    _print_error(f'service token {service} is not defined')
                    exit_code = 1
                except naming.CyclicDefinitionError as e:
                    _print_error(_lookup_message(e))
                    exit_code = 1
                else:
                    for svc, ports in results:
                        print(f'{svc}:')
                        p(ports)

        # if -p
        else:
            port, protocol, result = get_services(db, *options.port)
            print(f'{port}/{protocol}:')
            p(result)
    except (
        naming.UndefinedAddressError,
        naming.EmptyDefinitionError,
        naming.UndefinedPortError,
        naming.CyclicDefinitionError,
        PortError,
    ) as e:
        _print_error(_lookup_message(e))
        return 1
    return exit_code


def _print_error(message: str):
    """Prints an error message to stderr, in the style of argparse."""
    print(f'cgrep: {message}', file=sys.stderr)


def _lookup_message(error: Exception) -> str:
    """Words the error message for a failed lookup.

    Args:
      error: a PortError, or an UndefinedAddressError, EmptyDefinitionError,
             UndefinedPortError or CyclicDefinitionError from naming

    Returns:
      The message to show the user
    """
    # naming ends its token messages with the token, and starts its port
    # message with the port/protocol pair
    if isinstance(error, naming.UndefinedAddressError):
        return f'network token {str(error).split()[-1]} is not defined'
    if isinstance(error, naming.EmptyDefinitionError):
        return f'network token {str(error).split()[-1]} has no IP addresses'
    if isinstance(error, naming.UndefinedPortError):
        return f'{str(error).split()[0]} is not in any service token'
    return str(error)


def _covered(addr, nets):
    """Checks if a network is contained within any of a list of networks.

    Args:
      addr: a nacaddr IPv4 or IPv6 object
      nets: a list of nacaddr IPv4 or IPv6 objects

    Returns:
      bool: True if a network in nets, of the same IP version, contains addr
    """
    return any(addr.version == net.version and addr.subnet_of(net) for net in nets)


def check_encapsulated(db, inner: str, outer: str) -> bool:
    """Checks if a network object is entirely contained within another.

    Args:
      db: network and service definitions
      inner: the name of the network object which may be contained
      outer: the name of the network object which may contain it

    Returns:
      True if every network in inner is within a network of outer
    """
    outer_nets = db.GetNet(outer)
    return all(_covered(net, outer_nets) for net in db.GetNet(inner))


def print_diff(ip, common, diff1, diff2):
    """Prints the common, added, and removed network tokens between 2 IPs.

    Args:
      ip: the IP the markers are relative to
      common: the tokens which include both IPs given to -g
      diff1: the tokens which include 'ip' but not the other IP
      diff2: the tokens which include the other IP but not 'ip'
    """
    print(f'IP: {ip}')
    for marker, names in (('  ', common), ('+ ', diff1), ('- ', diff2)):
        for name in names:
            print(f'{marker}{name}')


def group_diff(db, first_ip: str, second_ip: str) -> tuple[list[str], list[str], list[str]]:
    """Diffs the network tokens which include each of two IPs.

    Args:
      db: network and service definitions
      first_ip: an IP address
      second_ip: another IP address

    Returns:
      Sorted token names including both IPs, only the first IP, and only the
      second IP
    """
    group1 = ip_token_names(db, first_ip)
    group2 = ip_token_names(db, second_ip)
    return sorted(group1 & group2), sorted(group1 - group2), sorted(group2 - group1)


def ip_token_names(db, ip: str) -> set[str]:
    """Gets the names of the network tokens which include an IP.

    Args:
      db: network and service definitions
      ip: an IP address

    Returns:
      The tokens which contain the IP, literally or through nested tokens
    """
    # a token includes an IP if it starts any of the IP's parent chains
    return {path[0] for path, _ in _parent_paths(db, ip)}


def get_ip_parents(db, ip: str) -> list[tuple[str, list[str]]]:
    """Gets every parent chain through which a network token includes an IP.

    A chain is a path of tokens, each a child of the one before it, whose last
    token has a literal entry containing the IP.

    Args:
      db: network and service definitions
      ip: the IP we're looking for the parents of

    Returns:
      A list of (chain, matching networks) tuples, such as
      ('PARENT -> CHILD', ['10.0.0.0/8']), ordered by longest matching prefix,
      then fewest hops, then chain text
    """
    found = []
    for path, nets in _parent_paths(db, ip):
        longest_prefix = max(net.prefixlen for net in nets)
        chain = ' -> '.join(path)
        found.append((-longest_prefix, len(path), chain, [str(net) for net in nets]))
    return [(chain, nets) for _, _, chain, nets in sorted(found)]


def _parent_paths(db, ip):
    """Walks every token path which ends at a literal entry containing an IP.

    Args:
      db: network and service definitions
      ip: an IP address

    Yields:
      (path, matching networks) tuples, where path is a list of token names
    """
    addr = nacaddr.IP(ip)
    matches = {token: _matching_literals(addr, token, db) for token in db.networks}
    # walk every path downwards from every token
    paths = [[token] for token in db.networks]
    while paths:
        path = paths.pop()
        nets = matches[path[-1]]
        if nets:
            yield path, nets
        for child in dict.fromkeys(db.GetNetChildren(path[-1])):
            # skip undefined references, and guard against definition cycles
            if child in db.networks and child not in path:
                paths.append(path + [child])


def _matching_literals(addr, token, db):
    """Gets the addresses written in a token itself which contain an address.

    Args:
      addr: a nacaddr IPv4 or IPv6 object
      token: the name of a network object
      db: network and service definitions

    Returns:
      A list of nacaddr objects, in definition order. Nested tokens are not followed.
    """
    nets = []
    for item in db.networks[token].items:
        try:
            nets.append(nacaddr.IP(item.split('#')[0].strip(), strict=False))
        except ValueError:
            # a reference to another token
            continue
    return [net for net in nets if _covered(addr, [net])]


def compare_tokens(db, first: str, second: str) -> TokenComparison:
    """Compares two network objects against each other.

    Args:
      db: network and service definitions
      first: the name of a network object
      second: the name of another network object

    Returns:
      A TokenComparison of the two
    """
    first_nets = db.GetNet(first)
    second_nets = db.GetNet(second)
    union = nacaddr.SortAddrList(set(first_nets + second_nets))
    diff = []
    for addr in union:
        in_first = _covered(addr, first_nets)
        if in_first and _covered(addr, second_nets):
            marker = '  '
        elif in_first:
            marker = '+ '
        else:
            marker = '- '
        diff.append((marker, str(addr)))
    return TokenComparison(
        union=[str(addr) for addr in union],
        diff=diff,
        first_in_second=check_encapsulated(db, first, second),
        second_in_first=check_encapsulated(db, second, first),
    )


def compare_ip_token(db, ips: list[str], token: str) -> list[str]:
    """Looks to see if IPs are contained in a network object.

    Args:
      db: network and service definitions
      ips: IP addresses
      token: the name of a network object

    Returns:
      End-user strings stating the results, one per IP, in the order given
    """
    results = []
    for ip in ips:
        if token in ip_token_names(db, ip):
            results.append(f'{ip} is in {token}')
        else:
            results.append(f'{ip} is _not_ in {token}')
    return results


def get_ports(db, services: list[str]) -> list[tuple[str, list[str]]]:
    """Gets the ports and protocols defined in service objects.

    Args:
      db: network and service definitions
      services: the names of service objects

    Returns:
      A (service name, ["<port>/<protocol>", ...]) tuple per service
    """
    return [(service, db.GetService(service)) for service in services]


def get_services(db, port: str, protocol: str) -> tuple[str, str, list[str]]:
    """Finds the services which include a port/protocol pair.

    Args:
      db: network and service definitions
      port: a port number
      protocol: a protocol name. port and protocol are swapped back if they
                were passed in the wrong order.

    Returns:
      (port, protocol, names of the services containing this pair)

    Raises:
      PortError: if port is not a number from 0 to 65535
      naming.UndefinedPortError: if no service contains the pair
    """
    # swap values if they were passed in wrong order
    if port.isalpha() and protocol.isdigit():
        port, protocol = protocol, port
    if not (port.isascii() and port.isdigit() and int(port) <= 65535):
        raise PortError(f'PORT must be a single port number from 0 to 65535, got {port}')
    # naming would ignore everything after a slash and match what's before it
    if '/' in protocol:
        raise naming.UndefinedPortError(f'{port}/{protocol} is not found in any service tokens')
    return port, protocol, db.GetPortParents(port, protocol)


def EntryPoint():
    sys.exit(main())


if __name__ == '__main__':
    EntryPoint()
