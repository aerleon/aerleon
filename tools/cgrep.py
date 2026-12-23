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
import logging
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

    Args:
      argv: the command line arguments without the program name, or None to use
            sys.argv

    Returns:
      The exit code.
    """
    logging.basicConfig(level=logging.INFO)
    parser = cli_options()
    options = parser.parse_args(argv)
    db = naming.Naming(options.defs)
    p = pprint.PrettyPrinter(indent=1, depth=4, width=1).pprint

    # if -i and any other option:
    if options.ip and any([options.gmp, options.cmp, options.obj, options.svc, options.port]):
        logging.info('You can only use -i with -t or by itself')

    # if -i and -t
    elif options.token and options.ip:
        try:
            db.GetNet(options.token)
        except naming.UndefinedAddressError:
            logging.info("Network group '%s' is not defined!", options.token)
        else:
            for result in compare_ip_token(db, options.ip, options.token):
                logging.info(result)

    # if -t, but not -i; invalid!
    elif options.token and not options.ip:
        logging.info('You must specify an IP Address with -i [addr]')

    # if -i
    elif options.ip:
        for ip in options.ip:
            logging.info('Results for IP: %s', ip)
            # iterate and print the tokens we found.
            for name, networks in get_ip_parents(db, ip):
                # print the group name [0], and the networks it was in [1]
                logging.info('%s  %s', name, networks)

    elif options.gmp:
        first_ip, second_ip = options.gmp
        common, diff1, diff2 = group_diff(db, first_ip, second_ip)
        print_diff(first_ip, common, diff1, diff2)
        logging.info('')
        print_diff(second_ip, common, diff2, diff1)

    # if -c
    elif options.cmp:
        first, second = options.cmp
        comparison = compare_tokens(db, first, second)
        logging.info('Union of %s and %s:', first, second)
        for addr in comparison.union:
            logging.info(' %s', addr)
        logging.info('')
        logging.info('Diff of %s and %s:', first, second)
        for marker, addr in comparison.diff:
            logging.info('%s%s', marker, addr)
        logging.info('')
        if comparison.first_in_second:
            logging.info('%s fully encapsulates %s', second, first)
        else:
            logging.info('%s does _not_ fully encapsulate %s', second, first)
        # check the other way around.
        if comparison.second_in_first:
            logging.info('%s fully encapsulates %s', first, second)
        else:
            logging.info('%s does _not_ fully encapsulate %s', first, second)

    # if -o
    elif options.obj:
        for obj in options.obj:
            try:
                ips = db.GetNet(obj)
            except naming.UndefinedAddressError:
                logging.info('%s is an invalid object', obj)
            else:
                logging.info(f"{obj}:")
                # convert list of ip objects to strings and sort them
                p([str(x) for x in nacaddr.SortAddrList(ips)])

    # if -s
    elif options.svc:
        try:
            results = get_ports(db, options.svc)
        except naming.UndefinedServiceError:
            logging.info('%s contains an invalid service object', str(options.svc))
        else:
            for svc, ports in results:
                logging.info(f"{svc}:")
                p(ports)

    # if -p
    elif options.port:
        port, protocol, result = get_services(db, *options.port)
        logging.info('%s/%s:', port, protocol)
        p(result)

    # if nothing is passed
    else:
        parser.print_help()
    logging.info('')
    return 0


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
    logging.info('IP: %s', ip)
    for marker, names in (('  ', common), ('+ ', diff1), ('- ', diff2)):
        for name in names:
            logging.info('%s%s', marker, name)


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
        for child in db.GetNetChildren(path[-1]):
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
        if token in db.GetIpParents(ip):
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
    """
    # swap values if they were passed in wrong order
    if port.isalpha() and protocol.isdigit():
        port, protocol = protocol, port
    return port, protocol, db.GetPortParents(port, protocol)


def EntryPoint():
    sys.exit(main())


if __name__ == '__main__':
    EntryPoint()
