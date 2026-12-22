# Copyright 2015 Google Inc. All Rights Reserved.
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
"""Pcap filter generator.

Renders a policy as a libpcap filter expression (for tcpdump and similar
tools) that matches either:
  1) the packets the policy accepts, or
  2) with invert=True, the packets it denies or rejects.

Terms are evaluated first-match, as in the other generators. Supports
addresses, ports, protocols, TCP flags and ICMP/ICMPv6 types and codes.
"""

import dataclasses

from absl import logging

from aerleon.lib import aclgenerator, policy
from aerleon.lib.nacaddr import IPv4, IPv6


class Error(aclgenerator.Error):
    """Base error class."""


class UnsupportedTargetOptionError(Error):
    """Raised when we see an unsupported option."""


class Term(aclgenerator.Term):
    """Generate pcap filter to match a policy term."""

    _PLATFORM = 'pcap'

    _TCP_FLAGS_TABLE = {
        'syn': 'tcp-syn',
        'ack': 'tcp-ack',
        'fin': 'tcp-fin',
        'rst': 'tcp-rst',
        'urg': 'tcp-urg',
        'psh': 'tcp-push',
    }

    _PROTO_TABLE = {
        'ah': 'proto \\ah',
        'esp': 'proto \\esp',
        'icmp': 'proto \\icmp',
        'icmpv6': 'icmp6',
        'ip': 'proto \\ip',
        'ip6': 'ip6',
        'igmp': 'proto \\igmp',
        'igrp': 'igrp',
        'pim': 'proto \\pim',
        'tcp': 'proto \\tcp',
        'udp': 'proto \\udp',
        # bpf supports "\vrrp", but some winpcap versions don't recognize it,
        # so use the IANA protocol number for it:
        'vrrp': 'proto 112',
        'hopopt': 'ip6 protochain 0',
    }

    def __init__(self, term: policy.Term, af: str = 'inet') -> None:
        """Setup a new term.

        Args:
          term: The policy term to render.
          af: The filter's address family: 'inet', 'inet6' or 'mixed'.

        Raises:
          aclgenerator.UnsupportedFilterError: Filter is not supported.
        """
        super().__init__(term)
        self.af = af

    def __str__(self) -> str:
        """Render config output from this term object."""
        cond = self.Condition()
        if cond is None:
            return ''
        return cond + '\n'

    def Condition(self) -> str | None:
        """Build the pcap expression matching this term.

        The filter's address family and direction (in/out) are applied by
        PcapFilter to the whole filter, not to each term: a term with no
        conditions would otherwise lose them.

        Returns:
          None if the term can't match any packet (none of its addresses are in
          this address family, or its exclusions cover all of them), the empty
          string if it matches every packet, otherwise the expression.
        """
        conditions = []
        for addrs, excludes, direction in (
            (self.term.source_address, self.term.source_address_exclude, 'src'),
            (self.term.destination_address, self.term.destination_address_exclude, 'dst'),
        ):
            cond = self._AddressCondition(addrs, excludes, direction)
            if cond is None:
                return None
            conditions.append(cond)

        conditions.append(self._GenerateProtoStatement(self.term.protocol))

        conditions.append(self._GeneratePortStatement(self.term.source_port, 'src'))
        conditions.append(self._GeneratePortStatement(self.term.destination_port, 'dst'))

        if self.term.icmp_type:
            if self.term.protocol == ['icmp']:
                af = 'inet'
            elif self.term.protocol == ['icmpv6']:
                af = 'inet6'
            else:
                raise aclgenerator.UnsupportedFilterError(
                    f'icmp-type needs protocol icmp or icmpv6 in term {self.term.name}'
                )
            icmp_types = self.NormalizeIcmpTypes(self.term.icmp_type, self.term.protocol, af)
            conditions.append(self._GenerateIcmpType(icmp_types, self.term.icmp_code, af))

        conditions.append(self._GenerateTcpOptions(self.term.option))

        return Term.JoinConditionals(conditions, 'and')

    def _InFamily(self, addrs: list[IPv4 | IPv6]) -> list[IPv4 | IPv6]:
        """Return the addresses in this filter's address family."""
        if self.af == 'mixed':
            return list(addrs)
        version = self.NormalizeAddressFamily(self.af)
        return [addr for addr in addrs if addr.version == version]

    @staticmethod
    def JoinConditionals(condition_list: list[str], operator: str) -> str:
        """Join conditionals using the specified operator.

        Filters out empty elements and blank strings.

        Args:
          condition_list:  a list of str()-able items to join.
          operator:  the join string.

        Returns:
          A string consisting of the joined elements.  If all elements are False
          or whitespace-only, the empty string.
        """
        condition_list = [_f for _f in condition_list if _f]
        condition_list = [str(x).strip(' ') for x in condition_list if str(x).strip()]
        if not condition_list:
            return ''

        op = f' {operator} '
        res = f'({op.join(condition_list)})'
        return res

    def _AddressCondition(
        self, addrs: list[IPv4 | IPv6], excludes: list[IPv4 | IPv6], direction: str
    ) -> str | None:
        """Build the address expression for one direction ('src' or 'dst').

        An empty addrs means the term gives no addresses, so every address
        matches.

        Returns:
          None if no packet can match (no addresses in this family, or the
          exclusions cover all of them), the empty string if every address
          matches, otherwise the expression.
        """
        if addrs:
            addrs = self._InFamily(addrs)
            if not addrs:
                # only possible in an inet or inet6 filter
                logging.warning(
                    self.NO_AF_LOG_ADDR.substitute(
                        term=self.term.name,
                        direction={'src': 'source', 'dst': 'destination'}[direction],
                        af=self.af,
                    )
                )
                return None
        excludes = self._InFamily(excludes)
        if excludes and self._ExcludesEveryAddress(addrs, excludes):
            return None

        include = Term.JoinConditionals([f'{direction} net {a}' for a in addrs], 'or')
        if not excludes:
            return include
        exclude = Term.JoinConditionals([f'{direction} net {a}' for a in excludes], 'or')
        if not include:
            return f'not {exclude}'
        return Term.JoinConditionals([include, exclude], 'and not')

    def _ExcludesEveryAddress(self, addrs: list[IPv4 | IPv6], excludes: list[IPv4 | IPv6]) -> bool:
        """Return True if every address in addrs is inside one of excludes."""
        if not addrs:
            # no addresses were given, so the term covers the filter's whole families
            addrs = {
                'inet': [IPv4('0.0.0.0/0')],
                'inet6': [IPv6('::/0')],
            }.get(self.af, [IPv4('0.0.0.0/0'), IPv6('::/0')])
        return all(
            any(addr.version == ex.version and addr.subnet_of(ex) for ex in excludes)
            for addr in addrs
        )

    def _GenerateProtoStatement(self, protocols: list[str | int]) -> str:
        # libpcap's "proto N" matches both IPv4 and IPv6 packets
        return Term.JoinConditionals(
            [
                self._PROTO_TABLE.get(str(p)) or f'proto {self.PROTO_MAP.get(str(p), p)}'
                for p in protocols
            ],
            'or',
        )

    def _GeneratePortStatement(self, ports: list[tuple[int, int]], direction: str) -> str:
        conditions = []
        # term.destination_port is a list of tuples containing the start and end
        # ports of the port range.  In the event it is a single port, the start
        # and end ports are the same.
        for port_tuple in ports:
            if port_tuple[0] == port_tuple[1]:
                conditions.append(f'{direction} port {port_tuple[0]}')
            else:
                conditions.append(f'{direction} portrange {port_tuple[0]}-{port_tuple[1]}')
        return Term.JoinConditionals(conditions, 'or')

    def _GenerateTcpOptions(self, options: list[str]) -> str:
        """Build the expression for the term's TCP options.

        Flag options (and tcp-established) need the protocol to be tcp or unset.
        established also allows udp, where it matches the high ports, as in the
        other generators.
        """
        opts = [str(x) for x in options]
        if not opts:
            return ''
        protocols = set(self.term.protocol)
        flag_opts = [opt for opt in opts if opt != 'established']
        if flag_opts and protocols - {'tcp'}:
            raise aclgenerator.UnsupportedFilterError(
                f'TCP options {flag_opts} need protocol tcp in term {self.term.name}'
            )
        established = 'established' in opts
        if established and (not protocols or protocols - {'tcp', 'udp'}):
            raise aclgenerator.UnsupportedFilterError(
                f'established needs protocol tcp or udp in term {self.term.name}'
            )

        mask = set()  # flags to test
        value = set()  # those of them that must be set
        for opt in flag_opts:
            if opt == 'tcp-established':
                mask.add('ack')
                value.add('ack')
            elif opt in ('all', 'none'):
                mask.update(self._TCP_FLAGS_TABLE)
                if opt == 'all':
                    value.update(self._TCP_FLAGS_TABLE)
            else:
                mask.add(opt)
                value.add(opt)
        if established and 'tcp' in protocols:
            mask.add('ack')
            value.add('ack')

        tcp_cond = self._TcpFlagsCondition(mask, value) if mask else ''
        udp_cond = ''
        if established and 'udp' in protocols and not self.term.destination_port:
            udp_cond = '(dst portrange 1024-65535)'
        if protocols == {'tcp', 'udp'}:
            return Term.JoinConditionals(
                [
                    Term.JoinConditionals(['(proto \\tcp)', tcp_cond], 'and'),
                    Term.JoinConditionals(['(proto \\udp)', udp_cond], 'and'),
                ],
                'or',
            )
        return tcp_cond or udp_cond

    def _TcpFlagsCondition(self, mask: set[str], value: set[str]) -> str:
        """Test the TCP flags in mask, requiring those in value to be set.

        libpcap's tcp[] only reads IPv4 packets, so IPv6 reads the flags at a
        fixed offset (byte 13 of a TCP header right after the 40-byte IPv6
        header), which doesn't match packets with extension headers.
        """
        names = lambda flags: '|'.join(v for k, v in self._TCP_FLAGS_TABLE.items() if k in flags)
        want = f'({names(value)})' if value else '0'
        v4 = f'(tcp[tcpflags] & ({names(mask)}) == {want})'
        v6 = f'(ip6[6] == 6 and ip6[53] & ({names(mask)}) == {want})'
        if self.af == 'inet':
            return v4
        if self.af == 'inet6':
            return v6
        return Term.JoinConditionals([v4, v6], 'or')

    def _GenerateIcmpType(self, icmp_types: list[int], icmp_code: list[int], af: str) -> str:
        field = 'icmp6[icmp6type]' if af == 'inet6' else 'icmp[icmptype]'
        code_field = 'icmp6[icmp6code]' if af == 'inet6' else 'icmp[icmpcode]'
        code_strings = [f' and {code_field} == {code}' for code in icmp_code] or ['']
        return Term.JoinConditionals(
            [f'{field} == {x}{y}' for y in code_strings for x in icmp_types], 'or'
        )


@dataclasses.dataclass
class _Filter:
    """One policy filter (header and its terms) for this target."""

    terms: list[Term]
    af: str  # 'inet', 'inet6' or 'mixed'
    direction: str  # 'in', 'out' or ''


class PcapFilter(aclgenerator.ACLGenerator):
    """Generates a pcap filter expression from a policy.

    pcap isn't a firewall grammar, so this renders an expression matching the
    packets the policy accepts, or with invert=True the ones it denies.
    """

    _PLATFORM = 'pcap'
    _DEFAULT_PROTOCOL = 'all'
    SUFFIX = '.pcap'
    _TERM = Term
    # A pcap filter has nothing to log to, so reject logging instead of only
    # warning about it at debug level.
    WARN_IF_UNSUPPORTED = aclgenerator.ACLGenerator.WARN_IF_UNSUPPORTED - {'logging'}

    _ADDRESS_FAMILIES = ('inet', 'inet6', 'mixed')
    _DIRECTIONS = ('in', 'out')

    # libpcap has no "false" literal, so this stands in for an expression that
    # matches no packets.
    _MATCH_NOTHING = '(len < 0)'

    # An inet or inet6 filter only matches its own family.
    _FAMILY_CONDITIONS = {'inet': 'ip', 'inet6': 'ip6'}

    # Directional filters only match traffic to or from this host. 'localhost'
    # is a placeholder the caller must replace with the local addresses.
    _DIRECTION_CONDITIONS = {'in': 'dst net localhost', 'out': 'src net localhost'}

    def __init__(self, *args, invert: bool = False, **kwargs) -> None:
        """Initialize a PcapFilter generator.

        Takes the standard ACLGenerator arguments.

        Args:
          *args: Arguments.
          invert: Match the packets the policy denies or rejects, instead of
            the ones it accepts.
          **kwargs: Keyword arguments.
        """
        self._invert = invert
        super().__init__(*args, **kwargs)

    def _BuildTokens(self) -> tuple[set[str], dict[str, set[str]]]:
        """Build supported tokens for platform.

        Returns:
          tuple containing both supported tokens and sub tokens
        """
        supported_tokens, supported_sub_tokens = super()._BuildTokens()

        supported_tokens |= {'icmp_code'}
        supported_tokens -= {'verbatim'}

        supported_sub_tokens.update(
            {
                'action': {'accept', 'deny', 'reject', 'next'},
                'option': {
                    'tcp-established',
                    'established',
                    'syn',
                    'ack',
                    'fin',
                    'rst',
                    'urg',
                    'psh',
                    'all',
                    'none',
                },
            }
        )

        return supported_tokens, supported_sub_tokens

    def _TranslatePolicy(self, pol: policy.Policy, exp_info: int) -> None:
        self.pcap_filters = []
        for header, terms in pol.filters:
            filter_options = header.FilterOptions(self._PLATFORM)[1:]
            for opt in filter_options:
                if opt not in self._ADDRESS_FAMILIES + self._DIRECTIONS:
                    raise UnsupportedTargetOptionError(
                        f'Unsupported option found in {self._PLATFORM} target definition: {opt}'
                    )
            afs = [opt for opt in filter_options if opt in self._ADDRESS_FAMILIES]
            directions = [opt for opt in filter_options if opt in self._DIRECTIONS]
            for found, allowed in ((afs, self._ADDRESS_FAMILIES), (directions, self._DIRECTIONS)):
                if len(found) > 1:
                    raise aclgenerator.UnsupportedFilterError(
                        f'May only specify one of {list(allowed)} in filter options: '
                        f'{filter_options}'
                    )
            af = afs[0] if afs else 'mixed'

            # add the terms, in policy order
            new_terms = []
            term_names = set()
            for term in terms:
                if term.name in term_names:
                    raise aclgenerator.DuplicateTermError(
                        f'You have a duplicate term: {term.name}'
                    )
                term_names.add(term.name)
                # next terms don't decide a packet's fate, so they're skipped
                if term.action[0] in ('accept', 'deny', 'reject'):
                    new_terms.append(self._TERM(term, af))

            self.pcap_filters.append(_Filter(new_terms, af, directions[0] if directions else ''))

    @staticmethod
    def _Or(conditions: list[str]) -> str:
        if len(conditions) == 1:
            return conditions[0]
        return Term.JoinConditionals(conditions, 'or')

    def _FirstMatch(self, terms: list[Term], actions: set[str]) -> str | None:
        """Build an expression matching packets whose first matching term has one of actions.

        Returns:
          None if no packet's first matching term has one of actions, the empty
          string (which libpcap treats as matching every packet) if every
          packet's does, otherwise the expression.
        """
        matched = []
        earlier = []  # conditions of earlier terms with other actions
        for term in terms:
            condition = term.Condition()
            if condition is None:
                # the term can't match any packet
                continue
            # an empty condition matches every packet
            if str(term.term.action[0]) in actions:
                if not condition:
                    if not earlier:
                        return ''
                    matched.append(f'not {self._Or(earlier)}')
                    break
                if earlier:
                    condition = Term.JoinConditionals([condition, self._Or(earlier)], 'and not')
                matched.append(condition)
            else:
                if not condition:
                    break
                earlier.append(condition)

        if not matched:
            return None
        return self._Or(matched)

    def __str__(self) -> str:
        """Render the policy as one pcap filter expression."""
        actions = {'deny', 'reject'} if self._invert else {'accept'}

        target = []
        for pcap_filter in self.pcap_filters:
            filter_str = self._FirstMatch(pcap_filter.terms, actions)
            if filter_str is None:
                continue
            scope = [
                cond
                for cond in (
                    self._FAMILY_CONDITIONS.get(pcap_filter.af),
                    self._DIRECTION_CONDITIONS.get(pcap_filter.direction),
                )
                if cond
            ]
            if scope:
                filter_str = Term.JoinConditionals([*scope, filter_str], 'and')
            elif not filter_str:
                # this filter matches every packet, so the whole expression does
                return '\n'
            target.append(filter_str)

        if not target:
            return self._MATCH_NOTHING + '\n'
        return '\nor\n'.join(target) + '\n'
