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

This generate a pcap packet filter expression that either:
  1) Matches (i.e., captures), the packets that match the ACCEPT clauses
     specified in a given policy, or
  2) Matches the packets that match opposite of that, i.e., the DENY or REJECT
     clauses.
Support tcp flags matching and icmptypes, including ipv6/icmpv6, but not much
else past the standard addres, port, and protocol conditions.

Note that this is still alpha and will likely require more testing prior to
having more confidence in it.

Stolen liberally from packetfilter.py.
"""

from absl import logging

from aerleon.lib import aclgenerator
from aerleon.lib.nacaddr import IPv4, IPv6
from aerleon.lib.policy import Policy, Term


class Error(aclgenerator.Error):
    """Base error class."""


class UnsupportedActionError(Error):
    """Raised when we see an unsupported action."""


class UnsupportedTargetOptionError(Error):
    """Raised when we see an unsupported option."""


class Term(aclgenerator.Term):
    """Generate pcap filter to match a policy term."""

    _PLATFORM = 'pcap'
    _ACTION_TABLE = {
        'accept': '',
        'deny': '',
        'reject': '',
        'next': '',
    }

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
        # bpf supports "\vrrp", but some winpcap version dont' recognize it,
        # so use the IANA protocol number for it:
        'vrrp': 'proto 112',
        'hopopt': 'ip6 protochain 0',
    }

    def __init__(
        self, term: Term, filter_name: str, af: str = 'inet', direction: str = ''
    ) -> None:
        """Setup a new term.

        Args:
          term: A policy.Term object to represent in packetfilter.
          filter_name: The name of the filter chan to attach the term to.
          af: Which address family ('inet' or 'inet6') to apply the term to.
          direction: Direction of the flow. Unused: PcapFilter applies the
            direction to the whole filter.

        Raises:
          aclgenerator.UnsupportedFilterError: Filter is not supported.
        """
        super().__init__(term)
        self.term = term  # term object
        self.filter = filter_name  # actual name of filter
        self.options = []
        self.default_action = 'deny'
        self.af = af
        self.direction = direction

    def __str__(self) -> str:
        """Render config output from this term object."""
        cond = self.Condition()
        if cond is None:
            return ''
        return cond + '\n'

    def Condition(self) -> str | None:
        """Build the pcap expression matching this term.

        Returns:
          None if the term can't match any packet (none of its addresses are in
          this address family, or its exclusions cover all of them), the empty
          string if it matches every packet, otherwise the expression.
        """
        conditions = []

        # if terms does not specify action, use filter default action
        if not self.term.action:
            self.term.action[0].value = self.default_action
        if str(self.term.action[0]) not in self._ACTION_TABLE:
            raise aclgenerator.UnsupportedFilterError(
                '%s %s %s %s'
                % ('\n', self.term.name, self.term.action[0], 'action not currently supported.')
            )

        # source address
        term_saddrs = self._CheckAddressAf(self.term.source_address)
        if not term_saddrs:
            if self.af != 'mixed':
                logging.warning(
                    self.NO_AF_LOG_ADDR.substitute(
                        term=self.term.name, direction='source', af=self.af
                    )
                )
            return None

        saddr = self._GenerateAddrStatement(term_saddrs, self.term.source_address_exclude, 'src')
        if saddr is None:
            return None
        conditions.append(saddr)

        # destination address
        term_daddrs = self._CheckAddressAf(self.term.destination_address)
        if not term_daddrs:
            if self.af != 'mixed':
                logging.warning(
                    self.NO_AF_LOG_ADDR.substitute(
                        term=self.term.name, direction='destination', af=self.af
                    )
                )
            return None

        daddr = self._GenerateAddrStatement(
            term_daddrs, self.term.destination_address_exclude, 'dst'
        )
        if daddr is None:
            return None
        conditions.append(daddr)

        # protocol
        if self.term.protocol_except:
            raise aclgenerator.UnsupportedFilterError(
                '%s %s %s'
                % ('\n', self.term.name, 'protocol_except logic not currently supported.')
            )
        conditions.append(self._GenerateProtoStatement(self.term.protocol))

        conditions.append(self._GeneratePortStatement(self.term.source_port, 'src'))
        conditions.append(self._GeneratePortStatement(self.term.destination_port, 'dst'))

        # icmp-type
        if self.term.icmp_type:
            if self.term.protocol == ['icmp']:
                af = 'inet'
            elif self.term.protocol == ['icmpv6']:
                af = 'inet6'
            else:
                raise aclgenerator.UnsupportedFilterError(
                    '%s %s %s'
                    % ('\n', self.term.name, 'icmp protocol is not defined or not supported.')
                )
            icmp_types = self.NormalizeIcmpTypes(self.term.icmp_type, self.term.protocol, af)
            conditions.append(self._GenerateIcmpType(icmp_types, self.term.icmp_code, af))

        # tcp options
        conditions.append(self._GenerateTcpOptions(self.term.option))

        # The filter's direction (in/out) is applied by PcapFilter to the whole
        # filter, not to each term: a term with no conditions would otherwise
        # lose it.
        return Term.JoinConditionals(conditions, 'and')

    def _CheckAddressAf(self, addrs: list[IPv4 | IPv6]) -> list[str | IPv4 | IPv6]:
        """Verify that the requested address-family matches the address's family."""
        if not addrs:
            return ['any']
        if self.af == 'mixed':
            return addrs
        af_addrs = []
        af = self.NormalizeAddressFamily(self.af)
        for addr in addrs:
            if addr.version == af:
                af_addrs.append(addr)
        return af_addrs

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

    def _GenerateAddrStatement(
        self,
        addrs: list[str | IPv6 | IPv4],
        exclude_addrs: list[IPv6 | IPv4],
        direction: str,
    ) -> str | None:
        """Build the address expression for one direction.

        Returns:
          None if the exclusions cover every address, so no packet can match,
          the empty string if every address matches, otherwise the expression.
        """
        if exclude_addrs and self._ExcludesEveryAddress(addrs, exclude_addrs):
            return None

        addrlist = []
        for d in addrs:
            if d != 'any':
                addrlist.append(f'{direction} net {d}')

        if not exclude_addrs:
            return Term.JoinConditionals(addrlist, 'or')

        excludes = Term.JoinConditionals([f'{direction} net {d}' for d in exclude_addrs], 'or')
        if not addrlist:
            return f'not {excludes}'
        return Term.JoinConditionals([Term.JoinConditionals(addrlist, 'or'), excludes], 'and not')

    def _ExcludesEveryAddress(
        self, addrs: list[str | IPv6 | IPv4], exclude_addrs: list[IPv6 | IPv4]
    ) -> bool:
        """Return True if every address in addrs is inside one of exclude_addrs."""
        if addrs == ['any']:
            # no addresses were given, so the term covers the filter's whole families
            addrs = {
                'inet': [IPv4('0.0.0.0/0')],
                'inet6': [IPv6('::/0')],
            }.get(self.af, [IPv4('0.0.0.0/0'), IPv6('::/0')])
        return all(
            any(addr.version == ex.version and addr.subnet_of(ex) for ex in exclude_addrs)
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


class PcapFilter(aclgenerator.ACLGenerator):
    """Generates filters and terms from provided policy object.

    Note that since pcap isn't actually a firewall grammar, this generates a
    filter that only matches matches that which would be accepted by the
    specified policy.
    """

    _PLATFORM = 'pcap'
    _DEFAULT_PROTOCOL = 'all'
    SUFFIX = '.pcap'
    _TERM = Term
    # A pcap filter has nothing to log to, so reject logging instead of only
    # warning about it at debug level.
    WARN_IF_UNSUPPORTED = aclgenerator.ACLGenerator.WARN_IF_UNSUPPORTED - {'logging'}

    def __init__(self, *args, **kwargs) -> None:
        """Initialize a PcapFilter generator.

        Takes standard ACLGenerator arguments, as well as an 'invert' kwarg.  If
        this argument is true, the pcap filter will be reversed, such that it
        matches all those packets that would be denied by the specified policy.

        Args:
          *args: Arguments.
          **kwargs: Keyword arguments.

        """
        self._invert = False
        if 'invert' in kwargs:
            self._invert = kwargs['invert']
            del kwargs['invert']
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

    def _TranslatePolicy(self, pol: Policy, exp_info: int) -> None:
        self.pcap_policies = []
        good_afs = ['inet', 'inet6', 'mixed']
        good_options = ['in', 'out']

        for header, terms in pol.filters:
            filter_type = None
            direction = ''
            filter_options = header.FilterOptions(self._PLATFORM)[1:]
            filter_name = header.FilterName(self._PLATFORM)

            # ensure all options after the filter name are expected
            for opt in filter_options:
                if opt not in good_afs + good_options:
                    raise UnsupportedTargetOptionError(
                        '%s %s %s %s'
                        % (
                            '\nUnsupported option found in',
                            self._PLATFORM,
                            'target definition:',
                            opt,
                        )
                    )

            if 'in' in filter_options and 'out' in filter_options:
                raise aclgenerator.UnsupportedFilterError(
                    f'May only specify one of in or out in filter options: {filter_options}'
                )
            if 'in' in filter_options:
                direction = 'in'
            elif 'out' in filter_options:
                direction = 'out'

            # Check for matching af
            for address_family in good_afs:
                if address_family in filter_options:
                    # should not specify more than one AF in options
                    if filter_type is not None:
                        raise aclgenerator.UnsupportedFilterError(
                            '%s %s %s %s'
                            % (
                                '\nMay only specify one of',
                                good_afs,
                                'in filter options:',
                                filter_options,
                            )
                        )
                    filter_type = address_family
            if filter_type is None:
                filter_type = 'mixed'

            # add the terms, in policy order
            new_terms = []
            term_names = set()
            for term in terms:
                if term.name in term_names:
                    raise aclgenerator.DuplicateTermError(
                        f'You have a duplicate term: {term.name}'
                    )
                term_names.add(term.name)

                if not term:
                    continue

                if term.action[0] in ('accept', 'deny', 'reject'):
                    new_terms.append(self._TERM(term, filter_name, filter_type, direction))

            self.pcap_policies.append((header, filter_name, filter_type, new_terms, direction))

    # libpcap has no "false" literal, so this stands in for an expression that
    # matches no packets.
    _MATCH_NOTHING = '(len < 0)'

    _DIRECTION_CONDITIONS = {'in': 'dst net localhost', 'out': 'src net localhost'}

    _FAMILY_CONDITIONS = {'inet': 'ip', 'inet6': 'ip6'}

    @staticmethod
    def _Or(conditions: list[str]) -> str:
        if len(conditions) == 1:
            return conditions[0]
        return Term.JoinConditionals(conditions, 'or')

    def _FirstMatch(self, terms: list[Term], actions: set[str]) -> str:
        """Build an expression matching packets whose first matching term has one of actions.

        Returns the empty string, which libpcap treats as matching every packet,
        if every packet's first matching term has one of actions.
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
            return self._MATCH_NOTHING
        return self._Or(matched)

    def __str__(self) -> str:
        """Render the output of the PF policy into config."""
        if self._invert:
            actions = {'deny', 'reject'}
        else:
            actions = {'accept'}

        target = []
        for (
            unused_header,
            unused_filter_name,
            filter_type,
            terms,
            direction,
        ) in self.pcap_policies:
            filter_str = self._FirstMatch(terms, actions)
            if filter_str == self._MATCH_NOTHING:
                continue
            # An inet or inet6 filter only matches its own family. Directional
            # filters only match traffic to or from this host: 'localhost' is a
            # placeholder the caller must replace with the local addresses.
            scope = [
                cond
                for cond in (
                    self._FAMILY_CONDITIONS.get(filter_type),
                    self._DIRECTION_CONDITIONS.get(direction),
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
