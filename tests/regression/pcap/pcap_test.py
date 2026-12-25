# Copyright 2016 Google Inc. All Rights Reserved.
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
"""Unittest for pcap rendering module."""

import datetime
import pathlib
import tempfile
from unittest import mock

from absl.testing import absltest

from aerleon import aclgen
from aerleon.lib import aclgenerator, naming, pcap, policy
from tests.regression_utils import capture

GOOD_HEADER = """
header {
  comment:: "this is a test acl"
  target:: pcap test-filter
}
"""

GOOD_HEADER_INET = """
header {
  target:: pcap test-filter inet
}
"""

GOOD_HEADER_INET6 = """
header {
  target:: pcap test-filter inet6
}
"""

GOOD_HEADER_IN = """
header {
  comment:: "this is a test acl"
  target:: pcap test-filter in
}
"""

GOOD_HEADER_OUT = """
header {
  comment:: "this is a test acl"
  target:: pcap test-filter out
}
"""

GOOD_TERM_ICMP = """
term good-term-icmp {
  protocol:: icmp
  action:: accept
}
"""

GOOD_TERM_ICMP_TYPES = """
term good-term-icmp-types {
  protocol:: icmp
  icmp-type:: echo-reply unreachable time-exceeded
  action:: deny
}
"""

GOOD_TERM_ICMPV6 = """
term good-term-icmpv6 {
  protocol:: icmpv6
  action:: accept
}
"""

BAD_TERM_ICMP = """
term test-icmp {
  icmp-type:: echo-request echo-reply
  action:: accept
}
"""

GOOD_TERM_TCP = """
term good-term-tcp {
  comment:: "Test term 1"
  destination-address:: PROD_NETWRK
  destination-port:: SMTP
  protocol:: tcp
  action:: accept
}
"""

GOOD_WARNING_TERM = """
term good-warning-term {
  comment:: "Test term 1"
  destination-address:: PROD_NETWRK
  destination-port:: SMTP
  protocol:: tcp
  policer:: batman
  action:: accept
}
"""

GOOD_TERM_LOG = """
term good-term-log {
  protocol:: tcp
  logging:: true
  action:: accept
}
"""
GOOD_TERM_PROTO_TCP = """
term good-term-proto-tcp {
  protocol:: tcp
  action:: accept
}
"""
GOOD_ICMP_CODE = """
term good_term {
  protocol:: icmp
  icmp-type:: unreachable
  icmp-code:: 3 4
  action:: accept
}
"""
EXPIRED_TERM = """
term expired_test {
  expiration:: 2000-1-1
  action:: deny
}
"""

EXPIRING_TERM = """
term is_expiring {
  expiration:: %s
  action:: accept
}
"""

MULTIPLE_PROTOCOLS_TERM = """
term multi-proto {
  protocol:: tcp udp icmp
  action:: accept
}
"""

NEXT_TERM = """
term next {
  action:: next
}
"""

NEXT_LOG_TERM = """
term next-log {
  logging:: true
  action:: next
}
"""

ESTABLISHED_TERM = """
term accept-established {
  protocol:: tcp
  option:: tcp-established
  action:: accept
}
"""

VRRP_TERM = """
term vrrp-term {
  protocol:: vrrp
  action:: accept
}
"""

UNICAST_TERM = """
term unicast-term {
  destination-address:: ANY
  protocol:: tcp
  action:: accept
}
"""

ACCEPT_HTTP_TERM = """
term accept-http {
  protocol:: tcp
  destination-port:: HTTP
  action:: accept
}
"""

ACCEPT_MGMT_SMTP_TERM = """
term accept-mgmt-smtp {
  source-address:: MGMT
  protocol:: tcp
  destination-port:: SMTP
  action:: accept
}
"""

ACCEPT_SMTP_TERM = """
term accept-smtp {
  protocol:: tcp
  destination-port:: SMTP
  action:: accept
}
"""

DENY_PROD_TCP_TERM = """
term deny-prod-tcp {
  source-address:: PROD_NETWRK
  protocol:: tcp
  action:: deny
}
"""

DEFAULT_DENY_TERM = """
term default-deny {
  action:: deny
}
"""

DENY_SMTP_TERM = """
term deny-smtp {
  protocol:: tcp
  destination-port:: SMTP
  action:: deny
}
"""

ACCEPT_ALL_TERM = """
term allow-all {
  action:: accept
}
"""

SOURCE_EXCLUDE_TERM = """
term accept-prod-except-mgmt {
  source-address:: PROD_NETWRK
  source-exclude:: MGMT
  action:: accept
}
"""

SYN_OPTION_TERM = """
term accept-syn {
  protocol:: tcp
  option:: syn
  action:: accept
}
"""

SOURCE_EXCLUDE_ONLY_TERM = """
term accept-except-mgmt {
  source-exclude:: MGMT
  action:: accept
}
"""

SOURCE_EXCLUDE_ALL_IPV6_TERM = """
term accept-prod-except-ipv6 {
  source-address:: PROD_NETWRK PROD_V6
  source-exclude:: ANY
  action:: accept
}
"""

ACCEPT_PROD_V6_TERM = """
term accept-prod-v6 {
  source-address:: PROD_V6
  action:: accept
}
"""

ACCEPT_TO_PROD_V6_TERM = """
term accept-to-prod-v6 {
  destination-address:: PROD_V6
  action:: accept
}
"""

DESTINATION_EXCLUDE_ALL_IPV6_TERM = """
term accept-to-prod-except-ipv6 {
  destination-address:: PROD_V6
  destination-exclude:: ANY
  action:: accept
}
"""

ESTABLISHED_OPTION_TERM = """
term accept-established {
  protocol:: tcp
  option:: established
  action:: accept
}
"""

DUPLICATE_TERMS = """
term dup {
  protocol:: tcp
  action:: accept
}
term dup {
  protocol:: udp
  action:: accept
}
"""

GOOD_TERM_HBH = """
term good-term-hbh {
  protocol:: hopopt
  action:: accept
}
"""


def _Term(name, *lines):
    body = ''.join(f'  {line}\n' for line in lines)
    return f'\nterm {name} {{\n{body}  action:: accept\n}}\n'


GOOD_HEADER_INET_IN_OUT = """
header {
  target:: pcap test-filter inet in out
}
"""

ICMPV6_ECHO_TERM = _Term('icmpv6-echo', 'protocol:: icmpv6', 'icmp-type:: echo-request')
ICMPV6_UNREACHABLE_CODE_TERM = _Term(
    'icmpv6-unreachable',
    'protocol:: icmpv6',
    'icmp-type:: destination-unreachable',
    'icmp-code:: 4',
)
TCP_NONE_TERM = _Term('tcp-none', 'protocol:: tcp', 'option:: none')
TCP_ALL_TERM = _Term('tcp-all', 'protocol:: tcp', 'option:: all')
SYN_NO_PROTOCOL_TERM = _Term('syn-any', 'option:: syn')
SYN_UDP_TERM = _Term('syn-udp', 'protocol:: udp', 'option:: syn')
TCP_ESTABLISHED_UDP_TERM = _Term('tcp-est-udp', 'protocol:: udp', 'option:: tcp-established')
ESTABLISHED_UDP_TERM = _Term('est-udp', 'protocol:: udp', 'option:: established')
ESTABLISHED_TCP_UDP_TERM = _Term('est-tcp-udp', 'protocol:: tcp udp', 'option:: established')
ESTABLISHED_ICMP_TERM = _Term('est-icmp', 'protocol:: icmp', 'option:: established')
ESTABLISHED_NO_PROTOCOL_TERM = _Term('est-any', 'option:: established')
SOURCE_V4_AND_ALL_V6_TERM = _Term('v4-and-all-v6', 'source-address:: PROD_NETWRK ANY')

GRE_TERM = _Term('gre', 'protocol:: gre')
PROTOCOL_NUMBER_TERM = _Term('proto-50', 'protocol:: 50')

SOURCE_V4_EXCEPT_ALL_V6_TERM = _Term(
    'v4-except-v6', 'source-address:: PROD_NETWRK', 'source-exclude:: ANY'
)

GOOD_HEADER_BAD_OPTION = """
header {
  target:: pcap test-filter inet sideways
}
"""

PROTOCOL_EXCEPT_TERM = _Term('not-tcp', 'protocol-except:: tcp')
ICMP_TYPE_TCP_TERM = _Term('icmp-type-tcp', 'protocol:: tcp', 'icmp-type:: echo-request')

HIGH_PORTS_TERM = _Term('high-ports', 'protocol:: tcp', 'destination-port:: HIGH_PORTS')

SUPPORTED_TOKENS = {
    'action',
    'comment',
    'destination_address',
    'destination_address_exclude',
    'destination_port',
    'expiration',
    'icmp_code',
    'icmp_type',
    'stateless_reply',
    'name',
    'option',
    'platform',
    'platform_exclude',
    'protocol',
    'source_address',
    'source_address_exclude',
    'source_port',
    'translated',
}

SUPPORTED_SUB_TOKENS = {
    'action': {'accept', 'deny', 'reject', 'next'},
    'icmp_type': {
        'alternate-address',
        'certification-path-advertisement',
        'certification-path-solicitation',
        'conversion-error',
        'destination-unreachable',
        'echo-reply',
        'echo-request',
        'mobile-redirect',
        'home-agent-address-discovery-reply',
        'home-agent-address-discovery-request',
        'icmp-node-information-query',
        'icmp-node-information-response',
        'information-request',
        'inverse-neighbor-discovery-advertisement',
        'inverse-neighbor-discovery-solicitation',
        'mask-reply',
        'mask-request',
        'information-reply',
        'mobile-prefix-advertisement',
        'mobile-prefix-solicitation',
        'multicast-listener-done',
        'multicast-listener-query',
        'multicast-listener-report',
        'multicast-router-advertisement',
        'multicast-router-solicitation',
        'multicast-router-termination',
        'neighbor-advertisement',
        'neighbor-solicit',
        'packet-too-big',
        'parameter-problem',
        'redirect',
        'redirect-message',
        'router-advertisement',
        'router-renumbering',
        'router-solicit',
        'router-solicitation',
        'source-quench',
        'time-exceeded',
        'timestamp-reply',
        'timestamp-request',
        'unreachable',
        'version-2-multicast-listener-report',
    },
    'option': {
        'syn',
        'ack',
        'fin',
        'rst',
        'urg',
        'psh',
        'all',
        'none',
        'established',
        'tcp-established',
    },
}

# Print a info message when a term is set to expire in that many weeks.
# This is normally passed from command line.
EXP_INFO = 2


class PcapFilter(absltest.TestCase):
    def setUp(self):
        super().setUp()
        self.naming = naming.Naming()
        self.naming._ParseLine('PROD_NETWRK = 10.0.0.0/8', 'networks')
        self.naming._ParseLine('PROD_V6 = 2001:db8::/32', 'networks')
        self.naming._ParseLine('ANY = ::/0', 'networks')
        self.naming._ParseLine('SMTP = 25/tcp', 'services')
        self.naming._ParseLine('MGMT = 10.1.0.0/24', 'networks')
        self.naming._ParseLine('HTTP = 80/tcp', 'services')
        self.naming._ParseLine('HIGH_PORTS = 1024-65535/tcp', 'services')

    @capture.stdout
    def testTcp(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_TERM_TCP, self.naming), EXP_INFO
        )
        result = str(acl)
        self.assertIn(
            '(dst net 10.0.0.0/8) and (proto \\tcp) and (dst port 25)',
            result,
            'did not find actual term for good-term-tcp',
        )

        print(result)

    @capture.stdout
    def testIcmp(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_TERM_ICMP, self.naming), EXP_INFO
        )
        result = str(acl)
        self.assertIn('proto \\icmp', result, 'did not find actual term for good-term-icmp')
        print(result)

    @capture.stdout
    def testIcmpCode(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_ICMP_CODE, self.naming), EXP_INFO
        )
        result = str(acl)
        self.assertIn('and icmp[icmpcode] == 3', result, result)
        self.assertIn('and icmp[icmpcode] == 4', result, result)
        print(result)

    @capture.stdout
    def testIcmpTypes(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_TERM_ICMP_TYPES, self.naming),
            EXP_INFO,
            invert=True,
        )
        result = str(acl)
        self.assertIn(
            '(proto \\icmp) and (icmp[icmptype] == 0 or icmp[icmptype] == 3'
            ' or icmp[icmptype] == 11)',
            result,
            'did not find actual term for good-term-icmp-types',
        )
        print(result)

    @capture.stdout
    def testIcmpv6(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_TERM_ICMPV6, self.naming), EXP_INFO
        )
        result = str(acl)
        self.assertIn('icmp6', result, 'did not find actual term for good-term-icmpv6')
        print(result)

    def testBadIcmp(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + BAD_TERM_ICMP, self.naming), EXP_INFO
        )
        self.assertRaises(aclgenerator.UnsupportedFilterError, str, acl)

    @mock.patch.object(pcap.logging, 'warning')
    def testExpiredTerm(self, mock_warn):
        pcap.PcapFilter(policy.ParsePolicy(GOOD_HEADER + EXPIRED_TERM, self.naming), EXP_INFO)

        mock_warn.assert_called_once_with(
            'WARNING: Term %s in policy %s is expired and ' 'will not be rendered.',
            'expired_test',
            'test-filter',
        )

    @mock.patch.object(pcap.logging, 'info')
    def testExpiringTerm(self, mock_info):
        exp_date = datetime.date.today() + datetime.timedelta(weeks=EXP_INFO)
        pcap.PcapFilter(
            policy.ParsePolicy(
                GOOD_HEADER + EXPIRING_TERM % exp_date.strftime('%Y-%m-%d'), self.naming
            ),
            EXP_INFO,
        )

        mock_info.assert_called_once_with(
            'INFO: Term %s in policy %s expires in ' 'less than two weeks.',
            'is_expiring',
            'test-filter',
        )

    @capture.stdout
    def testMultiprotocol(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + MULTIPLE_PROTOCOLS_TERM, self.naming), EXP_INFO
        )
        result = str(acl)
        self.assertIn(
            '(proto \\tcp or proto \\udp or proto \\icmp)',
            result,
            'did not find actual term for multi-proto',
        )
        print(result)

    def testNextTerm(self):
        acl = pcap.PcapFilter(policy.ParsePolicy(GOOD_HEADER + NEXT_TERM, self.naming), EXP_INFO)
        result = str(acl)
        self.assertIn('', result, 'did not find actual term for good-term-icmpv6')

    @capture.stdout
    def testTcpOptions(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + ESTABLISHED_TERM, self.naming), EXP_INFO
        )
        result = str(acl)
        self.assertIn(
            '(tcp[tcpflags] & (tcp-ack) == (tcp-ack)',
            result,
            'did not find actual term for established',
        )
        print(result)

    @capture.stdout
    def testVrrpTerm(self):
        acl = pcap.PcapFilter(policy.ParsePolicy(GOOD_HEADER + VRRP_TERM, self.naming), EXP_INFO)
        result = str(acl)
        self.assertIn('(proto 112)', result, 'did not find actual term for vrrp')
        print(result)

    @capture.stdout
    def testMultiHeader(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(
                GOOD_HEADER + GOOD_TERM_PROTO_TCP + GOOD_HEADER + GOOD_TERM_ICMP, self.naming
            ),
            EXP_INFO,
        )
        result = str(acl)
        self.assertIn(
            '((proto \\tcp))\nor\n((proto \\icmp))',
            result,
            'did not find actual terms for multi-header',
        )
        print(result)

    @capture.stdout
    def testDirectional(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(
                GOOD_HEADER_IN + GOOD_TERM_PROTO_TCP + GOOD_HEADER_OUT + GOOD_TERM_ICMP,
                self.naming,
            ),
            EXP_INFO,
        )
        result = str(acl)
        self.assertIn(
            '(dst net localhost and ((proto \\tcp)))\nor\n'
            '(src net localhost and ((proto \\icmp)))',
            result,
            'did not find actual terms for directional',
        )
        print(result)

    @capture.stdout
    def testUnicastIPv6(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER_IN + UNICAST_TERM, self.naming), EXP_INFO
        )
        result = str(acl)
        self.assertIn(
            '(dst net localhost and ((dst net ::/0) and (proto \\tcp)))',
            result,
            'did not find actual terms for unicast-term',
        )
        print(result)

    @capture.stdout
    def testHbh(self):
        acl = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_TERM_HBH, self.naming), EXP_INFO
        )
        result = str(acl)

        self.assertIn('(ip6 protochain 0)', result, 'did not find actual terms for unicast-term')
        print(result)

    def _Render(self, policy_text, invert=False):
        pol = policy.ParsePolicy(policy_text, self.naming)
        return str(pcap.PcapFilter(pol, EXP_INFO, invert=invert))

    def testAcceptTermsMatchAny(self):
        self.assertEqual(
            self._Render(GOOD_HEADER + ACCEPT_SMTP_TERM + ACCEPT_HTTP_TERM),
            '(((proto \\tcp) and (dst port 25)) or ((proto \\tcp) and (dst port 80)))\n',
        )

    def testFirstMatchingTermWins(self):
        policy_text = GOOD_HEADER + ACCEPT_MGMT_SMTP_TERM + DENY_PROD_TCP_TERM
        self.assertEqual(
            self._Render(policy_text),
            '((src net 10.1.0.0/24) and (proto \\tcp) and (dst port 25))\n',
        )
        self.assertEqual(
            self._Render(policy_text, invert=True),
            '(((src net 10.0.0.0/8) and (proto \\tcp)) and not '
            '((src net 10.1.0.0/24) and (proto \\tcp) and (dst port 25)))\n',
        )

    def testDenyFileExcludesAcceptedTraffic(self):
        policy_text = GOOD_HEADER + ACCEPT_SMTP_TERM + DEFAULT_DENY_TERM
        self.assertEqual(self._Render(policy_text), '((proto \\tcp) and (dst port 25))\n')
        self.assertEqual(
            self._Render(policy_text, invert=True), 'not ((proto \\tcp) and (dst port 25))\n'
        )

    def testFilterWithoutMatchesOmitted(self):
        self.assertEqual(
            self._Render(
                GOOD_HEADER + ACCEPT_SMTP_TERM + DEFAULT_DENY_TERM + GOOD_HEADER + GOOD_TERM_ICMP,
                invert=True,
            ),
            'not ((proto \\tcp) and (dst port 25))\n',
        )

    def testNoMatchesRendersMatchNothing(self):
        self.assertEqual(self._Render(GOOD_HEADER + GOOD_TERM_ICMP, invert=True), '(len < 0)\n')

    def testSourceAddress(self):
        self.assertIn('(src net 10.1.0.0/24)', self._Render(GOOD_HEADER + ACCEPT_MGMT_SMTP_TERM))

    def testSourceAddressExclude(self):
        self.assertEqual(
            self._Render(GOOD_HEADER + SOURCE_EXCLUDE_TERM),
            '(((src net 10.0.0.0/8) and not (src net 10.1.0.0/24)))\n',
        )

    def testLoggingRejected(self):
        with self.assertRaises(aclgenerator.UnsupportedFilterError):
            self._Render(GOOD_HEADER + GOOD_TERM_LOG)

    def testDuplicateTermNames(self):
        with self.assertRaises(aclgenerator.DuplicateTermError):
            self._Render(GOOD_HEADER + DUPLICATE_TERMS)

    def testEstablishedOption(self):
        self.assertIn(
            '(tcp[tcpflags] & (tcp-ack) == (tcp-ack))',
            self._Render(GOOD_HEADER + ESTABLISHED_OPTION_TERM),
        )

    def testTcpFlagOption(self):
        self.assertIn(
            '(tcp[tcpflags] & (tcp-syn) == (tcp-syn))',
            self._Render(GOOD_HEADER + SYN_OPTION_TERM),
        )

    def testTermOutsideAddressFamilyIgnored(self):
        # deny-prod-tcp has only IPv4 sources, so it is dropped from the inet6
        # filter and does not shadow the accept term after it.
        self.assertEqual(
            self._Render(GOOD_HEADER_INET6 + DENY_PROD_TCP_TERM + ACCEPT_SMTP_TERM),
            '(ip6 and ((proto \\tcp) and (dst port 25)))\n',
        )

    def testMatchEverythingTermMatchesAllPackets(self):
        self.assertEqual(self._Render(GOOD_HEADER + DEFAULT_DENY_TERM, invert=True), '\n')

    def testSourceExcludeWithoutAddress(self):
        self.assertEqual(
            self._Render(GOOD_HEADER + SOURCE_EXCLUDE_ONLY_TERM),
            '(not (src net 10.1.0.0/24))\n',
        )

    def testExcludeCoveringEveryAddressMatchesNothing(self):
        self.assertEqual(
            self._Render(GOOD_HEADER_INET6 + SOURCE_EXCLUDE_ALL_IPV6_TERM), '(len < 0)\n'
        )

    def testExcludeCoveringOneFamilyKeepsTheOther(self):
        self.assertEqual(
            self._Render(GOOD_HEADER + SOURCE_EXCLUDE_ALL_IPV6_TERM),
            '(((src net 10.0.0.0/8 or src net 2001:db8::/32) and not (src net ::/0)))\n',
        )

    def testTermCondition(self):
        pol = policy.ParsePolicy(
            GOOD_HEADER_INET + ACCEPT_PROD_V6_TERM + DEFAULT_DENY_TERM + ACCEPT_SMTP_TERM,
            self.naming,
        )
        _, terms = pol.filters[0]
        conditions = [pcap.Term(term, 'inet').Condition() for term in terms]
        # can't match in this family, matches everything, matches some packets
        self.assertEqual(conditions, [None, '', '((proto \\tcp) and (dst port 25))'])

    def testDestinationTermCondition(self):
        pol = policy.ParsePolicy(
            GOOD_HEADER_INET
            + ACCEPT_TO_PROD_V6_TERM
            + GOOD_HEADER_INET6
            + DESTINATION_EXCLUDE_ALL_IPV6_TERM,
            self.naming,
        )
        (_, inet_terms), (_, inet6_terms) = pol.filters
        # no destination in this family; exclusion covers every destination
        self.assertIsNone(pcap.Term(inet_terms[0], 'inet').Condition())
        self.assertIsNone(pcap.Term(inet6_terms[0], 'inet6').Condition())

    def testTermStr(self):
        pol = policy.ParsePolicy(
            GOOD_HEADER_INET + ACCEPT_PROD_V6_TERM + ACCEPT_SMTP_TERM, self.naming
        )
        _, terms = pol.filters[0]
        rendered = [str(pcap.Term(term, 'inet')) for term in terms]
        # a term that can't match renders nothing
        self.assertEqual(rendered, ['', '((proto \\tcp) and (dst port 25))\n'])

    # A: ICMPv6 types and codes were dropped, so the term matched all ICMPv6.
    def testIcmpv6Types(self):
        result = self._Render(GOOD_HEADER_INET6 + ICMPV6_ECHO_TERM)
        self.assertIn('(icmp6[icmp6type] == 128)', result)
        self.assertNotIn('icmp[icmptype]', result)

    def testIcmpv6Code(self):
        self.assertIn(
            'icmp6[icmp6type] == 1 and icmp6[icmp6code] == 4',
            self._Render(GOOD_HEADER_INET6 + ICMPV6_UNREACHABLE_CODE_TERM),
        )

    # B: "none" was rendered with a zero mask, so it matched every TCP packet.
    def testTcpFlagsNone(self):
        self.assertIn(
            'tcp[tcpflags] & (tcp-syn|tcp-ack|tcp-fin|tcp-rst|tcp-urg|tcp-push) == 0)',
            self._Render(GOOD_HEADER_INET + TCP_NONE_TERM),
        )

    def testTcpFlagsAll(self):
        flags = 'tcp-syn|tcp-ack|tcp-fin|tcp-rst|tcp-urg|tcp-push'
        self.assertIn(
            f'tcp[tcpflags] & ({flags}) == ({flags}))',
            self._Render(GOOD_HEADER_INET + TCP_ALL_TERM),
        )

    # C: TCP options were dropped unless the protocol was tcp.
    def testTcpFlagWithoutProtocol(self):
        self.assertIn(
            'tcp[tcpflags] & (tcp-syn) == (tcp-syn)',
            self._Render(GOOD_HEADER_INET + SYN_NO_PROTOCOL_TERM),
        )

    def testTcpOptionsRejectedForOtherProtocols(self):
        for term in (
            SYN_UDP_TERM,
            TCP_ESTABLISHED_UDP_TERM,
            ESTABLISHED_ICMP_TERM,
            ESTABLISHED_NO_PROTOCOL_TERM,
        ):
            with self.subTest(term=term), self.assertRaises(aclgenerator.UnsupportedFilterError):
                self._Render(GOOD_HEADER_INET + term)

    def testEstablishedUdpMatchesHighPorts(self):
        self.assertIn(
            '(dst portrange 1024-65535)', self._Render(GOOD_HEADER_INET + ESTABLISHED_UDP_TERM)
        )

    def testEstablishedTcpAndUdp(self):
        self.assertIn(
            '(((proto \\tcp) and (tcp[tcpflags] & (tcp-ack) == (tcp-ack)))'
            ' or ((proto \\udp) and (dst portrange 1024-65535)))',
            self._Render(GOOD_HEADER_INET + ESTABLISHED_TCP_UDP_TERM),
        )

    # D: ::/0 was dropped from address lists, so a mixed filter lost all IPv6.
    def testAllIpv6AddressKept(self):
        self.assertIn(
            '(src net 10.0.0.0/8 or src net ::/0)',
            self._Render(GOOD_HEADER + SOURCE_V4_AND_ALL_V6_TERM),
        )

    # E: "in" and "out" were both accepted, and "in" silently won.
    def testInAndOutRejected(self):
        with self.assertRaises(aclgenerator.UnsupportedFilterError):
            self._Render(GOOD_HEADER_INET_IN_OUT + GOOD_TERM_PROTO_TCP)

    # F: libpcap's tcp[] only reads IPv4, so TCP flags never matched IPv6.
    def testTcpFlagsIpv6(self):
        result = self._Render(GOOD_HEADER_INET6 + SYN_OPTION_TERM)
        self.assertIn('(ip6[6] == 6 and ip6[53] & (tcp-syn) == (tcp-syn))', result)
        self.assertNotIn('tcp[tcpflags]', result)

    def testTcpFlagsMixed(self):
        self.assertIn(
            '((tcp[tcpflags] & (tcp-syn) == (tcp-syn))'
            ' or (ip6[6] == 6 and ip6[53] & (tcp-syn) == (tcp-syn)))',
            self._Render(GOOD_HEADER + SYN_OPTION_TERM),
        )

    # G: inet/inet6 only filtered addresses, so address-less terms matched both families.
    def testAddressFamilyEnforced(self):
        self.assertEqual(
            self._Render(GOOD_HEADER_INET6 + GOOD_TERM_PROTO_TCP), '(ip6 and ((proto \\tcp)))\n'
        )
        self.assertEqual(
            self._Render(GOOD_HEADER_INET + GOOD_TERM_PROTO_TCP), '(ip and ((proto \\tcp)))\n'
        )

    def testAddressFamilyMatchEverything(self):
        self.assertEqual(
            self._Render(GOOD_HEADER_INET6 + DEFAULT_DENY_TERM, invert=True), '(ip6)\n'
        )

    # H: protocols missing from the pcap table raised KeyError.
    def testProtocolOutsideTable(self):
        self.assertEqual(self._Render(GOOD_HEADER + GRE_TERM), '((proto 47))\n')
        self.assertEqual(self._Render(GOOD_HEADER + PROTOCOL_NUMBER_TERM), '((proto 50))\n')

    def testExclusionOutsideAddressFamilyIgnored(self):
        self.assertEqual(
            self._Render(GOOD_HEADER_INET + SOURCE_V4_EXCEPT_ALL_V6_TERM),
            '(ip and ((src net 10.0.0.0/8)))\n',
        )

    def testUnsupportedTargetOption(self):
        with self.assertRaises(pcap.UnsupportedTargetOptionError):
            self._Render(GOOD_HEADER_BAD_OPTION + GOOD_TERM_PROTO_TCP)

    def testUnsupportedTermTokensRejected(self):
        for term in (PROTOCOL_EXCEPT_TERM, ICMP_TYPE_TCP_TERM):
            with self.subTest(term=term), self.assertRaises(aclgenerator.UnsupportedFilterError):
                self._Render(GOOD_HEADER_INET + term)

    def testPortRange(self):
        self.assertEqual(
            self._Render(GOOD_HEADER + HIGH_PORTS_TERM),
            '((proto \\tcp) and (dst portrange 1024-65535))\n',
        )

    def testDirectionDoesNotLeakIntoNextFilter(self):
        result = self._Render(GOOD_HEADER_IN + GOOD_TERM_PROTO_TCP + GOOD_HEADER + GOOD_TERM_ICMP)
        self.assertEqual(result.count('net localhost'), 1)

    def testCatchAllTermKeepsDirection(self):
        # A catch-all term after a deny term must still only match inbound
        # traffic, not "everything except inbound SMTP".
        policy_text = GOOD_HEADER_IN + DENY_SMTP_TERM + ACCEPT_ALL_TERM
        self.assertEqual(
            self._Render(policy_text),
            '(dst net localhost and not ((proto \\tcp) and (dst port 25)))\n',
        )
        self.assertEqual(
            self._Render(policy_text, invert=True),
            '(dst net localhost and ((proto \\tcp) and (dst port 25)))\n',
        )

    def testMatchEverythingTermKeepsDirection(self):
        self.assertEqual(self._Render(GOOD_HEADER_OUT + ACCEPT_ALL_TERM), '(src net localhost)\n')
        self.assertEqual(
            self._Render(GOOD_HEADER_OUT + ACCEPT_ALL_TERM + GOOD_HEADER + GOOD_TERM_ICMP),
            '(src net localhost)\nor\n((proto \\icmp))\n',
        )

    def testDirectionalFilterMatchingNothing(self):
        self.assertEqual(self._Render(GOOD_HEADER_IN + DEFAULT_DENY_TERM), '(len < 0)\n')

    def testAclgenWritesAcceptAndDenyFiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_file = pathlib.Path(tmp) / 'pcap.pol'
            policy_file.write_text(GOOD_HEADER + ACCEPT_SMTP_TERM)
            write_files = []
            aclgen.RenderFile(
                tmp,
                policy_file,
                pathlib.Path(tmp),
                self.naming,
                EXP_INFO,
                False,
                False,
                write_files,
            )
        self.assertEqual(
            sorted(path.name for path, _ in write_files), ['pcap-accept.pcap', 'pcap-deny.pcap']
        )

    def testBuildTokens(self):
        pol1 = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_TERM_TCP, self.naming), EXP_INFO
        )
        st, sst = pol1._BuildTokens()
        self.assertEqual(st, SUPPORTED_TOKENS)
        self.assertEqual(sst, SUPPORTED_SUB_TOKENS)

    def testBuildWarningTokens(self):
        pol1 = pcap.PcapFilter(
            policy.ParsePolicy(GOOD_HEADER + GOOD_WARNING_TERM, self.naming), EXP_INFO
        )
        st, sst = pol1._BuildTokens()
        self.assertEqual(st, SUPPORTED_TOKENS)
        self.assertEqual(sst, SUPPORTED_SUB_TOKENS)


if __name__ == '__main__':
    absltest.main()
