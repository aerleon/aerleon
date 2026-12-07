# Copyright 2022 Google Inc. All Rights Reserved.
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
"""Unittest for Nftables rendering module."""

from absl import logging
from absl.testing import absltest, parameterized

from aerleon.lib import nacaddr, naming, nftables, policy
from tests.regression_utils import capture


class DictObj:
    """Helper class to use a dictionary of dictionaries to form an object.

    We can then specifically test using it.
    """

    def __init__(self, in_dict: dict):
        assert isinstance(in_dict, dict)
        for key, val in in_dict.items():
            if isinstance(val, (list, tuple)):
                setattr(self, key, [DictObj(x) if isinstance(x, dict) else x for x in val])
            else:
                setattr(self, key, DictObj(val) if isinstance(val, dict) else val)


# "logging" is not a token.
SUPPORTED_TOKENS = frozenset(
    {
        'action',
        'comment',
        'destination_address',
        'destination_address_exclude',
        'destination_interface',
        'destination_port',
        'expiration',
        'icmp_type',
        'logging',
        'counter',
        'name',  # obj attribute, not token
        'option',
        'protocol',
        'platform',
        'platform_exclude',
        'source_address',
        'source_address_exclude',
        'source_interface',
        'source_port',
        'translated',  # obj attribute, not token
        'stateless_reply',
    }
)

SUPPORTED_SUB_TOKENS = {
    'action': {'accept', 'deny'},
    'option': {'established', 'tcp-established'},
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
}

HEADER_TEMPLATE = """
header {
  target:: nftables %s
}
"""

HEAD_OVERRIDE_DEFAULT_ACTION = """
header {
  target:: nftables inet output ACCEPT
}
"""

HEADER_COMMENT = """
header {
  comment:: "Noverbose + custom priority policy example"
  target:: nftables inet output ACCEPT
}
"""

# TODO(gfm): Noverbose testing once Term handling is added.
HEADER_NOVERBOSE = """
header {
  target:: nftables mixed output noverbose
}
"""

GOOD_HEADER_1 = """
header {
  target:: nftables inet6 INPUT
}
"""

GOOD_HEADER_2 = """
header {
  target:: nftables mixed output accept
}
"""

GOOD_HEADER_FORWARD = """
header {
  target:: nftables inet FORWARD
}
"""

GOOD_HEADER_INET_INPUT = """
header {
  target:: nftables inet INPUT
}
"""

MULTI_ICMPV4_TYPE_TERM = """
term multi-icmp-type {
  protocol:: icmp
  icmp-type:: echo-request echo-reply
  action:: accept
}
"""

SINGLE_ICMPV4_TYPE_TERM = """
term single-icmp-type {
  protocol:: icmp
  icmp-type:: echo-request
  action:: accept
}
"""

SINGLE_ICMPV6_TYPE_TERM = """
term single-icmpv6-type {
  protocol:: icmpv6
  icmp-type:: multicast-listener-query
  action:: accept
}
"""

COUNTER_LOGGING_TERM = """
term counted-and-logged {
  protocol:: tcp
  destination-port:: SSH
  counter:: ssh-hits
  logging:: true
  action:: accept
}
"""

NDP_TERM = """
term ndp {
  protocol:: icmpv6
  icmp-type:: router-solicit router-advertisement
  action:: accept
}
"""

ESTABLISHED_OPTION_TERM = """
term established-term {
  protocol:: udp
  option:: established
  action:: accept
}
"""

TCP_ESTABLISHED_OPTION_TERM = """
term tcp-established-term {
  protocol:: tcp
  option:: tcp-established
  action:: accept
}
"""

ICMP_TERM = """
term good-icmp {
  protocol:: icmp
  action:: accept
}
"""

GOOD_TERM_1 = """
term good-term-1 {
  action:: accept
}
"""

IPV6_TERM_2 = """
term inet6-icmp {
  action:: deny
}
"""

BOTH_INTERFACES_TERM = """
term transit-web {
  source-interface:: eth0
  destination-interface:: eth1
  source-address:: INTERNAL
  protocol:: tcp
  destination-port:: HTTP
  action:: accept
}
"""

SOURCE_INTERFACE_TERM = """
term from-lan {
  source-interface:: eth0
  action:: accept
}
"""

DESTINATION_INTERFACE_TERM = """
term to-wan {
  destination-interface:: eth1
  protocol:: udp
  action:: accept
}
"""

EXCLUDE = {'ip6': [nacaddr.IP('::/3'), nacaddr.IP('::/0')]}

# Print a info message when a term is set to expire in that many weeks.
# This is normally passed from command line.
EXP_INFO = 2


def IPhelper(addresses):
    """Helper for string to nacaddr.IP conversion for parametized tests."""
    normalized = []
    if not addresses:
        # if empty list of addresses.
        return addresses
    else:
        for addr in addresses:
            normalized.append(nacaddr.IP(addr))
        return normalized


class NftablesTest(parameterized.TestCase):
    def setUp(self):
        super().setUp()
        self.naming = naming.Naming()
        self.dummyterm = nftables.Term('', '', '')

    @parameterized.parameters(('ip protocol tcp', ' ip protocol tcp'), ('', ''))
    def testAdd(self, statement, expected_output):
        result = nftables.Add(statement)
        self.assertEqual(result, expected_output)

    @parameterized.parameters((2, 'chain acl_name', '  chain acl_name'))
    def testTabSpacer(self, num_spaces, statement, expected_output):
        result = nftables.TabSpacer(num_spaces, statement)
        self.assertEqual(result, expected_output)

    @parameterized.parameters(
        (
            'inet',
            ['200.1.1.3/32', '9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84'],
            ['200.1.1.3/32', '2606:4700:4700::1111'],
            [
                'ip saddr 200.1.1.3/32 ip daddr 200.1.1.3/32',
                'ip6 saddr 9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84/128 ip6 daddr 2606:4700:4700::1111/128',
            ],
        ),
        (
            'inet',
            ['9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84'],
            ['200.1.1.3/32', '2606:4700:4700::1111'],
            [
                'ip6 saddr 9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84/128 ip6 daddr 2606:4700:4700::1111/128'
            ],
        ),
        (
            'inet',
            ['200.1.1.3/32', '9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84'],
            ['200.1.1.3/32'],
            [
                'ip saddr 200.1.1.3/32 ip daddr 200.1.1.3/32',
            ],
        ),
        (
            'ip',
            ['200.1.1.3/32', '9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84'],
            ['200.1.1.3/32', '2606:4700:4700::1111'],
            ['ip saddr 200.1.1.3/32 ip daddr 200.1.1.3/32'],
        ),
        (
            'ip6',
            ['8.8.8.8', '9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84'],
            ['200.1.1.3/32', '2606:4700:4700::1111'],
            [
                'ip6 saddr 9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84/128 ip6 daddr 2606:4700:4700::1111/128'
            ],
        ),
        (
            'inet',
            [],
            ['200.1.1.3/32', '2606:4700:4700::1111'],
            ['ip daddr 200.1.1.3/32', 'ip6 daddr 2606:4700:4700::1111/128'],
        ),
        (
            'inet',
            ['9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84'],
            [],
            ['ip6 saddr 9782:b30a:e5c6:1aa4:29ff:e57c:44a0:1b84/128'],
        ),
        ('inet', [], [], []),
    )
    def test_AddrStatement(self, af, src_addr, dst_addr, expected):
        # Necessary object format.
        src_obj = IPhelper(src_addr)
        dst_obj = IPhelper(dst_addr)
        result = self.dummyterm._AddrStatement(af, src_obj, dst_obj)
        self.assertEqual(result, expected)

    @parameterized.parameters(
        (
            ['nd-router-advert', 'nd-neighbor-solicit', 'nd-neighbor-advert'],
            '{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }',
        ),
        (['200.1.1.3/32'], '200.1.1.3/32'),
        (['1.1.1.1', '8.8.8.8'], '{ 1.1.1.1, 8.8.8.8 }'),
        (['tcp', 'udp', 'icmp'], '{ tcp, udp, icmp }'),
        (['80', '443'], '{ 80, 443 }'),
        ('53', '53'),
    )
    def testCreateAnonymousSet(self, input_data, expected):
        result = self.dummyterm.CreateAnonymousSet(input_data)
        self.assertEqual(result, expected)

    @parameterized.parameters(
        (
            [
                'ip6 saddr 2606:4700:4700::1111/128 ip6 daddr { 2001:4860:4860::8844/128, 2001:4860:4860::8888/128'
            ],
            ['tcp sport 80 tcp dport 80'],
            'ct state { ESTABLISHED, RELATED } log prefix "combo_cnt_log_established" counter',
            'accept',
            [
                'ip6 saddr 2606:4700:4700::1111/128 ip6 daddr { 2001:4860:4860::8844/128, 2001:4860:4860::8888/128 tcp sport 80 tcp dport 80 ct state { ESTABLISHED, RELATED } log prefix "combo_cnt_log_established" counter accept'
            ],
        ),
    )
    def testGroupExpressions(self, address_expr, porst_proto_expr, opt, verdict, expected_output):
        result = self.dummyterm.GroupExpressions(address_expr, porst_proto_expr, opt, verdict)
        self.assertEqual(result, expected_output)

    @parameterized.parameters(
        (
            {'source_interface': 'eth0', 'destination_interface': 'eth1'},
            'iifname "eth0" oifname "eth1"',
        ),
        ({'source_interface': 'eth0', 'destination_interface': None}, 'iifname "eth0"'),
        ({'source_interface': None, 'destination_interface': 'eth1'}, 'oifname "eth1"'),
        ({'source_interface': None, 'destination_interface': None}, ''),
    )
    def testInterfaceStatement(self, term_dict, expected_output):
        term = DictObj(term_dict)
        result = self.dummyterm._InterfaceStatement(term)
        self.assertEqual(result, expected_output)

    @parameterized.parameters(
        (
            ['ip saddr 10.0.0.0/8'],
            ['tcp dport 80'],
            'ct state new',
            'accept',
            'iifname "eth0" oifname "eth1"',
            ['iifname "eth0" oifname "eth1" ip saddr 10.0.0.0/8 tcp dport 80 ct state new accept'],
        ),
        (
            [],
            ['ip protocol tcp'],
            'ct state new',
            'accept',
            'iifname "eth0"',
            ['iifname "eth0" ip protocol tcp ct state new accept'],
        ),
        (
            [],
            [],
            'ct state new',
            'accept',
            'oifname "eth1"',
            ['oifname "eth1" ct state new accept'],
        ),
    )
    def testGroupExpressionsWithInterface(
        self, address_expr, porst_proto_expr, opt, verdict, interface, expected_output
    ):
        result = self.dummyterm.GroupExpressions(
            address_expr, porst_proto_expr, opt, verdict, interface
        )
        self.assertEqual(result, expected_output)

    def testDuplicateTerm(self):
        pol = policy.ParsePolicy(GOOD_HEADER_1 + GOOD_TERM_1 + GOOD_TERM_1, self.naming)
        with self.assertRaises(nftables.TermError):
            nftables.Nftables.__init__(nftables.Nftables.__new__(nftables.Nftables), pol, EXP_INFO)

    @parameterized.parameters(([(80, 80)], '80'), ([(1024, 65535)], '1024-65535'), ([], ''))
    def testGroup(self, data, expected_output):
        """Test _Group function we use in Ports."""
        result = self.dummyterm._Group(data)
        self.assertEqual(result, expected_output)

    @parameterized.parameters(
        (
            'inet',
            ['tcp'],
            [(3199, 3199)],
            [(80, 80)],
            [],
            ['tcp sport 3199 tcp dport 80', 'tcp sport 3199 tcp dport 80'],
        ),
        (
            'inet',
            ['tcp'],
            [(3199, 3199)],
            [],
            [],
            ['tcp sport 3199', 'tcp sport 3199'],
        ),
        (
            'inet',
            ['tcp'],
            [],
            [(80, 80)],
            [],
            ['tcp dport 80', 'tcp dport 80'],
        ),
        ('inet', ['tcp'], [], [], [], ['ip protocol tcp', 'meta l4proto tcp']),
        ('ip6', ['tcp'], [], [], [], ['meta l4proto tcp']),
        (
            'inet',
            ['tcp', 'udp'],
            [],
            [],
            [],
            ['ip protocol { tcp, udp }', 'meta l4proto { tcp, udp }'],
        ),
        # mixed AF with icmp+icmpv6 — both types present, use multi-element list
        # to avoid single-item Add() path; verifies v4/v6 separation
        (
            'inet',
            ['icmp', 'icmpv6'],
            [],
            [],
            ['echo-request', 'echo-reply'],
            ['icmp type { echo-request, echo-reply }', 'icmpv6 type { echo-request, echo-reply }'],
        ),
        # icmp-only on mixed should not produce icmpv6
        (
            'inet',
            ['icmp'],
            [],
            [],
            ['echo-request', 'echo-reply'],
            ['icmp type { echo-request, echo-reply }'],
        ),
        # icmpv6-only on mixed should not produce icmp
        (
            'inet',
            ['icmpv6'],
            [],
            [],
            ['echo-request', 'echo-reply'],
            ['icmpv6 type { echo-request, echo-reply }'],
        ),
    )
    def testPortsAndProtocols(self, af, proto, src_p, dst_p, icmp_type, expected):
        result = self.dummyterm.PortsAndProtocols(af, proto, src_p, dst_p, icmp_type)
        self.assertEqual(result, expected)

    def testGroupExpressionsNoMixedAFCrossPairing(self):
        """ip saddr must never pair with icmpv6 type, ip6 saddr never with icmp type."""
        address_expr = [
            'ip saddr 10.0.0.1/32',
            'ip6 saddr 2001:db8::1/128',
        ]
        pp_expr = ['icmp type echo-request', 'icmpv6 type echo-request']
        result = self.dummyterm.GroupExpressions(address_expr, pp_expr, '', 'accept')
        for rule in result:
            self.assertFalse(
                'ip saddr' in rule and 'icmpv6' in rule,
                f"Cross-pairing: ip saddr with icmpv6 in rule: {rule!r}",
            )
            self.assertFalse(
                'ip6 saddr' in rule
                and rule.lstrip().startswith('ip6')
                and 'icmp type' in rule
                and 'icmpv6' not in rule,
                f"Cross-pairing: ip6 saddr with icmp (v4) in rule: {rule!r}",
            )

    def testGroupExpressionsPairsBareIcmpWithItsOwnFamily(self):
        """A mixed `protocol: icmp` term with no icmp-type renders `ip protocol
        icmp`, which nft refuses next to an ip6 address."""
        address_expr = ['ip daddr 192.0.2.1/32', 'ip6 daddr 2001:db8::1/128']
        result = self.dummyterm.GroupExpressions(
            address_expr, ['ip protocol icmp'], '', 'accept'
        )
        self.assertEqual(result, ['ip daddr 192.0.2.1/32 ip protocol icmp accept'])
        result = self.dummyterm.GroupExpressions(
            address_expr, ['meta l4proto icmpv6'], '', 'accept'
        )
        self.assertEqual(result, ['ip6 daddr 2001:db8::1/128 meta l4proto icmpv6 accept'])

    def testGroupExpressionsPairsPortsWithBothFamilies(self):
        address_expr = ['ip daddr 192.0.2.1/32', 'ip6 daddr 2001:db8::1/128']
        result = self.dummyterm.GroupExpressions(address_expr, ['tcp dport 22'], '', 'accept')
        self.assertEqual(
            result,
            [
                'ip daddr 192.0.2.1/32 tcp dport 22 accept',
                'ip6 daddr 2001:db8::1/128 tcp dport 22 accept',
            ],
        )

    @parameterized.parameters(
        'chain_name input 0 inet extraneous_target_option',
        'ip6 OUTPUT 300 400' 'mixed input',  # pylint: disable=implicit-str-concat
        'ip forwarding',
        'ip7 0 spaghetti',
        'ip6 prerouting',
        'chain_name',
        '',
    )
    def testBadHeader(self, case):
        logging.info('Testing bad header case %s.', case)
        header = HEADER_TEMPLATE % case
        pol = policy.ParsePolicy(header + GOOD_TERM_1, self.naming)
        with self.assertRaises(nftables.HeaderError):
            nftables.Nftables.__init__(nftables.Nftables.__new__(nftables.Nftables), pol, EXP_INFO)

    @parameterized.parameters((HEADER_NOVERBOSE, False), (HEADER_COMMENT, True))
    def testVerboseHeader(self, header_to_use, expected_output):
        pol = policy.ParsePolicy(header_to_use + GOOD_TERM_1, self.naming)
        data = nftables.Nftables(pol, EXP_INFO)
        for _, _, _, _, _, _, verbose, _ in data.nftables_policies:
            result = verbose
        self.assertEqual(result, expected_output)

    @capture.stdout
    def testGoodHeader(self):
        nftables.Nftables(policy.ParsePolicy(GOOD_HEADER_1 + GOOD_TERM_1, self.naming), EXP_INFO)
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(
                    GOOD_HEADER_1 + GOOD_TERM_1 + GOOD_HEADER_2 + IPV6_TERM_2, self.naming
                ),
                EXP_INFO,
            )
        )
        self.assertIn('type filter hook input', nft)
        print(nft)

    @capture.stdout
    def testForwardHook(self):
        """Transit policy: forward hook with interface-matched terms."""
        self.naming.ParseServiceList(['HTTP = 80/tcp'])
        self.naming.ParseNetworkList(['INTERNAL = 10.0.0.0/8'])
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(
                    GOOD_HEADER_FORWARD
                    + BOTH_INTERFACES_TERM
                    + SOURCE_INTERFACE_TERM
                    + DESTINATION_INTERFACE_TERM,
                    self.naming,
                ),
                EXP_INFO,
            )
        )
        self.assertIn('type filter hook forward', nft)
        self.assertIn(
            'iifname "eth0" oifname "eth1" ip saddr 10.0.0.0/8 tcp dport 80 ct state new accept',
            nft,
        )
        self.assertIn('iifname "eth0" ct state new accept', nft)
        self.assertIn('oifname "eth1" ip protocol udp', nft)
        print(nft)

    @capture.stdout
    def testStatefulFirewall(self):
        nftables.Nftables(policy.ParsePolicy(GOOD_HEADER_1 + GOOD_TERM_1, self.naming), EXP_INFO)
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(
                    GOOD_HEADER_1 + GOOD_TERM_1 + GOOD_HEADER_2 + IPV6_TERM_2, self.naming
                ),
                EXP_INFO,
            )
        )
        self.assertIn('ct state established,related accept', nft)
        print(nft)

    @capture.stdout
    def testOverridePolicyHeader(self):
        expected_output = 'accept'

        pol = policy.ParsePolicy(HEAD_OVERRIDE_DEFAULT_ACTION + GOOD_TERM_1, self.naming)
        data = nftables.Nftables(pol, EXP_INFO)
        for _, _, _, _, _, default_policy, _, _ in data.nftables_policies:
            result = default_policy
        self.assertEqual(result, expected_output)
        print(data)

    @parameterized.parameters(
        (['127.0.0.1', '8.8.8.8'], {'ip': ['127.0.0.1/32', '8.8.8.8/32']}),
        (['0.0.0.0/8', '2001:db8::/32'], {'ip': ['0.0.0.0/8'], 'ip6': ['2001:db8::/32']}),
    )
    def testAddressClassifier(self, addr_to_classify, expected_output):
        result = nftables.Term._AddressClassifier(self, IPhelper(addr_to_classify))
        self.assertEqual(result, expected_output)

    @parameterized.parameters(
        ('ip6', ['multicast-listener-query'], ['mld-listener-query']),
        (
            'ip6',
            ['echo-request', 'multicast-listener-query'],
            ['echo-request', 'mld-listener-query'],
        ),
        (
            'ip6',
            ['router-solicit', 'multicast-listener-done', 'router-advertisement'],
            ['nd-router-solicit', 'mld-listener-done', 'nd-router-advert'],
        ),
        ('ip4', ['echo-request', 'echo-reply'], ['echo-request', 'echo-reply']),
    )
    def testMapICMPtypes(self, af, icmp_types, expected_output):
        result = self.dummyterm.MapICMPtypes(af, icmp_types)
        self.assertEqual(result, expected_output)

    @parameterized.parameters(
        (
            {
                'name': 'tcp_established',
                'option': ['tcp-established', 'established'],
                'counter': None,
                'logging': [],
                'protocol': ['tcp', 'icmp'],
                'action': ['deny'],
            },
            '',
        ),
        (
            {
                'name': 'dont_render_tcp_established',
                'option': ['tcp-established', 'established'],
                'counter': None,
                'logging': [],
                'protocol': ['icmp'],
                'action': ['accept'],
            },
            'ct state new',
        ),
        (
            {
                'name': 'blank_option_donothing',
                'option': [],
                'counter': None,
                'logging': [],
                'protocol': ['icmp'],
                'action': ['accept'],
            },
            'ct state new',
        ),
        (
            {
                'name': 'syslog',
                'option': [],
                'counter': None,
                'logging': ['syslog'],
                'protocol': ['tcp'],
                'action': ['accept'],
            },
            'ct state new log prefix "syslog"',
        ),
        (
            {
                'name': 'logging_disabled',
                'option': [],
                'counter': None,
                'logging': ['disable'],
                'protocol': ['tcp'],
                'action': ['accept'],
            },
            'ct state new',
        ),
        (
            {
                'name': 'combo_logging_tcp_established',
                'option': ['tcp-established'],
                'counter': None,
                'logging': ['true'],
                'protocol': ['tcp'],
                'action': ['accept'],
            },
            'ct state new log prefix "combo_logging_tcp_established"',
        ),
        (
            {
                'name': 'combo_cnt_log_established',
                'option': ['tcp-established'],
                'counter': 'whatever-name-you-want',
                'logging': ['true'],
                'protocol': ['tcp'],
                'action': ['deny'],
            },
            'log prefix "combo_cnt_log_established" counter',
        ),
    )
    def testOptionsHandler(self, term_dict, expected_output):
        term = DictObj(term_dict)
        result = self.dummyterm._OptionsHandler(term)
        self.assertEqual(result, expected_output)

    def testSingleIcmpv4TypeRenders(self):
        """One icmp-type must render as a bare type, not raise.

        The single-type branch passed the type *list* to Add(), which
        concatenates onto a string, so a term naming exactly one ICMP type
        raised TypeError.
        """
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(GOOD_HEADER_INET_INPUT + SINGLE_ICMPV4_TYPE_TERM, self.naming),
                EXP_INFO,
            )
        )
        self.assertIn('icmp type echo-request', nft, f'single icmp type not rendered:\n{nft}')

    def testSingleIcmpv6TypeRenders(self):
        """The IPv6 path had the same defect."""
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(GOOD_HEADER_1 + SINGLE_ICMPV6_TYPE_TERM, self.naming), EXP_INFO
            )
        )
        self.assertIn(
            'icmpv6 type mld-listener-query', nft, f'single icmpv6 type not rendered:\n{nft}'
        )

    def testMultipleIcmpTypesStillRenderAsSet(self):
        """Several types keep rendering as an anonymous set."""
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(GOOD_HEADER_INET_INPUT + MULTI_ICMPV4_TYPE_TERM, self.naming),
                EXP_INFO,
            )
        )
        self.assertIn('icmp type {', nft, f'multi-type set not rendered:\n{nft}')

    def testCounterAndLoggingAreDeclaredSupported(self):
        """counter and logging are emitted, so they must not warn as unsupported.

        Both are in aclgenerator.WARN_IF_UNSUPPORTED, so omitting them from
        supported_tokens produced a warning that the generator does not support
        keywords it in fact renders.
        """
        supported, _ = nftables.Nftables._BuildTokens(nftables.Nftables.__new__(nftables.Nftables))
        self.assertIn('counter', supported)
        self.assertIn('logging', supported)

    def testCounterAndLoggingRender(self):
        """Both keywords must actually appear in the rendered ruleset."""
        self.naming._ParseLine('SSH = 22/tcp', 'services')
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(GOOD_HEADER_1 + COUNTER_LOGGING_TERM, self.naming), EXP_INFO
            )
        )
        self.assertIn('counter', nft, f'counter statement missing:\n{nft}')
        self.assertIn('log prefix "counted-and-logged"', nft, f'log statement missing:\n{nft}')

    def testIcmpv6OnlyTermOmitsConntrackState(self):
        """icmpv6-only terms must not be gated on 'ct state new'.

        NDP (neighbor/router discovery) is stateless and untracked, so requiring
        conntrack state new would drop legitimate NDP traffic. The rule must
        still carry its icmpv6 type match.
        """
        nft = str(
            nftables.Nftables(policy.ParsePolicy(GOOD_HEADER_1 + NDP_TERM, self.naming), EXP_INFO)
        )
        rules = [l.strip() for l in nft.splitlines() if l.strip().startswith('icmpv6 type')]
        self.assertTrue(rules, f'icmpv6 rule not rendered:\n{nft}')
        for rule in rules:
            self.assertNotIn('ct state new', rule, f'NDP gated on conntrack: {rule!r}')
            self.assertTrue(rule.endswith('accept'), f'unexpected verdict: {rule!r}')

    def testNonIcmpv6TermKeepsConntrackState(self):
        """Ordinary terms must still be gated on 'ct state new'."""
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(GOOD_HEADER_INET_INPUT + GOOD_TERM_1, self.naming), EXP_INFO
            )
        )
        self.assertIn('ct state new', nft, f'conntrack state dropped from tcp term:\n{nft}')

    def testIcmpv6OnlyTermInIpTableKeepsConntrackState(self):
        """An ip table has no icmpv6 to match, so the exception must not apply.

        The term's rule there has no protocol match; without 'ct state new' it
        would be a bare accept for every packet reaching the chain.
        """
        nft = str(
            nftables.Nftables(
                policy.ParsePolicy(GOOD_HEADER_INET_INPUT + NDP_TERM, self.naming), EXP_INFO
            )
        )
        for line in nft.splitlines():
            self.assertNotEqual(line.strip(), 'accept', f'bare accept rule emitted:\n{nft}')

    def testBuildTokens(self):
        pol1 = nftables.Nftables(
            policy.ParsePolicy(GOOD_HEADER_1 + GOOD_TERM_1, self.naming), EXP_INFO
        )
        st, sst = pol1._BuildTokens()
        self.assertEqual(st, SUPPORTED_TOKENS)
        self.assertEqual(sst, SUPPORTED_SUB_TOKENS)

    @parameterized.parameters(
        (
            ESTABLISHED_OPTION_TERM,
            'WARNING: Term established-term is a established term and will not be rendered.',
        ),
        (
            TCP_ESTABLISHED_OPTION_TERM,
            'WARNING: Term tcp-established-term is a tcp-established term and will not be rendered.',
        ),
    )
    def testSkippedTerm(self, termdata, messagetxt):
        with self.assertLogs() as ctx:
            # run a policy object expected to be skipped and logged.
            nft = nftables.Nftables(
                policy.ParsePolicy(GOOD_HEADER_1 + termdata, self.naming), EXP_INFO
            )
        # self.assertEqual(len(ctx.records), 2)
        record = ctx.records[1]
        self.assertEqual(record.message, messagetxt)


if __name__ == '__main__':
    absltest.main()
