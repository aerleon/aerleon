# Copyright 2007 Google Inc. All Rights Reserved.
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

"""Unittest for naming.py module."""

from absl.testing import absltest

from aerleon.lib import fqdn, nacaddr, naming


class NamingUnitTest(absltest.TestCase):
    """Unit Test for naming.py.

    The Naming class allows us to specify if we want to use arrays of text
    instead of files.  Most of the tests below create an empty Naming class.
    To populate the class with data, we simply pass our test data in arrays
    to the ParseList method, or in some cases, pass an io.BytesIO stream.
    """

    def setUp(self):
        super().setUp()
        self.defs = naming.Naming(None)
        servicedata = []
        servicedata.append('SVC1 = 80/tcp 81/udp 82/tcp')
        servicedata.append('SVC2 = 80/tcp 81/udp 82/tcp SVC2')
        servicedata.append('SVC3 = 80/tcp 81/udp')
        servicedata.append('SVC4 = 80/tcp # some service')
        servicedata.append('TCP_90 = 90/tcp')
        servicedata.append('SVC5 = TCP_90')
        servicedata.append('SVC6 = SVC1 SVC5')
        networkdata = []
        networkdata.append('NET1 = 10.1.0.0/8 # network1')
        networkdata.append('NET2 = 10.2.0.0/16 # network2.0')
        networkdata.append('       NET1')
        networkdata.append('9OCLOCK = 1.2.3.4/32 # 9 is the time')
        networkdata.append('FOOBAR = 9OCLOCK')
        networkdata.append('FOO_V6 = ::FFFF:FFFF:FFFF:FFFF')
        networkdata.append('BAR_V6 = ::1/128')
        networkdata.append('BAZ = FOO_V6')
        networkdata.append('      BAR_V6')
        networkdata.append('BING = NET1 # foo')
        networkdata.append('       FOO_V6')

        self.defs.ParseServiceList(servicedata)
        self.defs.ParseNetworkList(networkdata)

    def testCommentedServices(self):
        self.assertEqual(self.defs.GetService('SVC4'), ['80/tcp'])
        self.assertListEqual(self.defs.GetServiceByProto('SVC4', 'tcp'), ['80'])

    def testBadGetRequest(self):
        """Test proper handling of a non-existant service request."""
        self.assertRaises(naming.UndefinedServiceError, self.defs.GetService, 'FOO')
        self.assertRaises(naming.UndefinedServiceError, self.defs.GetServiceByProto, 'FOO', 'tcp')

    def testGetServiceRecursion(self):
        """Ensure we don't slip into recursion hell when object contains itself."""
        self.assertListEqual(self.defs.GetService('SVC2'), ['80/tcp', '81/udp', '82/tcp'])

    def testGetService(self):
        """Verify proper results from a service lookup request."""
        self.assertListEqual(self.defs.GetService('SVC1'), ['80/tcp', '81/udp', '82/tcp'])

    def testBadProtocol(self):
        """Test proper handling of a non-existant service request."""
        self.assertListEqual(self.defs.GetServiceByProto('SVC1', 'fud'), [])

    def testGetServiceByProto(self):
        self.assertListEqual(self.defs.GetServiceByProto('SVC1', 'tcp'), ['80', '82'])

    def testGetServiceByProtoWithoutProtocols(self):
        """Ensure services with protocol are not returned when type is specified."""
        self.assertListEqual(self.defs.GetServiceByProto('SVC3', 'tcp'), ['80'])

    def testNetworkComment(self):
        self.assertEqual(self.defs.GetNetAddr('NET1')[0].text, 'network1')

    def testNestedNetworkComment(self):
        self.assertEqual(self.defs.GetNetAddr('NET2')[1].text, 'network1')

    def testUndefinedAddress(self):
        self.assertRaises(naming.UndefinedAddressError, self.defs.GetNetAddr, 'FOO')

    def testNamespaceCollisionError(self):
        badservicedata = []
        badservicedata.append('SVC1 = 80/tcp')
        badservicedata.append('SVC1 = 81/udp')
        testdefs = naming.Naming(None)
        self.assertRaises(
            naming.NamespaceCollisionError, testdefs.ParseServiceList, badservicedata
        )

    def testNetworkAddress(self):
        self.assertListEqual(self.defs.GetNetAddr('NET1'), [nacaddr.IPv4('10.0.0.0/8')])

    def testInet6Address(self):
        self.assertListEqual(
            self.defs.GetNetAddr('BAZ'),
            [nacaddr.IPv6('::FFFF:FFFF:FFFF:FFFF'), nacaddr.IPv6('::1/128')],
        )

    def testMixedAddresses(self):
        self.assertListEqual(
            self.defs.GetNetAddr('BING'),
            [nacaddr.IPv4('10.0.0.0/8'), nacaddr.IPv6('::FFFF:FFFF:FFFF:FFFF')],
        )
        # same thing but letting nacaddr decide which v4 or v6.
        self.assertListEqual(
            self.defs.GetNetAddr('BING'),
            [nacaddr.IP('10.0.0.0/8'), nacaddr.IP('::FFFF:FFFF:FFFF:FFFF')],
        )

    def testNestedServices(self):
        self.assertListEqual(self.defs.GetServiceByProto('SVC6', 'tcp'), ['80', '82', '90'])

    def testServiceParents(self):
        """SVC6 contains SVC5 which contains TCP_90 which contains 90/tcp."""
        self.assertListEqual(self.defs.GetServiceParents('90/tcp'), ['TCP_90', 'SVC5', 'SVC6'])

    def testNetParents(self):
        """BIN & NET2 contain NET1, BING & BAZ contain FOO_V6."""
        self.assertListEqual(sorted(self.defs.GetNetParents('NET1')), ['BING', 'NET2'])
        self.assertListEqual(sorted(self.defs.GetNetParents('FOO_V6')), ['BAZ', 'BING'])

    def testParentsAfterMoreDefinitions(self):
        """Definitions parsed after a lookup are seen by the next lookup."""
        self.assertListEqual(sorted(self.defs.GetNetParents('NET1')), ['BING', 'NET2'])
        self.defs.ParseNetworkList(['LATER = NET1'])
        self.assertListEqual(sorted(self.defs.GetNetParents('NET1')), ['BING', 'LATER', 'NET2'])

    def testPortParentsAfterMoreDefinitions(self):
        """Services parsed after a port lookup are seen by the next one."""
        before = self.defs.GetPortParents('90', 'tcp')
        self.defs.ParseServiceList(['LATER = 85-95/tcp'])
        self.assertListEqual(self.defs.GetPortParents('90', 'tcp'), sorted(before + ['LATER']))

    def testParentsAfterMoreDefinitionObjects(self):
        """The same, for definitions added as an object (the YAML path)."""
        before = self.defs.GetPortParents('90', 'tcp')
        self.assertNotIn('LATER_NET', self.defs.GetNetParents('NET1'))
        self.defs.ParseDefinitionsObject(
            {
                'networks': {'LATER_NET': {'values': ['NET1']}},
                'services': {'LATER_SVC': [{'port': '85-95', 'protocol': 'tcp'}]},
            },
            'later.yaml',
        )
        self.assertIn('LATER_NET', self.defs.GetNetParents('NET1'))
        self.assertListEqual(self.defs.GetPortParents('90', 'tcp'), sorted(before + ['LATER_SVC']))

    def testPortParentsQueryParsedAsService(self):
        """The query is parsed like a service entry: a trailing comment is dropped."""
        self.assertListEqual(
            self.defs.GetPortParents('80', 'tcp # web'), self.defs.GetPortParents('80', 'tcp')
        )

    def testGetIpParents(self):
        """Ensure GetIpParents returns proper results."""
        self.assertListEqual(self.defs.GetIpParents('10.11.12.13/32'), ['BING', 'NET1', 'NET2'])

    def testGetIpParentsIpv6Letter(self):
        defs = naming.Naming(None)
        defs.ParseNetworkList(['LINKLOCAL = FE80::/10'])
        self.assertListEqual(defs.GetIpParents('fe80::1'), ['LINKLOCAL'])

    def testGetIpParentsIpv6Loopback(self):
        defs = naming.Naming(None)
        defs.ParseNetworkList(['LOOPBACK6 = ::1/128'])
        self.assertListEqual(defs.GetIpParents('::1'), ['LOOPBACK6'])

    def testGetIpParentsIpv6Nested(self):
        defs = naming.Naming(None)
        defs.ParseNetworkList(['LINKLOCAL = FE80::/10', 'OUTER = LINKLOCAL'])
        self.assertListEqual(defs.GetIpParents('fe80::1'), ['LINKLOCAL', 'OUTER'])

    def testGetIpParentsMixed(self):
        defs = naming.Naming(None)
        defs.ParseNetworkList(['MIXED = 2001:db8::/32 10.3.0.0/16'])
        self.assertListEqual(defs.GetIpParents('2001:db8::1'), ['MIXED'])
        self.assertListEqual(defs.GetIpParents('10.3.0.1'), ['MIXED'])

    def _CyclicDefs(self):
        defs = naming.Naming(None)
        defs.ParseNetworkList(
            [
                'SELF = SELF 10.1.0.0/16',
                'C1 = C2 10.2.0.0/16',
                'C2 = C1',
                'TOP = C1',
                'OK = 10.2.0.0/24',
            ]
        )
        defs.ParseServiceList(
            ['SSELF = SSELF 1/tcp', 'S1 = S2 2/tcp', 'S2 = S1', 'STOP = S1', 'SOK = 3/tcp']
        )
        return defs

    def testGetNetCycle(self):
        defs = self._CyclicDefs()
        cases = {
            'C1': 'network token C1 includes itself: C1 -> C2 -> C1',
            'C2': 'network token C2 includes itself: C2 -> C1 -> C2',
            'TOP': 'network token C1 includes itself: C1 -> C2 -> C1',
            'SELF': 'network token SELF includes itself: SELF -> SELF',
        }
        for token, message in cases.items():
            with self.subTest(token=token):
                with self.assertRaises(naming.CyclicDefinitionError) as raised:
                    defs.GetNet(token)
                self.assertEqual(str(raised.exception), message)

    def testGetNetOutsideCycle(self):
        self.assertEqual([str(net) for net in self._CyclicDefs().GetNet('OK')], ['10.2.0.0/24'])

    def testGetNetSharedChildIsNotACycle(self):
        defs = naming.Naming(None)
        defs.ParseNetworkList(['A = B C', 'B = D', 'C = D', 'D = 10.0.0.0/8', 'E = D D'])
        self.assertEqual([str(net) for net in defs.GetNet('A')], ['10.0.0.0/8', '10.0.0.0/8'])
        self.assertEqual([str(net) for net in defs.GetNet('E')], ['10.0.0.0/8', '10.0.0.0/8'])

    def testGetFQDNCycle(self):
        defs = naming.Naming(None)
        defs.ParseYaml(
            'networks:\n'
            '  F1:\n'
            '    values:\n'
            '      - fqdn: one.example\n'
            '      - F2\n'
            '  F2:\n'
            '    values:\n'
            '      - F1\n',
            'fqdn.yaml',
        )
        with self.assertRaises(naming.CyclicDefinitionError) as raised:
            defs.GetFQDN('F1')
        self.assertEqual(str(raised.exception), 'network token F1 includes itself: F1 -> F2 -> F1')

    def testGetServiceCycle(self):
        defs = self._CyclicDefs()
        cases = {
            'S1': 'service token S1 includes itself: S1 -> S2 -> S1',
            'STOP': 'service token S1 includes itself: S1 -> S2 -> S1',
        }
        for token, message in cases.items():
            with self.subTest(token=token):
                with self.assertRaises(naming.CyclicDefinitionError) as raised:
                    defs.GetService(token)
                self.assertEqual(str(raised.exception), message)
        with self.assertRaises(naming.CyclicDefinitionError):
            defs.GetServiceByProto('S1', 'tcp')
        with self.assertRaises(naming.CyclicDefinitionError):
            defs.GetPortParents('3', 'tcp')

    def testGetServiceSelfReferenceSkipped(self):
        # naming has always skipped a service that names itself directly
        self.assertEqual(self._CyclicDefs().GetService('SSELF'), ['1/tcp'])

    def testGetIpParentsCycle(self):
        defs = self._CyclicDefs()
        self.assertListEqual(defs.GetIpParents('10.2.0.1'), ['C1', 'C2', 'OK', 'TOP'])
        self.assertListEqual(defs.GetIpParents('C1'), ['C1', 'C2', 'TOP'])
        self.assertListEqual(defs.GetIpParents('10.1.0.1'), ['SELF'])

    def testGetParentsCycle(self):
        defs = self._CyclicDefs()
        self.assertCountEqual(set(defs.GetNetParents('C1')), {'C1', 'C2', 'TOP'})
        self.assertCountEqual(set(defs.GetServiceParents('S1')), {'S1', 'S2', 'STOP'})

    def testUndefinedTokenNesting(self):
        bad_servicedata = ['FOO = 7/tcp BAR']
        bad_networkdata = ['NETGROUP = 10.0.0.0/8 FOOBAR']
        baddefs = naming.Naming(None)
        baddefs.ParseServiceList(bad_servicedata)
        baddefs.ParseNetworkList(bad_networkdata)
        self.assertRaises(naming.UndefinedServiceError, baddefs._CheckUnseen, 'services')
        self.assertRaises(naming.UndefinedAddressError, baddefs._CheckUnseen, 'networks')

    def testParseNetFile(self):
        filedefs = naming.Naming(None)
        data = ['FOO = 127.0.0.1 # some network\n']
        filedefs._ParseFile(data, 'networks')
        self.assertEqual(filedefs.GetNetAddr('FOO'), [nacaddr.IPv4('127.0.0.1')])

    def testParseServiceFile(self):
        filedefs = naming.Naming(None)
        data = ['HTTP = 80/tcp\n']
        filedefs._ParseFile(data, 'services')
        self.assertEqual(filedefs.GetService('HTTP'), ['80/tcp'])

    def testServiceIncorrectSyntax(self):
        badservicedata = []
        badservicedata.append('SVC1 = 80//tcp 80/udp')
        badservicedata.append('SVC2 = 81/tcp')
        testdefs = naming.Naming(None)
        self.assertRaises(naming.NamingSyntaxError, testdefs.ParseServiceList, badservicedata)

    def testGetNetChildrenSingle(self):
        expected = ['NET1']
        self.assertEqual(expected, self.defs.GetNetChildren('NET2'))

    def testGetNetChildrenMulti(self):
        expected = ['FOO_V6', 'BAR_V6']
        self.assertEqual(expected, self.defs.GetNetChildren('BAZ'))

    def testGetNetChildrenQueryNotExist(self):
        self.assertEqual([], self.defs.GetNetChildren('IDONOTEXIST'))

    def testGetNetChildrenNoChild(self):
        self.assertEqual([], self.defs.GetNetChildren('NET1'))


class DefinitionYAMLUnitTest(NamingUnitTest):
    """Runs the NamingUnitTest suite against YAML input.

    Behavior should be identical."""

    def setUp(self):
        super().setUp()
        defs_yaml = """
services:
  SVC1:
    - protocol: tcp
      port: 80
    - protocol: udp
      port: 81
    - protocol: tcp
      port: 82
  SVC2:
    - protocol: tcp
      port: 80
    - protocol: udp
      port: 81
    - protocol: tcp
      port: 82
    - SVC2
  SVC3:
    - protocol: tcp
      port: 80
    - protocol: udp
      port: 81
  SVC4:
    - protocol: tcp
      port: 80
      comment: "some service"
  TCP_90:
    - protocol: tcp
      port: 90
  SVC5:
    - TCP_90
  SVC6:
    - SVC1
    - SVC5
networks:
  NET1:
    values:
      - address: 10.1.0.0/8
        comment: "network1"
  NET2:
    values:
      - address: 10.2.0.0/16
        comment: "network2.0"
      - NET1
  9OCLOCK:
    values:
      - address: 1.2.3.4/32
        comment: "9 is the time"
  FOOBAR:
    values:
      - 9OCLOCK
      - fqdn: foo.bar
        comment: "foo's fqdn"
  FOO_V6:
    values:
      - address: ::FFFF:FFFF:FFFF:FFFF
  BAR_V6:
    values:
      - address: ::1/128
  BAZ:
    values:
      - FOO_V6
      - BAR_V6
  BING:
    values:
      - name: NET1
        comment: "foo"
      - FOO_V6
  PARENT_FQDN:
    values:
      - fqdn: parent.fqdn
      - CHILD_FQDN
  CHILD_FQDN:
    values:
      - fqdn: child.parent.fqdn
  PARENT_WITH_ONLY_CHILDREN:
    values:
      - CHILD_IP
      - CHILD_FQDN
  CHILD_IP:
    values:
      - address: 192.168.0.1/32
  BAD_FQDN_PARENT:
    values:
      - CHILD_IP
  BAD_IP_PARENT:
    values:
      - CHILD_FQDN
"""
        self.defs = naming.Naming(None)
        self.defs.ParseYaml(defs_yaml, "example_defs.yaml")

    def testGetFQDN(self):
        expected = [fqdn.FQDN('foo.bar', 'FOOBAR', 'foo\'s fqdn')]
        self.assertListEqual(expected, self.defs.GetFQDN('FOOBAR'))

    def testTokenRequestWithMixedChildren(self):
        expected = [fqdn.FQDN('child.parent.fqdn', 'CHILD_FQDN')]
        expected[0].parent_token = 'PARENT_WITH_ONLY_CHILDREN'
        self.assertListEqual(expected, self.defs.GetFQDN('PARENT_WITH_ONLY_CHILDREN'))

    def testSingularFQDNToken(self):
        expected = [fqdn.FQDN('child.parent.fqdn', 'CHILD_FQDN')]
        self.assertListEqual(expected, self.defs.GetFQDN('CHILD_FQDN'))

    def testIPwithFQDNOnlyChildren(self):
        self.assertRaises(naming.EmptyDefinitionError, self.defs.GetNet, 'BAD_IP_PARENT')

    def testFQDNWithIPOnlyChildren(self):
        self.assertRaises(naming.EmptyDefinitionError, self.defs.GetFQDN, 'BAD_FQDN_PARENT')

    def testFQDNSubToken(self):
        expected = [
            fqdn.FQDN('parent.fqdn', 'PARENT_FQDN', ''),
            fqdn.FQDN('child.parent.fqdn', 'CHILD_FQDN', ''),
        ]
        expected[1].parent_token = 'PARENT_FQDN'

        self.assertListEqual(expected, self.defs.GetFQDN('PARENT_FQDN'))

    def testUndefinedToken(self):
        self.assertRaises(naming.UndefinedAddressError, self.defs.GetFQDN, 'DOESNTEXIST')


class DefinitionObjectUnitTest(NamingUnitTest):
    """Runs the NamingUnitTest suite against object input.

    This is the object representation used by YAML definition files and API calls.

    Behavior should be identical."""

    def setUp(self):
        super().setUp()
        defs_obj = {
            'networks': {
                '9OCLOCK': {'values': [{'comment': '9 is the time', 'address': '1.2.3.4/32'}]},
                'BAR_V6': {'values': [{'address': '::1/128'}]},
                'BAZ': {'values': ['FOO_V6', 'BAR_V6']},
                'BING': {'values': [{'comment': 'foo', 'name': 'NET1'}, 'FOO_V6']},
                'FOOBAR': {'values': ['9OCLOCK']},
                'FOO_V6': {'values': [{'address': '::FFFF:FFFF:FFFF:FFFF'}]},
                'NET1': {'values': [{'comment': 'network1', 'address': '10.1.0.0/8'}]},
                'NET2': {'values': [{'comment': 'network2.0', 'address': '10.2.0.0/16'}, 'NET1']},
            },
            'services': {
                'SVC1': [
                    {'port': 80, 'protocol': 'tcp'},
                    {'port': 81, 'protocol': 'udp'},
                    {'port': 82, 'protocol': 'tcp'},
                ],
                'SVC2': [
                    {'port': 80, 'protocol': 'tcp'},
                    {'port': 81, 'protocol': 'udp'},
                    {'port': 82, 'protocol': 'tcp'},
                    'SVC2',
                ],
                'SVC3': [{'port': 80, 'protocol': 'tcp'}, {'port': 81, 'protocol': 'udp'}],
                'SVC4': [{'comment': 'some service', 'port': 80, 'protocol': 'tcp'}],
                'SVC5': ['TCP_90'],
                'SVC6': ['SVC1', 'SVC5'],
                'TCP_90': [{'port': 90, 'protocol': 'tcp'}],
            },
        }
        self.defs = naming.Naming(None)
        self.defs.ParseDefinitionsObject(defs_obj, "example_defs.yaml")


if __name__ == '__main__':
    absltest.main()
