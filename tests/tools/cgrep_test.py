"""Tests for tools/cgrep.py."""

import contextlib
import io
import pathlib
import tempfile
import unittest

from absl.testing import absltest

from aerleon.lib import naming
from tools import cgrep

NETWORKS = """\
networks:
  LEAF:
    values:
      - address: 100.64.1.0/24
  MID:
    values:
      - name: LEAF
        comment: nested, with a comment
  TOP:
    values:
      - name: MID
        comment: nested, with a comment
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
  INTERNAL:
    values:
      - name: MGMT
      - name: WEB_SERVERS
      - address: 10.0.0.0/8
      - address: 172.16.0.0/12
      - address: 192.168.0.0/16
  SHARED:
    values:
      - address: 100.65.0.0/16
  LEFT:
    values:
      - name: SHARED
  RIGHT:
    values:
      - name: SHARED
  DIAMOND:
    values:
      - name: LEFT
      - name: RIGHT
  LINKLOCAL:
    values:
      - address: FE80::/10
  LOOPBACK6:
    values:
      - address: ::1/128
  MIXED:
    values:
      - address: 2001:db8::/32
      - address: 100.66.0.0/16
"""

SERVICES = """\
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
  ALT_HTTPS:
    - port: 443
      protocol: tcp
  WEB:
    - name: HTTP
    - name: HTTPS
  DNS:
    - port: 53
      protocol: udp
    - port: 53
      protocol: tcp
"""


class CgrepTest(absltest.TestCase):
    def setUp(self):
        super().setUp()
        # Not self.create_tempdir(): it needs parsed absl flags, which pytest lacks.
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.defs = tempdir.name
        pathlib.Path(self.defs, 'networks.yaml').write_text(NETWORKS)
        pathlib.Path(self.defs, 'services.yaml').write_text(SERVICES)

    def run_cgrep(self, *args: str) -> tuple[list[str], int]:
        """Runs cgrep against the fixture.

        Returns:
          The result lines (log messages, then stdout) and the exit code.
        """
        stdout = io.StringIO()
        with self.assertLogs(level='INFO') as logs, contextlib.redirect_stdout(stdout):
            exit_code = cgrep.main(['-d', self.defs, *args])
        messages = [record.getMessage() for record in logs.records]
        if messages and messages[-1] == '':
            messages.pop()
        lines = [line for message in messages for line in message.split('\n')]
        return lines + stdout.getvalue().splitlines(), exit_code

    # Lookups, called directly.

    def test_compare_tokens_fields(self):
        result = cgrep.compare_tokens(naming.Naming(self.defs), 'MGMT', 'INTERNAL')

        self.assertEqual(
            result.union,
            [
                '10.0.0.0/8',
                '10.0.0.0/24',
                '10.0.1.10/32',
                '10.0.1.11/32',
                '172.16.0.0/12',
                '192.168.0.0/16',
                '192.168.10.0/24',
            ],
        )
        self.assertEqual(
            result.diff,
            [
                ('- ', '10.0.0.0/8'),
                ('  ', '10.0.0.0/24'),
                ('- ', '10.0.1.10/32'),
                ('- ', '10.0.1.11/32'),
                ('- ', '172.16.0.0/12'),
                ('- ', '192.168.0.0/16'),
                ('  ', '192.168.10.0/24'),
            ],
        )
        self.assertIs(result.first_in_second, True)
        self.assertIs(result.second_in_first, False)

    def test_check_encapsulated(self):
        db = naming.Naming(self.defs)

        self.assertIs(cgrep.check_encapsulated(db, 'MGMT', 'INTERNAL'), True)
        self.assertIs(cgrep.check_encapsulated(db, 'INTERNAL', 'MGMT'), False)

    def test_group_diff_sorted(self):
        self.assertEqual(
            cgrep.group_diff(naming.Naming(self.defs), '10.0.0.5', '10.0.1.10'),
            (['INTERNAL'], ['MGMT'], ['WEB_SERVERS']),
        )

    def test_get_services_swaps(self):
        self.assertEqual(
            cgrep.get_services(naming.Naming(self.defs), 'tcp', '443'),
            ('443', 'tcp', ['ALT_HTTPS', 'HTTPS', 'WEB']),
        )

    # Pins of today's output.

    def test_ip_parent_own_and_child(self):
        self.assertEqual(
            self.run_cgrep('-i', '10.0.0.5'),
            (
                [
                    'Results for IP: 10.0.0.5',
                    "MGMT  ['10.0.0.0/24']",
                    "INTERNAL -> MGMT  ['10.0.0.0/24']",
                    "INTERNAL  ['10.0.0.0/8']",
                ],
                0,
            ),
        )

    def test_ip_token(self):
        self.assertEqual(
            self.run_cgrep('-i', '10.0.0.5', '-t', 'MGMT'),
            (['10.0.0.5 is in MGMT'], 0),
        )

    def test_gmp_token_names(self):
        self.assertEqual(
            self.run_cgrep('-g', '10.0.0.5', '10.0.1.10'),
            (
                [
                    'IP: 10.0.0.5',
                    '  INTERNAL',
                    '+ MGMT',
                    '- WEB_SERVERS',
                    '',
                    'IP: 10.0.1.10',
                    '  INTERNAL',
                    '+ WEB_SERVERS',
                    '- MGMT',
                ],
                0,
            ),
        )

    def test_obj(self):
        self.assertEqual(
            self.run_cgrep('-o', 'MGMT'),
            (['MGMT:', "['10.0.0.0/24',", " '192.168.10.0/24']"], 0),
        )

    def test_svc(self):
        self.assertEqual(
            self.run_cgrep('-s', 'WEB'),
            (['WEB:', "['443/tcp',", " '80/tcp']"], 0),
        )

    def test_port(self):
        self.assertEqual(
            self.run_cgrep('-p', '443', 'tcp'),
            (['443/tcp:', "['ALT_HTTPS',", " 'HTTPS',", " 'WEB']"], 0),
        )

    def test_obj_undefined(self):
        self.assertEqual(self.run_cgrep('-o', 'NOPE'), (['NOPE is an invalid object'], 0))

    # Known bugs: each test states the correct behaviour.

    def test_cmp_does_not_crash(self):
        lines, exit_code = self.run_cgrep('-c', 'MGMT', 'INTERNAL')

        self.assertIn('Union of MGMT and INTERNAL:', lines)
        self.assertEqual(exit_code, 0)

    def test_cmp_containment(self):
        lines, _ = self.run_cgrep('-c', 'MGMT', 'INTERNAL')

        self.assertIn('INTERNAL fully encapsulates MGMT', lines)
        self.assertIn('MGMT does _not_ fully encapsulate INTERNAL', lines)

    def diff_section(self, lines: list[str]) -> list[str]:
        """Returns the lines under the -c Diff heading."""
        start = next(i for i, line in enumerate(lines) if line.startswith('Diff of ')) + 1
        return lines[start : lines.index('', start)]

    def test_cmp_output(self):
        lines, exit_code = self.run_cgrep('-c', 'MGMT', 'INTERNAL')

        self.assertEqual(
            lines,
            [
                'Union of MGMT and INTERNAL:',
                ' 10.0.0.0/8',
                ' 10.0.0.0/24',
                ' 10.0.1.10/32',
                ' 10.0.1.11/32',
                ' 172.16.0.0/12',
                ' 192.168.0.0/16',
                ' 192.168.10.0/24',
                '',
                'Diff of MGMT and INTERNAL:',
                '- 10.0.0.0/8',
                '  10.0.0.0/24',
                '- 10.0.1.10/32',
                '- 10.0.1.11/32',
                '- 172.16.0.0/12',
                '- 192.168.0.0/16',
                '  192.168.10.0/24',
                '',
                'INTERNAL fully encapsulates MGMT',
                'MGMT does _not_ fully encapsulate INTERNAL',
            ],
        )
        self.assertEqual(exit_code, 0)

    def test_gmp_sorted(self):
        lines, _ = self.run_cgrep('-g', '10.0.0.5', '192.0.2.1')

        self.assertEqual(
            lines,
            [
                'IP: 10.0.0.5',
                '+ INTERNAL',
                '+ MGMT',
                '',
                'IP: 192.0.2.1',
                '- INTERNAL',
                '- MGMT',
            ],
        )

    def test_cmp_same_token(self):
        lines, _ = self.run_cgrep('-c', 'MGMT', 'MGMT')

        self.assertCountEqual(self.diff_section(lines), ['  10.0.0.0/24', '  192.168.10.0/24'])
        self.assertEqual(lines[-2:], ['MGMT fully encapsulates MGMT'] * 2)

    def test_cmp_mixed_versions(self):
        lines, exit_code = self.run_cgrep('-c', 'MIXED', 'LEAF')

        self.assertCountEqual(
            self.diff_section(lines),
            ['+ 2001:db8::/32', '+ 100.66.0.0/16', '- 100.64.1.0/24'],
        )
        self.assertEqual(exit_code, 0)

    def test_ip_token_reports_every_ip(self):
        lines, _ = self.run_cgrep('-i', '10.0.0.5', '10.0.1.10', '-t', 'MGMT')

        self.assertEqual(lines, ['10.0.0.5 is in MGMT', '10.0.1.10 is _not_ in MGMT'])

    def test_ip_token_ipv6(self):
        lines, _ = self.run_cgrep('-i', 'fe80::1', '-t', 'LINKLOCAL')

        self.assertEqual(lines, ['fe80::1 is in LINKLOCAL'])

    def test_ip_parent_chains(self):
        lines, _ = self.run_cgrep('-i', '100.64.1.5')

        self.assertEqual(
            lines,
            [
                'Results for IP: 100.64.1.5',
                "LEAF  ['100.64.1.0/24']",
                "MID -> LEAF  ['100.64.1.0/24']",
                "TOP -> MID -> LEAF  ['100.64.1.0/24']",
            ],
        )

    def test_ipv6_lookup(self):
        lines, _ = self.run_cgrep('-i', 'fe80::1')

        self.assertEqual(lines, ['Results for IP: fe80::1', "LINKLOCAL  ['fe80::/10']"])

    def test_ipv6_loopback(self):
        lines, _ = self.run_cgrep('-i', '::1')

        self.assertEqual(lines, ['Results for IP: ::1', "LOOPBACK6  ['::1/128']"])

    def test_ip_parent_two_paths(self):
        lines, _ = self.run_cgrep('-i', '100.65.0.1')

        chains = [
            'SHARED',
            'LEFT -> SHARED',
            'RIGHT -> SHARED',
            'DIAMOND -> LEFT -> SHARED',
            'DIAMOND -> RIGHT -> SHARED',
        ]
        self.assertEqual(
            lines,
            ['Results for IP: 100.65.0.1'] + [f"{chain}  ['100.65.0.0/16']" for chain in chains],
        )

    def test_ip_in_no_token(self):
        lines, _ = self.run_cgrep('-i', '203.0.113.1')

        self.assertEqual(lines, ['Results for IP: 203.0.113.1'])

    def test_gmp_one_ip_unmatched(self):
        lines, _ = self.run_cgrep('-g', '203.0.113.1', '10.0.1.10')

        self.assertEqual(
            lines,
            [
                'IP: 203.0.113.1',
                '- INTERNAL',
                '- WEB_SERVERS',
                '',
                'IP: 10.0.1.10',
                '+ INTERNAL',
                '+ WEB_SERVERS',
            ],
        )

    def test_print_diff_one_message_per_line(self):
        with self.assertLogs(level='INFO') as logs:
            cgrep.print_diff('10.0.0.5', ['A', 'B'], ['C', 'D'], ['E', 'F'])

        self.assertEqual(
            [record.getMessage() for record in logs.records],
            ['IP: 10.0.0.5', '  A', '  B', '+ C', '+ D', '- E', '- F'],
        )


if __name__ == '__main__':
    absltest.main()
