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
        """Runs cgrep against the fixture, leaving its stderr in self.stderr.

        Returns:
          The stdout lines and the exit code.
        """
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                exit_code = cgrep.main(['-d', self.defs, *args])
            except SystemExit as e:
                exit_code = e.code
        self.stderr = stderr.getvalue()
        return stdout.getvalue().splitlines(), exit_code

    def assert_error(self, args: list[str], message: str):
        """Asserts that a run prints only a lookup error and exits 1."""
        self.assertEqual(self.run_cgrep(*args), ([], 1))
        self.assertEqual(self.stderr, f'cgrep: {message}\n')

    def assert_usage_error(self, args: list[str], message: str):
        """Asserts that argparse rejects the arguments."""
        self.assertEqual(self.run_cgrep(*args), ([], 2))
        self.assertEndsWith(self.stderr, f'error: {message}\n')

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
        # Several names per list, defined in reverse order: the lists are built
        # from sets, so a short list could come out sorted by chance.
        networks = {'BOTH': '10.0.0.0/8', 'FIRST': '10.1.0.0/16', 'SECOND': '10.2.0.0/16'}
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        pathlib.Path(tempdir.name, 'networks.net').write_text(
            ''.join(
                f'{prefix}_{suffix} = {network}\n'
                for prefix, network in networks.items()
                for suffix in 'FEDCBA'
            )
        )

        self.assertEqual(
            cgrep.group_diff(naming.Naming(tempdir.name), '10.1.0.1', '10.2.0.1'),
            tuple([f'{prefix}_{suffix}' for suffix in 'ABCDEF'] for prefix in networks),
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

    def test_ip_token_agrees_with_ip(self):
        # -i IP -t TOKEN says "is in" exactly for the tokens that start a chain in -i IP
        tokens = sorted(naming.Naming(self.defs).networks)
        for ip in (
            '10.0.0.5',
            '10.0.1.10',
            '100.64.1.5',
            '100.65.0.1',
            'fe80::1',
            '::1',
            '2001:db8::1',
            '203.0.113.1',
        ):
            chains, _ = self.run_cgrep('-i', ip)
            parents = {line.split('  ')[0].split(' -> ')[0] for line in chains[1:]}
            for token in tokens:
                with self.subTest(ip=ip, token=token):
                    expected = 'is in' if token in parents else 'is _not_ in'
                    self.assertEqual(
                        self.run_cgrep('-i', ip, '-t', token), ([f'{ip} {expected} {token}'], 0)
                    )

    def test_ip_token_with_definition_cycle(self):
        # a reference cycle elsewhere in the definitions doesn't break -t
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        pathlib.Path(tempdir.name, 'networks.net').write_text(
            'CYC1 = CYC2 10.9.0.0/16\nCYC2 = CYC1\nOTHER = 10.9.0.0/24\n'
        )

        self.assertEqual(
            self.run_cgrep('-d', tempdir.name, '-i', '10.9.0.1', '-t', 'OTHER'),
            (['10.9.0.1 is in OTHER'], 0),
        )

    def test_definition_cycle(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        pathlib.Path(tempdir.name, 'networks.net').write_text(
            'CYC1 = CYC2 10.9.0.0/16\nCYC2 = CYC1\nOTHER = 10.9.0.0/24\n'
        )
        pathlib.Path(tempdir.name, 'services.svc').write_text('S1 = S2 22/tcp\nS2 = S1\n')
        network_cycle = 'network token CYC1 includes itself: CYC1 -> CYC2 -> CYC1'
        service_cycle = 'service token S1 includes itself: S1 -> S2 -> S1'
        cases = [
            (['-o', 'CYC1'], network_cycle),
            (['-c', 'CYC1', 'OTHER'], network_cycle),
            (['-i', '10.9.0.1', '-t', 'CYC1'], network_cycle),
            (['-s', 'S1'], service_cycle),
            (['-p', '22', 'tcp'], service_cycle),
        ]
        for args, message in cases:
            with self.subTest(args=args):
                self.assert_error(['-d', tempdir.name, *args], message)

    def test_obj_cycle_carries_on(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        pathlib.Path(tempdir.name, 'networks.net').write_text('CYC1 = CYC1\nOTHER = 10.9.0.0/24\n')

        self.assertEqual(
            self.run_cgrep('-d', tempdir.name, '-o', 'CYC1', 'OTHER'),
            (['OTHER:', "['10.9.0.0/24']"], 1),
        )
        self.assertEqual(self.stderr, 'cgrep: network token CYC1 includes itself: CYC1 -> CYC1\n')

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

    def test_ip_parent_child_listed_twice(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        pathlib.Path(tempdir.name, 'networks.net').write_text('A = 10.0.0.0/24\nC = A A\nD = C\n')

        lines, _ = self.run_cgrep('-d', tempdir.name, '-i', '10.0.0.5')

        self.assertEqual(
            lines,
            ['Results for IP: 10.0.0.5']
            + [f"{chain}  ['10.0.0.0/24']" for chain in ('A', 'C -> A', 'D -> C -> A')],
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

    def test_print_diff_one_line_per_token(self):
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            cgrep.print_diff('10.0.0.5', ['A', 'B'], ['C', 'D'], ['E', 'F'])

        self.assertEqual(stdout.getvalue(), 'IP: 10.0.0.5\n  A\n  B\n+ C\n+ D\n- E\n- F\n')

    # Output streams.

    def test_results_on_stdout(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cgrep.main(['-d', self.defs, '-o', 'MGMT'])

        self.assertEqual(stdout.getvalue(), "MGMT:\n['10.0.0.0/24',\n '192.168.10.0/24']\n")
        self.assertEqual(stderr.getvalue(), '')
        self.assertEqual(exit_code, 0)

    def test_no_match_exit_zero(self):
        self.assertEqual(self.run_cgrep('-i', '203.0.113.1'), (['Results for IP: 203.0.113.1'], 0))
        self.assertEqual(self.stderr, '')

    def test_no_args_prints_help(self):
        # from a directory with no ./def, so no definitions can be loaded
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.chdir(self.defs):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = cgrep.main([])

        self.assertStartsWith(stdout.getvalue(), 'usage: ')
        self.assertEqual(stderr.getvalue(), '')
        self.assertEqual(exit_code, 0)

    # Lookup errors.

    def test_cmp_undefined(self):
        for tokens in (['NOPE', 'MGMT'], ['MGMT', 'NOPE']):
            with self.subTest(tokens=tokens):
                self.assert_error(['-c', *tokens], 'network token NOPE is not defined')

    def test_obj_undefined(self):
        self.assert_error(['-o', 'NOPE'], 'network token NOPE is not defined')

    def test_obj_partial_undefined(self):
        lines, exit_code = self.run_cgrep('-o', 'NOPE', 'MGMT', 'NADA')

        self.assertEqual(lines, ['MGMT:', "['10.0.0.0/24',", " '192.168.10.0/24']"])
        self.assertEqual(
            self.stderr,
            'cgrep: network token NOPE is not defined\n'
            'cgrep: network token NADA is not defined\n',
        )
        self.assertEqual(exit_code, 1)

    def test_svc_undefined(self):
        self.assert_error(['-s', 'NOPE'], 'service token NOPE is not defined')

    def test_svc_partial_undefined(self):
        lines, exit_code = self.run_cgrep('-s', 'NOPE', 'WEB')

        self.assertEqual(lines, ['WEB:', "['443/tcp',", " '80/tcp']"])
        self.assertEqual(self.stderr, 'cgrep: service token NOPE is not defined\n')
        self.assertEqual(exit_code, 1)

    def test_ip_token_undefined(self):
        self.assert_error(['-i', '10.0.0.5', '-t', 'NOPE'], 'network token NOPE is not defined')

    def test_empty_token(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        pathlib.Path(tempdir.name, 'networks.net').write_text('EMPTY =\nPARENT = EMPTY\n')

        for args in (
            ['-o', 'EMPTY'],
            ['-c', 'EMPTY', 'EMPTY'],
            ['-i', '10.0.0.5', '-t', 'EMPTY'],
            # the message names the token which is empty, not the one including it
            ['-o', 'PARENT'],
        ):
            with self.subTest(args=args):
                self.assert_error(
                    ['-d', tempdir.name, *args], 'network token EMPTY has no IP addresses'
                )

    def test_port_not_found(self):
        self.assert_error(['-p', '9999', 'tcp'], '9999/tcp is not in any service token')

    def test_port_not_a_single_number(self):
        for port in ('1024-65535', '65536', '-1', 'ssh'):
            with self.subTest(port=port):
                self.assert_error(
                    ['-p', port, 'tcp'],
                    f'PORT must be a single port number from 0 to 65535, got {port}',
                )

    def test_port_junk(self):
        self.assert_error(
            ['-p', '22/tcp', 'x'],
            'PORT must be a single port number from 0 to 65535, got 22/tcp',
        )

    def test_port_unknown_protocol(self):
        for protocol in ('x', 'tcp/udp'):
            with self.subTest(protocol=protocol):
                self.assert_error(
                    ['-p', '22', protocol], f'22/{protocol} is not in any service token'
                )

    def test_definitions_directory_missing(self):
        self.assert_error(
            ['-d', '/nonexistent', '-o', 'MGMT'],
            'definitions directory /nonexistent not found',
        )

    def test_definitions_directory_is_a_file(self):
        path = str(pathlib.Path(self.defs, 'networks.yaml'))

        self.assert_error(
            ['-d', path, '-o', 'MGMT'], f'definitions directory {path} is not a directory'
        )

    def test_definitions_nested_token_undefined(self):
        definitions = {
            'networks.yaml': (
                'networks:\n'
                '  A:\n'
                '    values:\n'
                '      - address: 10.0.0.0/24\n'
                '      - name: NOPE\n'
            ),
            'services.yaml': 'services:\n  A:\n    - port: 22\n      protocol: tcp\n    - name: NOPE\n',
        }

        for file_name, text in definitions.items():
            with self.subTest(file_name=file_name):
                tempdir = tempfile.TemporaryDirectory()
                self.addCleanup(tempdir.cleanup)
                pathlib.Path(tempdir.name, file_name).write_text(text)

                self.assertEqual(self.run_cgrep('-d', tempdir.name, '-o', 'A'), ([], 1))
                self.assertStartsWith(
                    self.stderr, f'cgrep: cannot load definitions from {tempdir.name}: '
                )
                self.assertIn('NOPE', self.stderr)

    # Usage errors.

    def test_token_without_ip(self):
        for args in (['-t', 'MGMT'], ['-t', 'MGMT', '-o', 'MGMT']):
            with self.subTest(args=args):
                self.assert_usage_error(args, '-t/--token needs -i/--ip')

    def test_ip_with_another_mode(self):
        for mode in (
            ['-c', 'MGMT', 'LEAF'],
            ['-g', '10.0.0.5', '10.0.1.10'],
            ['-o', 'MGMT'],
            ['-s', 'WEB'],
            ['-p', '22', 'tcp'],
        ):
            with self.subTest(mode=mode):
                self.assert_usage_error(
                    ['-i', '10.0.0.5', *mode], '-i/--ip can only be combined with -t/--token'
                )

    def test_ip_invalid(self):
        for args in (['-i', 'junk'], ['-i', 'junk', '-t', 'MGMT']):
            with self.subTest(args=args):
                self.assert_usage_error(args, 'argument -i/--ip: junk is an invalid ip address')


if __name__ == '__main__':
    absltest.main()
