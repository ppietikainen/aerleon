# Copyright 2026 Aerleon Project Authors.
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
"""Unittest for windows_powershell rendering module."""

from absl.testing import absltest

from aerleon.lib import aclgenerator, naming, policy, windows_powershell
from aerleon.lib import yaml as yaml_frontend
from tests.regression_utils import capture

HEADER_IN = """
header {
  comment:: "inbound test acl"
  target:: windows_powershell in
}
"""

HEADER_IN_BLOCK = """
header {
  comment:: "inbound default deny"
  target:: windows_powershell in block
}
"""

HEADER_IN_INET = """
header {
  target:: windows_powershell in inet
}
"""

HEADER_IN_INET6 = """
header {
  target:: windows_powershell in inet6
}
"""

HEADER_OUT = """
header {
  comment:: "outbound test acl"
  target:: windows_powershell out
}
"""

HEADER_OUT_PERMIT = """
header {
  target:: windows_powershell out permit
}
"""

TERM_SSH = """
term allow-ssh {
  comment:: "it's the management network"
  source-address:: MGMT
  destination-port:: SSH
  protocol:: tcp
  action:: accept
}
"""

TERM_DNS_OUT = """
term allow-dns {
  destination-address:: RESOLVERS
  destination-port:: DNS
  protocol:: udp
  action:: accept
}
"""

TERM_MULTIPROTO = """
term allow-rdp {
  source-address:: MGMT
  destination-port:: RDP
  protocol:: tcp udp
  action:: accept
}
"""

TERM_ICMP = """
term allow-icmp {
  protocol:: icmp
  action:: accept
}
"""

TERM_ICMP_TYPES = """
term allow-echo {
  protocol:: icmp
  icmp-type:: echo-request echo-reply
  action:: accept
}
"""

TERM_ICMPV6_TYPES = """
term allow-ndp {
  protocol:: icmpv6
  icmp-type:: neighbor-solicit neighbor-advertisement
  action:: accept
}
"""

TERM_MISCPROTO = """
term deny-vrrp {
  protocol:: vrrp
  action:: deny
}
"""

TERM_PROGRAM = """
term allow-ssh-sshd {
  destination-port:: SSH
  protocol:: tcp
  windows-program:: "C:\\Program Files\\OpenSSH\\sshd.exe"
  action:: accept
}
"""

TERM_SERVICE = """
term allow-rdp-termservice {
  destination-port:: RDP
  protocol:: tcp
  windows-service:: TermService
  action:: accept
}
"""

TERM_RPC = """
term allow-dfsr-rpc {
  protocol:: tcp
  windows-rpc:: dynamic
  windows-service:: Dfsr
  action:: accept
}
"""

TERM_EPMAP = """
term allow-epmap {
  protocol:: tcp
  windows-rpc:: epmap
  windows-service:: RpcSs
  action:: accept
}
"""

TERM_RPC_WITH_PORT = """
term allow-rpc-port {
  destination-port:: SSH
  protocol:: tcp
  windows-rpc:: dynamic
  action:: accept
}
"""

TERM_RPC_UDP = """
term allow-rpc-udp {
  protocol:: udp
  windows-rpc:: dynamic
  action:: accept
}
"""

TERM_RPC_BAD = """
term allow-rpc-bad {
  protocol:: tcp
  windows-rpc:: rpcss
  action:: accept
}
"""

TERM_PROFILE = """
term allow-ssh-profile {
  destination-port:: SSH
  protocol:: tcp
  windows-profile:: private domain
  action:: accept
}
"""

TERM_SSH_PLAIN = TERM_PROFILE.replace("  windows-profile:: private domain\n", "")

TERM_PROFILE_BAD = """
term allow-ssh-profile {
  destination-port:: SSH
  protocol:: tcp
  windows-profile:: work
  action:: accept
}
"""

TERM_ICMP_CODE = """
term allow-frag-needed {
  protocol:: icmp
  icmp-type:: unreachable
  icmp-code:: 4
  action:: accept
}
"""

YAML_PROGRAM = """
filters:
- header:
    targets:
      windows_powershell: in
  terms:
  - name: allow-ssh-sshd
    destination-port: SSH
    protocol: tcp
    windows-program: 'C:\\Program Files\\OpenSSH\\sshd.exe'
    windows-service: sshd
    action: accept
"""

TERM_ANY = """
term allow-any {
  action:: accept
}
"""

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
    'windows_profile',
    'windows_program',
    'windows_rpc',
    'windows_service',
}

EXP_INFO = 2


class WindowsPowerShellTest(absltest.TestCase):
    def setUp(self):
        super().setUp()
        self.naming = naming.Naming()
        self.naming._ParseLine('MGMT = 192.0.2.0/24 2001:db8::/64', 'networks')
        self.naming._ParseLine('MGMT4 = 192.0.2.0/24', 'networks')
        self.naming._ParseLine('MGMT6 = 2001:db8::/64', 'networks')
        self.naming._ParseLine('ALL4 = 0.0.0.0/0', 'networks')
        self.naming._ParseLine('ALL6 = ::/0', 'networks')
        self.naming._ParseLine('RESOLVERS = 198.51.100.53/32 2001:db8::53/128', 'networks')
        self.naming._ParseLine('SSH = 22/tcp', 'services')
        self.naming._ParseLine('DNS = 53/udp', 'services')
        self.naming._ParseLine('RDP = 3389/tcp 3389/udp', 'services')

    def _Render(self, text, filename='host1.pol'):
        acl = windows_powershell.WindowsPowerShell(
            policy.ParsePolicy(text, self.naming, filename=filename), EXP_INFO
        )
        return str(acl)

    def _Rules(self, text):
        return [
            line
            for line in self._Render(text).splitlines()
            if line.startswith('New-NetFirewallRule')
        ]

    @capture.stdout
    def testPolicy(self):
        print(
            self._Render(
                HEADER_IN_BLOCK
                + TERM_ICMP
                + TERM_ICMPV6_TYPES
                + TERM_SSH
                + TERM_MULTIPROTO
                + TERM_MISCPROTO
                + HEADER_OUT
                + TERM_DNS_OUT
                + TERM_ANY
            )
        )

    def testInboundAddressesAreRemote(self):
        rules = self._Rules(HEADER_IN + TERM_SSH)
        self.assertEqual(len(rules), 1, rules)
        self.assertIn("-Direction Inbound -Protocol TCP", rules[0])
        self.assertIn("-RemoteAddress '192.0.2.0/24','2001:db8::/64' -LocalPort '22'", rules[0])

    def testOutboundAddressesAreRemote(self):
        rules = self._Rules(HEADER_OUT + TERM_DNS_OUT)
        # Host prefixes are written as bare addresses.
        self.assertIn("-RemoteAddress '198.51.100.53','2001:db8::53' -RemotePort '53'", rules[0])
        self.assertNotIn('-LocalAddress', rules[0])

    def testOneRulePerProtocol(self):
        rules = self._Rules(HEADER_IN + TERM_MULTIPROTO)
        self.assertEqual(len(rules), 2, rules)
        self.assertIn('-Protocol TCP', rules[0])
        self.assertIn('-Protocol UDP', rules[1])

    def testAnyAddressIsOmitted(self):
        rules = self._Rules(HEADER_OUT + TERM_ANY)
        self.assertNotIn('Address', rules[0])
        self.assertIn('-Protocol Any', rules[0])

    def testInetWithoutAddressIsIpv4Only(self):
        """New-NetFirewallRule has no address family: no address is both."""
        (rule,) = self._Rules(HEADER_IN_INET + TERM_SSH_PLAIN)
        self.assertIn("-RemoteAddress '0.0.0.0-255.255.255.255'", rule)
        (rule,) = self._Rules(HEADER_IN_INET6 + TERM_SSH_PLAIN)
        self.assertIn("-RemoteAddress '::/1','8000::/1'", rule)
        (rule,) = self._Rules(HEADER_IN + TERM_SSH_PLAIN)
        self.assertNotIn('Address', rule)

    def testFilterFamilySelectsAddresses(self):
        (rule,) = self._Rules(HEADER_IN_INET + TERM_SSH)
        self.assertIn("-RemoteAddress '192.0.2.0/24' -LocalPort", rule)
        (rule,) = self._Rules(HEADER_IN_INET6 + TERM_SSH)
        self.assertIn("-RemoteAddress '2001:db8::/64' -LocalPort", rule)

    def testTermWithoutAnAddressInTheFamilyIsNotRendered(self):
        """Dropping the address parameter instead would open the rule to all."""
        with self.assertLogs(level='WARNING') as logs:
            rules = self._Rules(HEADER_IN_INET + TERM_SSH.replace('MGMT', 'MGMT6'))
        self.assertEqual(rules, [])
        self.assertIn('allow-ssh', logs.output[0])

    def testOnlyTheCommonFamilyIsRendered(self):
        term = TERM_SSH.replace('  protocol::', '  destination-address:: MGMT6\n  protocol::')
        (rule,) = self._Rules(HEADER_IN + term)
        self.assertIn("-LocalAddress '2001:db8::/64' -RemoteAddress '2001:db8::/64' ", rule)
        self.assertEqual(self._Rules(HEADER_IN + term.replace(':: MGMT\n', ':: MGMT4\n')), [])

    def testAllOfOneFamily(self):
        """0.0.0.0/0 is stored as the address 0.0.0.0, which matches nothing."""
        for token, expected in (
            ('ALL4', "-RemoteAddress '0.0.0.0-255.255.255.255' "),
            ('ALL6', "-RemoteAddress '::/1','8000::/1' "),
            ('ALL4 MGMT6', "-RemoteAddress '0.0.0.0-255.255.255.255','2001:db8::/64' "),
        ):
            (rule,) = self._Rules(HEADER_IN + TERM_SSH.replace('MGMT', token))
            self.assertIn(expected, rule)
        (rule,) = self._Rules(HEADER_IN + TERM_SSH.replace('MGMT', 'ALL4 ALL6'))
        self.assertNotIn('Address', rule)

    def testIcmpIsOneFamily(self):
        (rule,) = self._Rules(HEADER_IN_INET + TERM_ICMP)
        self.assertNotIn('Address', rule)
        mixed = TERM_SSH.replace('protocol:: tcp', 'protocol:: icmp icmpv6').replace(
            'destination-port:: SSH', ''
        )
        icmp, icmpv6 = self._Rules(HEADER_IN + mixed)
        self.assertIn("-Protocol ICMPv4 -RemoteAddress '192.0.2.0/24' -", icmp)
        self.assertIn("-Protocol ICMPv6 -RemoteAddress '2001:db8::/64' -", icmpv6)

    def testIcmpTypes(self):
        rules = self._Rules(HEADER_IN + TERM_ICMP_TYPES)
        self.assertIn("-Protocol ICMPv4 -IcmpType '0','8'", rules[0])

    def testIcmpv6TypesUnderMixed(self):
        rules = self._Rules(HEADER_IN + TERM_ICMPV6_TYPES)
        self.assertIn("-Protocol ICMPv6 -IcmpType '135','136'", rules[0])

    def testInet6DropsIcmp(self):
        rules = self._Rules(HEADER_IN_INET6 + TERM_ICMP + TERM_ICMPV6_TYPES)
        self.assertEqual(len(rules), 1, rules)
        self.assertIn('ICMPv6', rules[0])

    def testMiscProtocolByNumber(self):
        rules = self._Rules(HEADER_IN + TERM_MISCPROTO)
        self.assertIn('-Protocol 112 -Action Block', rules[0])

    def testDescriptionQuoting(self):
        rules = self._Rules(HEADER_IN + TERM_SSH)
        self.assertIn("-Description 'it''s the management network'", rules[0])

    def testEveryPowerShellQuoteIsDoubled(self):
        """PowerShell ends a '-string at a typographic quote as well."""
        term = TERM_SSH.replace("it's", 'it\u2019s \u2018a\u2019 \u201ab\u201b')
        (rule,) = self._Rules(HEADER_IN + term)
        self.assertIn(
            "-Description 'it\u2019\u2019s \u2018\u2018a\u2019\u2019 \u201a\u201ab\u201b\u201b the",
            rule,
        )

    def testByteOrderMarkOnlyWhenNeeded(self):
        """Windows PowerShell 5.1 takes a script without one for ANSI."""
        self.assertTrue(self._Render(HEADER_IN + TERM_SSH).isascii())
        text = self._Render(HEADER_IN + TERM_SSH.replace("it's", '\u0110okovi\u0107'))
        self.assertTrue(text.startswith('\ufeff#'), text[:20])
        self.assertEqual(text.count('\ufeff'), 1)

    def testDescriptionIsOneLine(self):
        (rule,) = self._Rules(HEADER_IN + TERM_SSH.replace("it's the", "it's\n   the"))
        self.assertTrue(rule.endswith("-Description 'it''s the management network' | Out-Null"))

    def testDescriptionHasNoPipe(self):
        """Windows rejects a rule with | in its description."""
        (rule,) = self._Rules(HEADER_IN + TERM_SSH.replace("it's", 'ssh | sftp,'))
        self.assertIn("-Description 'ssh / sftp, the management network'", rule)

    def testDefaultActions(self):
        text = self._Render(HEADER_IN_BLOCK + TERM_SSH + HEADER_OUT_PERMIT + TERM_ANY)
        self.assertIn('Set-NetFirewallProfile -All -DefaultInboundAction Block', text)
        self.assertIn('Set-NetFirewallProfile -All -DefaultOutboundAction Allow', text)

    def testGroupFromFilename(self):
        text = self._Render(HEADER_IN + TERM_SSH, filename='policies/pol/web-01.example.com.yaml')
        self.assertIn("-Group 'aerleon-web-01.example.com'", text)

    def testGroupClearedOncePerPolicy(self):
        """Two filters in one direction must not clear each other's rules."""
        lines = self._Render(
            HEADER_IN + TERM_SSH + HEADER_IN_INET6 + TERM_ICMPV6_TYPES
        ).splitlines()
        removes = [i for i, line in enumerate(lines) if 'Remove-NetFirewallRule' in line]
        rules = [i for i, line in enumerate(lines) if line.startswith('New-NetFirewallRule')]
        self.assertEqual(len(removes), 1, lines)
        self.assertLess(removes[0], rules[0])

    def testNoBatchCommentLeader(self):
        """':' is not a comment in PowerShell (#495)."""
        text = self._Render(HEADER_IN + TERM_SSH)
        self.assertFalse([line for line in text.splitlines() if line.startswith(':')], text)

    def testProgram(self):
        rules = self._Rules(HEADER_IN + TERM_PROGRAM)
        self.assertIn("-Program 'C:\\Program Files\\OpenSSH\\sshd.exe'", rules[0])
        self.assertNotIn('-Service', rules[0])

    def testService(self):
        rules = self._Rules(HEADER_IN + TERM_SERVICE)
        self.assertIn("-Service 'TermService'", rules[0])
        self.assertNotIn('-Program', rules[0])

    def testProgramAndServiceFromYaml(self):
        pol = yaml_frontend.ParsePolicy(YAML_PROGRAM, filename='h.yaml', definitions=self.naming)
        text = str(windows_powershell.WindowsPowerShell(pol, EXP_INFO))
        self.assertIn("-Program 'C:\\Program Files\\OpenSSH\\sshd.exe' -Service 'sshd'", text)

    def testRpcDynamic(self):
        """RPC is whatever port RPC gave the service, in the host's range."""
        (rule,) = self._Rules(HEADER_IN + TERM_RPC)
        self.assertIn("-LocalPort RPC -Service 'Dfsr'", rule)

    def testRpcEndpointMapper(self):
        (rule,) = self._Rules(HEADER_IN + TERM_EPMAP)
        self.assertIn('-LocalPort RPCEPMap', rule)

    def testRpcFromYaml(self):
        pol = yaml_frontend.ParsePolicy(
            YAML_PROGRAM.replace('destination-port: SSH', 'windows-rpc: dynamic'),
            filename='h.yaml',
            definitions=self.naming,
        )
        text = str(windows_powershell.WindowsPowerShell(pol, EXP_INFO))
        self.assertIn("-LocalPort RPC -Program", text)

    def testRpcRejectsAPortList(self):
        """The keyword is the whole port list: both would be ambiguous."""
        self.assertRaises(
            aclgenerator.UnsupportedFilterError, self._Render, HEADER_IN + TERM_RPC_WITH_PORT
        )

    def testRpcIsInboundTcpOnly(self):
        self.assertRaises(
            aclgenerator.UnsupportedFilterError, self._Render, HEADER_IN + TERM_RPC_UDP
        )
        self.assertRaises(aclgenerator.UnsupportedFilterError, self._Render, HEADER_OUT + TERM_RPC)

    def testRpcRejectsAnUnknownValue(self):
        self.assertRaises(
            aclgenerator.UnsupportedFilterError, self._Render, HEADER_IN + TERM_RPC_BAD
        )

    def testProfile(self):
        (rule,) = self._Rules(HEADER_IN + TERM_PROFILE)
        self.assertIn('-Profile Domain,Private -Action', rule)

    def testNoProfileIsEveryProfile(self):
        self.assertNotIn('-Profile', self._Rules(HEADER_IN + TERM_SSH)[0])

    def testProfileFromYaml(self):
        for value, expected in (('public', 'Public'), ('[Domain, public]', 'Domain,Public')):
            pol = yaml_frontend.ParsePolicy(
                YAML_PROGRAM.replace(
                    'protocol: tcp', f'protocol: tcp\n    windows-profile: {value}'
                ),
                filename='h.yaml',
                definitions=self.naming,
            )
            text = str(windows_powershell.WindowsPowerShell(pol, EXP_INFO))
            self.assertIn(f'-Profile {expected} -Action', text)

    def testProfileRejectsAnUnknownValue(self):
        self.assertRaises(
            aclgenerator.UnsupportedFilterError, self._Render, HEADER_IN + TERM_PROFILE_BAD
        )

    def testTermsDifferingInProfileAreNotEqual(self):
        pol = policy.ParsePolicy(
            HEADER_IN + TERM_PROFILE + TERM_PROFILE.replace('private domain', 'public'),
            self.naming,
        )
        first, second = pol.filters[0][1]
        self.assertNotEqual(first, second)
        self.assertNotIn(second, first)

    def testScopedTermDoesNotShadeAnother(self):
        unscoped = TERM_SERVICE.replace('  windows-service:: TermService\n', '')
        for first, second, shaded in (
            (TERM_SERVICE, TERM_SERVICE.replace('TermService', 'Other'), False),
            (TERM_SERVICE, unscoped, False),
            (unscoped, TERM_SERVICE, True),
            (TERM_PROFILE, TERM_PROFILE.replace('private domain', 'domain'), True),
            (TERM_PROFILE, TERM_PROFILE.replace('private domain', 'Domain'), True),
            (TERM_PROFILE, TERM_SSH_PLAIN, False),
            (TERM_SSH_PLAIN, TERM_PROFILE, True),
        ):
            a, b = policy.ParsePolicy(HEADER_IN + first + second, self.naming).filters[0][1]
            self.assertEqual(b in a, shaded, f'{a}\n{b}')

    def testIcmpCode(self):
        (rule,) = self._Rules(HEADER_IN + TERM_ICMP_CODE)
        self.assertIn("-Protocol ICMPv4 -IcmpType '3:4'", rule)

    def testBuildTokens(self):
        acl = windows_powershell.WindowsPowerShell(
            policy.ParsePolicy(HEADER_IN + TERM_SSH, self.naming), EXP_INFO
        )
        st, _ = acl._BuildTokens()
        self.assertEqual(st, SUPPORTED_TOKENS)


if __name__ == '__main__':
    absltest.main()
