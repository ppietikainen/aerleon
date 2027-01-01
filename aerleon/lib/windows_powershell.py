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
#
"""Windows Firewall policy generator using the PowerShell NetSecurity cmdlets.

Writes the same rules as windows_advfirewall, through New-NetFirewallRule
instead of netsh, so the output is a PowerShell script rather than a batch
file. Every rule is tagged with a per-policy group, and the script first
removes that group, so running it again replaces the policy instead of adding
a second copy of it.
"""

import os
import re

from absl import logging

from aerleon.lib import aclgenerator, windows
from aerleon.lib.nacaddr import IPv4, IPv6

# PowerShell ends a single-quoted string at any of these, not only at '.
_SINGLE_QUOTES = re.compile("['\u2018\u2019\u201a\u201b]")

# Every address of one family, by IP version. The cmdlet stores 0.0.0.0/0 as
# the address 0.0.0.0, which matches no traffic, and rejects ::/0.
_ALL_OF_FAMILY = {
    4: ['0.0.0.0-255.255.255.255'],
    6: ['::/1', '8000::/1'],
}


def _Quote(value) -> str:
    """Single-quote a PowerShell string literal."""
    return "'" + _SINGLE_QUOTES.sub(r'\g<0>\g<0>', str(value)) + "'"


def _QuoteList(values) -> str:
    return ','.join(_Quote(v) for v in values)


def _AddressList(addrs: list[IPv4 | IPv6]) -> str:
    """Quoted address list; host prefixes are written as bare addresses, the
    form Get-NetFirewallAddressFilter reports them in."""
    values = []
    for a in addrs:
        if a.prefixlen == 0:
            values.extend(_ALL_OF_FAMILY[a.version])
        elif a.prefixlen == a.max_prefixlen:
            values.append(str(a.network_address))
        else:
            values.append(str(a))
    return _QuoteList(dict.fromkeys(values))


class Term(windows.Term):
    """Generate one New-NetFirewallRule command per protocol of a term."""

    _PLATFORM = 'windows_powershell'

    _ACTION_TABLE = {
        'accept': 'Allow',
        'deny': 'Block',
        'reject': 'Block',
    }

    _DIRECTION_TABLE = {
        'in': 'Inbound',
        'out': 'Outbound',
    }

    # windows-rpc values, as -LocalPort keywords.
    _RPC_TABLE = {
        'dynamic': 'RPC',
        'epmap': 'RPCEPMap',
    }

    # windows-profile values, as -Profile names them.
    _PROFILE_TABLE = {
        'domain': 'Domain',
        'private': 'Private',
        'public': 'Public',
    }

    # Protocols New-NetFirewallRule takes by name; anything else goes by number.
    _PROTOCOL_TABLE = {
        'tcp': 'TCP',
        'udp': 'UDP',
        'icmp': 'ICMPv4',
        'icmpv6': 'ICMPv6',
        'any': 'Any',
    }

    # IP versions a rule can match, by the filter's address family.
    _AF_VERSIONS = {
        'inet': {4},
        'inet6': {6},
        'mixed': {4, 6},
    }

    # Protocols that exist in one address family only.
    _PROTOCOL_VERSIONS = {
        'icmp': {4},
        'icmpv6': {6},
    }

    # Set by the generator; the group the policy's rules are created in.
    group = None

    def _HandleIcmpTypes(
        self, icmp_types: list[str], protocols: list[str]
    ) -> tuple[list[str], list[str]]:
        types = []
        if icmp_types:
            types = [str(t) for t in self.NormalizeIcmpTypes(icmp_types, protocols, self.af)]
            # Policy validation allows icmp-code with a single icmp-type only.
            if self.term.icmp_code:
                types = [f'{t}:{code}' for t in types for code in sorted(self.term.icmp_code)]
        return types, protocols

    def _HandlePorts(
        self, src_ports: list[tuple[int, int]], dst_ports: list[tuple[int, int]]
    ) -> tuple[list[list[str]], list[list[str]]]:
        return [self._PortList(src_ports)], [self._PortList(dst_ports)]

    @staticmethod
    def _PortList(ports: list[tuple[int, int]]) -> list[str]:
        return [str(start) if start == end else f'{start}-{end}' for start, end in ports]

    def _CartesianProduct(
        self,
        src_addr: list[IPv4 | IPv6],
        dst_addr: list[IPv4 | IPv6],
        protocol: list[str],
        icmp_types: list[str],
        src_port: list[list[str]],
        dst_port: list[list[str]],
        ret_str: list[str],
    ) -> None:
        # The cmdlet takes address and port lists, so each protocol is one rule.
        # Addresses come from the term: src_addr and dst_addr hold 0.0.0.0/0 for
        # a term without any, which does not tell IPv4 only from both families.
        direction = self.filter.lower()
        if direction == 'in':
            local_addr, remote_addr = self.term.destination_address, self.term.source_address
            local_port, remote_port = dst_port[0], src_port[0]
        elif direction == 'out':
            local_addr, remote_addr = self.term.source_address, self.term.destination_address
            local_port, remote_port = src_port[0], dst_port[0]
        else:
            raise aclgenerator.UnsupportedFilterError(
                f'Unrecognized windows_powershell direction: {self.filter}'
            )

        commands = [
            self._ComposeRule(
                direction, proto, local_addr, remote_addr, local_port, remote_port, icmp_types
            )
            for proto in protocol
        ]
        ret_str.extend(command for command in dict.fromkeys(commands) if command)

    def _AddressAtoms(
        self, proto: str, local_addr: list[IPv4 | IPv6], remote_addr: list[IPv4 | IPv6]
    ) -> list[str] | None:
        """The address parameters of a rule, or None if it can match no traffic.

        Only the families the filter, the protocol and both address lists have in
        common are rendered. New-NetFirewallRule itself has no address family: a
        rule without an address matches IPv4 and IPv6.
        """
        versions = self._AF_VERSIONS[self.af] & self._PROTOCOL_VERSIONS.get(proto, {4, 6})
        for addrs in (local_addr, remote_addr):
            if addrs:
                versions = versions & {a.version for a in addrs}
        if not versions:
            return None

        atoms = []
        for param, addrs in (('-LocalAddress', local_addr), ('-RemoteAddress', remote_addr)):
            addrs = [a for a in addrs if a.version in versions]
            # A list that is all of every family left is the cmdlet default, Any.
            if addrs and {a.version for a in addrs if a.prefixlen == 0} != versions:
                atoms.append(f'{param} {_AddressList(addrs)}')
        if not atoms and len(versions) == 1 and proto not in self._PROTOCOL_VERSIONS:
            (version,) = versions
            atoms.append(f'-RemoteAddress {_QuoteList(_ALL_OF_FAMILY[version])}')
        return atoms

    def _ComposeRule(
        self,
        direction: str,
        proto: str,
        local_addr: list[IPv4 | IPv6],
        remote_addr: list[IPv4 | IPv6],
        local_port: list[str],
        remote_port: list[str],
        icmp_types: list[str],
    ) -> str | None:
        if (local_port or remote_port) and proto not in ('tcp', 'udp'):
            raise aclgenerator.UnsupportedFilterError(
                f'Term {self.term.name}: ports may only be used with tcp or udp'
                f' in {self._PLATFORM}, not {proto}'
            )

        address_atoms = self._AddressAtoms(proto, local_addr, remote_addr)
        if address_atoms is None:
            logging.warning(
                'Term %s will not be rendered for %s in %s: its addresses have no'
                ' address family in common with each other and the %s filter.',
                self.term.name,
                proto,
                self._PLATFORM,
                self.af,
            )
            return None

        atoms = [f'-DisplayName {_Quote(self.term_name)}']
        if self.group:
            atoms.append(f'-Group {_Quote(self.group)}')
        atoms.append(f'-Direction {self._DIRECTION_TABLE[direction]}')
        atoms.append(f'-Protocol {self._Protocol(proto)}')
        if icmp_types:
            atoms.append(f'-IcmpType {_QuoteList(icmp_types)}')
        atoms.extend(address_atoms)
        rpc = self._RpcKeyword(direction, proto, local_port)
        if rpc:
            atoms.append(f'-LocalPort {rpc}')
        elif local_port:
            atoms.append(f'-LocalPort {_QuoteList(local_port)}')
        if remote_port:
            atoms.append(f'-RemotePort {_QuoteList(remote_port)}')
        if self.term.windows_program:
            atoms.append(f'-Program {_Quote(self.term.windows_program)}')
        if self.term.windows_service:
            atoms.append(f'-Service {_Quote(self.term.windows_service)}')
        if self.term.windows_profile:
            profiles = [self._PROFILE_TABLE[p] for p in self._Profiles()]
            atoms.append(f'-Profile {",".join(profiles)}')
        atoms.append(f'-Action {self._ACTION_TABLE[self.term.action[0]]}')
        if self.term.comment:
            # One line, whatever the layout of the comment in the policy.
            description = ' '.join(' '.join(self.term.comment).split())
            # Windows separates the fields of a stored rule with | and rejects a
            # rule that has one in its description.
            description = description.replace('|', '/')
            atoms.append(f'-Description {_Quote(description)}')

        return 'New-NetFirewallRule ' + ' '.join(atoms) + ' | Out-Null'

    def _RpcKeyword(self, direction: str, proto: str, local_port: list[str]) -> str | None:
        """The -LocalPort keyword for windows-rpc, or None without it.

        RPC is the dynamic port RPC assigned to the rule's program or service
        (whatever range the host uses), RPCEPMap the endpoint mapper. Both are
        inbound TCP local ports, and the keyword is the whole port list, so a
        term with windows-rpc names no destination-port.
        """
        value = self.term.windows_rpc
        if not value:
            return None
        if value not in self._RPC_TABLE:
            raise aclgenerator.UnsupportedFilterError(
                f'Term {self.term.name}: windows-rpc must be one of'
                f' {", ".join(sorted(self._RPC_TABLE))}, not {value}'
            )
        if direction != 'in' or proto != 'tcp':
            raise aclgenerator.UnsupportedFilterError(
                f'Term {self.term.name}: windows-rpc applies to inbound tcp only'
            )
        if local_port:
            raise aclgenerator.UnsupportedFilterError(
                f'Term {self.term.name}: windows-rpc replaces the port list;'
                ' remove destination-port'
            )
        return self._RPC_TABLE[value]

    def _Protocol(self, proto: str) -> str:
        if proto in self._PROTOCOL_TABLE:
            return self._PROTOCOL_TABLE[proto]
        if proto in self.PROTO_MAP:
            return str(self.PROTO_MAP[proto])
        return str(proto)


class WindowsPowerShell(windows.WindowsGenerator):
    """Generates a PowerShell script of NetSecurity firewall rules."""

    _PLATFORM = 'windows_powershell'
    _TERM = Term

    def _BuildTokens(self) -> tuple[set[str], dict[str, set[str]]]:
        supported_tokens, supported_sub_tokens = super()._BuildTokens()
        # The RPC port keywords are New-NetFirewallRule's; the other Windows
        # generators reject windows-rpc rather than render the term unscoped.
        # Likewise icmp-code.
        supported_tokens |= {'windows_rpc', 'icmp_code'}
        return supported_tokens, supported_sub_tokens

    SUFFIX = '.ps1'
    _COMMENT_PREFIX = '#'

    _DEFAULT_ACTIONS = ('permit', 'block')
    _DEFAULT_ACTION_PARAM = {
        'in': 'DefaultInboundAction',
        'out': 'DefaultOutboundAction',
    }

    def _TranslatePolicy(self, pol, exp_info: int) -> None:
        super()._TranslatePolicy(pol, exp_info)
        name = os.path.splitext(os.path.basename(pol.filename or ''))[0] or 'policy'
        self.group = f'aerleon-{name}'
        for *_, terms in self.windows_policies:
            for term in terms:
                term.group = self.group
        # Once per policy, not per filter: a second filter in the same
        # direction must not remove the rules the first one just added.
        self._RENDER_PREFIX = '\n'.join(
            [
                '# Remove the rules a previous run of this policy created.',
                f'Get-NetFirewallRule -Group {_Quote(self.group)} -ErrorAction SilentlyContinue'
                ' | Remove-NetFirewallRule',
            ]
        )

    def __str__(self) -> str:
        text = super().__str__()
        # Windows PowerShell 5.1 reads a script without a byte order mark in the
        # system's ANSI code page, where a byte of a UTF-8 character can be a quote.
        return text if text.isascii() else '\ufeff' + text

    def _HandleDefaultAction(self, header, default_action: str, target: list[str]) -> None:
        direction = header.FilterName(self._PLATFORM).lower()
        param = self._DEFAULT_ACTION_PARAM.get(direction)
        if param is None:
            raise aclgenerator.UnsupportedFilterError(
                f'Unrecognized windows_powershell direction: {direction}'
            )
        value = 'Block' if default_action == 'block' else 'Allow'
        # Applies to every profile, as the generated rules do.
        target.append(f'Set-NetFirewallProfile -All -{param} {value}')
