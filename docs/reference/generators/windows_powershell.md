# Windows PowerShell

Renders the same rules as _[Windows Advanced Firewall](windows_advfirewall.md)_ through the PowerShell NetSecurity cmdlets (`New-NetFirewallRule`, `Set-NetFirewallProfile`). The output is a `.ps1` script.

One difference: under `inet` or `inet6`, a term without an address matches that address family only. Windows Advanced Firewall renders it as `any`, which is both.

## Header Format

```yaml
targets:
    windows_powershell: [out|in] {inet|inet6|mixed} {permit|block}
```

| Option | Description | Notes |
|---|---|---|
| `out` | Outbound rules (`-Direction Outbound`). | Default. |
| `in` | Inbound rules (`-Direction Inbound`). | |
| `inet` | IPv4 only. | A term without an address renders `-RemoteAddress '0.0.0.0-255.255.255.255'`. |
| `inet6` | IPv6 only. | A term without an address renders `-RemoteAddress '::/1','8000::/1'`. |
| `mixed` | Both address families. | Default. The cmdlets take IPv4 and IPv6 addresses in one `-RemoteAddress`/`-LocalAddress` list. |
| `permit`, `block` | The default action for this direction, on all profiles. | Optional. Renders `Set-NetFirewallProfile -All -DefaultInboundAction` (or `-DefaultOutboundAction`). Without it, the host's default is unchanged. |

As on Windows Advanced Firewall, a `block` default is the way to express default deny: block rules take precedence over allow rules, so a final deny-all term would block the traffic the earlier terms allow.

## Term Format

### Common tokens

These tokens are included from the _[Common](common.md)_ page.

!!! warning "Not supported on Windows PowerShell"
    Windows PowerShell doesn't support `source-exclude`, `destination-exclude` or `verbatim`. A term that uses any of them raises an error.

--8<-- "docs/reference/generators/common.md:common-tokens"

### Windows-specific tokens

| Token | Description | Rendered as |
|---|---|---|
| `windows-program` | Only match traffic of this executable (full path). | `-Program '<path>'` |
| `windows-service` | Only match traffic of this service (short name). | `-Service '<name>'` |
| `windows-rpc` | `dynamic`: the dynamic port RPC assigned to the rule's program or service, in whatever range the host uses. `epmap`: the RPC endpoint mapper. Inbound `tcp` only, and in place of `destination-port`. | `-LocalPort RPC`, `-LocalPort RPCEPMap` |
| `windows-profile` | One or more of `domain`, `private`, `public`: the firewall profiles the rule is in. Without it, all. | `-Profile Domain,Private` |
| `icmp-code` | With a single `icmp-type`. | `-IcmpType '3:4'` |

The same `svchost.exe` and HTTP.sys caveats as on _[Windows Advanced Firewall](windows_advfirewall.md#windows-specific-tokens)_ apply.

### How tokens are rendered

* Each term becomes one `New-NetFirewallRule` per protocol, with `-DisplayName` `<first letter of direction>_<term>`, e.g. `i_allow-ssh`.
* Every rule of a policy is created in the group `aerleon-<policy file name>`. The script starts by removing that group, so running it again replaces the policy's rules instead of adding a second copy. The removal is emitted once per policy, so two filters in the same direction do not clear each other's rules.
* A term's comment becomes the rule's `-Description`, so a rule on the host can be traced back to its term. It is written on one line, with `/` for `|`, which Windows does not accept there.
* Address and port lists are native cmdlet arguments.
* A rule without an address matches both IPv4 and IPv6, so the address family of the filter is rendered as addresses. All of one family is written as in the table above: `New-NetFirewallRule` stores `0.0.0.0/0` as the address `0.0.0.0`, which matches no traffic, and rejects `::/0`.
* Only the address families that the filter, the protocol and both address lists have in common are rendered. A term with none is left out with a warning.

## Actions

| Action | Rendered as | Notes |
|---|---|---|
| `accept` | `-Action Allow` | |
| `deny`, `reject` | `-Action Block` | |

## Output

Each policy file renders to one file with the same name and a `.ps1` extension, so `sample.yaml` renders `sample.ps1`. Comments use `#`. A file with non-ASCII text (from a comment, for example) starts with a UTF-8 byte order mark, because Windows PowerShell 5.1 reads a script without one in the system's ANSI code page. The script does not stop at a rule that Windows rejects: the error is printed and the remaining rules are still created.
