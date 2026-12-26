# BGP Role

This page explains how to set the BGP Role of a neighbor in accordance with
[RFC9234](https://tools.ietf.org/html/rfc9234).

## Contents

- [Prerequisite](#prerequisite)
- [Configuration](#configuration)
- [Session establishment](#session-establishment)
- [Verification](#verification)

## Prerequisite

Assumed that you finished [Getting Started](getting-started.md).

## Configuration

`local-role` is the role of the local AS on the session with the neighbor.

| local-role  | local AS                             | role of the neighbor |
|-------------|--------------------------------------|----------------------|
| `provider`  | transit provider of the neighbor     | `customer`           |
| `customer`  | transit customer of the neighbor     | `provider`           |
| `peer`      | lateral peer of the neighbor         | `peer`               |
| `rs`        | route server, neighbor is its client | `rs-client`          |
| `rs-client` | client of the route server           | `rs`                 |

```toml
[global.config]
  as = 65001
  router-id = "10.0.0.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 65002
    local-role = "customer"
```

A [peer group](peer-group.md) can set `local-role` for its members. The role
can also be set with the CLI:

```bash
$ gobgp neighbor add 10.0.0.2 as 65002 local-role customer
```

A role can be set only on an eBGP session. GoBGP does not accept it for an iBGP
peer, or for a peer in the same confederation. An
[unnumbered](unnumbered-bgp.md) neighbor does not need `peer-as`. If its OPEN
message then has an AS that is not external, the session is rejected.

A session has one role for all its routes. Do not set `local-role` if the
relationship depends on the prefix, for example if the neighbor is a transit
provider for some prefixes and a lateral peer for others.

## Session establishment

GoBGP sends its role to the neighbor in the OPEN message. If the neighbor sends
a role too, the two roles must be a pair in the table above. Otherwise the
session is rejected with the Role Mismatch notification (code 2, subcode 11).

The session is also rejected if the neighbor sends no role, because it does not
support RFC 9234 or because its role is not configured. This is the strict mode
of RFC 9234, and it is on by default. To accept such a neighbor, set
`strict-roles` to `false`. GoBGP then uses the role in the local configuration:

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 65002
    local-role = "customer"
    strict-roles = false
```

With the CLI, write `loose` after the role:

```bash
$ gobgp neighbor add 10.0.0.2 as 65002 local-role customer loose
```

## Verification

`gobgp neighbor` shows the roles that were sent and received.

```bash
$ gobgp neighbor 10.0.0.2
BGP neighbor is 10.0.0.2, remote AS 65002
...(snip)...
  Neighbor capabilities:
...(snip)...
    role:	advertised and received
      Local: customer
      Remote: provider
...(snip)...
```
