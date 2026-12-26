# BGP Role

This page explains how to set the BGP Role of a neighbor in accordance with
[RFC9234](https://tools.ietf.org/html/rfc9234).

## Contents

- [Prerequisite](#prerequisite)
- [Configuration](#configuration)
- [Session establishment](#session-establishment)
- [Route leak prevention](#route-leak-prevention)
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

## Route leak prevention

A route from a provider, a lateral peer or a route server must not be sent to
another one of them. GoBGP marks such a route with the Only to Customer (OTC)
attribute, and uses the attribute to filter routes:

| local-role              | routes from the neighbor                                                                             | routes to the neighbor                                                    |
|-------------------------|------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------|
| `customer`, `rs-client` | OTC with the AS of the neighbor is added if there is none                                            | not sent if they have OTC                                                 |
| `provider`, `rs`        | rejected if they have OTC                                                                            | OTC with the local AS is added if there is none                           |
| `peer`                  | rejected if they have OTC with another AS, OTC with the AS of the neighbor is added if there is none | not sent if they have OTC, otherwise OTC with the local AS is added       |

This applies to IPv4 and IPv6 unicast routes only. With `strict-roles` set to
`false`, the neighbor does not need to support RFC 9234.

Set `local-role` for every provider, lateral peer and route server. GoBGP does
not add the attribute to a route from a neighbor without `local-role`. Such a
route can still be sent to a provider, unless it already has the attribute.

If you add `local-role` to a peer group, a dynamic neighbor of the group that is
already connected gets it only when it connects again.

A rejected route is not used, but `gobgp neighbor <neighbor address> adj-in`
still shows it.

GoBGP adds OTC when it receives a route, so `adj-in` also shows an OTC that the
neighbor did not send. The pre-policy messages to a [BMP](bmp.md) station do not
have it.

For example, this router has two providers. It does not send the routes from one
provider to the other, and no policy is needed for that. Its own routes are sent
to both.

```toml
[global.config]
  as = 65001
  router-id = "10.0.0.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 65002
    local-role = "customer"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.3"
    peer-as = 65003
    local-role = "customer"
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

The OTC attribute is in the attributes of a route.

```bash
$ gobgp global rib
   Network              Next Hop             AS_PATH              Age        Attrs
*> 0.0.0.0/0            10.0.0.2             65002                00:00:05   [{Origin: i} {OTC: 65002}]
```
