# Peer Group

This page explains how to configure the Peer Group features.
With Peer Group, you can set the same configuration to multiple peers.

## Contents

- [Prerequisite](#prerequisite)
- [Configuration](#configuration)
- [Inheritance rules](#inheritance-rules)
- [Changing a peer group](#changing-a-peer-group)
- [Verification](#verification)

## Prerequisite

Assumed that you finished [Getting Started](getting-started.md).

## Configuration

Below is the configuration to create a peer group.

```toml
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "sample-group"
    peer-as = 65001
  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-flowspec"
```

The configurations in this peer group will be inherited to the neighbors which is the member of this peer group.

Below is the configuration to create a neighbor which belongs this peer group.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "172.40.1.3"
    peer-group = "sample-group"
  [neighbors.timers.config]
    hold-time = 99
```

This neighbor belongs to the peer group, so the peer-as is 65001, and ipv4-unicast and ipv4-flowspec are enabled.
Furthermore, an additional configuration is set, the hold timer is 99 secs.

## Inheritance rules

A neighbor takes every setting it does not have from its peer group. A
setting written on both belongs to the neighbor: the peer group fills in
what the neighbor left out, it does not override. How GoBGP decides what
the neighbor has depends on how the neighbor was added.

### Neighbors from a configuration file

A key written in the file belongs to the neighbor, even when its value is
the zero value of its type. A neighbor that writes `passive-mode = false`
keeps it false while the peer group says true.

### Neighbors added through the API

The API does not record which fields the caller meant to set, so GoBGP
treats a field as set when it holds anything but the zero value of its
type. A field left at `false`, `0`, `""` or an empty list is taken from
the peer group.

A neighbor added through the API therefore cannot turn a peer group
setting off. If the peer group enables `ttl-security` and the caller asks
for `false`, the neighbor still gets `true`. The same applies to
`auth-password`, `graceful-restart` and `route-reflector-client`. Put such a
neighbor in its own peer group, or configure it without one.

The policy lists are an exception. If `policies` of a `PeerPolicy` message is
set and has no names, the neighbor has an empty list and does not take the
list of the peer group. If `policies` is not set, the neighbor takes the list
of the peer group.

### afi-safis

The `afi-safis` list is inherited as a whole, for both kinds of neighbors. A
neighbor that lists families keeps its own list, and takes no setting of a
family, such as `add-paths`, from the peer group. A neighbor that lists none
takes the list of the peer group.

### peer-as

`peer-as` follows the same rule as every other setting.

A neighbor with no `peer-as` at all, from the group or from itself, accepts
any AS number in the received OPEN message. Write `peer-as` on the peer
group, on the neighbor, or on both.

GoBGP used to copy `peer-as` and `minimum-advertisement-interval` from the
peer group even when the neighbor spelled them out, and even when the peer
group did not set them at all. A neighbor under a peer group without a
`peer-as` lost its own value and started accepting any AS number. Both
settings now behave like the rest.

## Changing a peer group

`UpdatePeerGroup` in the API changes only the peer group. The existing
neighbors of the group keep their configuration. The new values are used for
a neighbor that is added later. A dynamic neighbor gets the new values when it
connects again.

When you change a peer group in the configuration file and reload the file, the
neighbors of the group in the file are updated too.

## Verification

You can see the neighbor configuration inherits the peer group config by running `gobgp neighbor` command.

```shell
$ gobgp neighbor 172.40.1.3
BGP neighbor is 172.40.1.3, remote AS 65001
  Member of peer-group sample-group
  BGP version 4, remote router ID 172.40.1.3
  BGP state = established, up for 00:00:05
  BGP OutQ = 0, Flops = 0
  Hold time is 99, keepalive interval is 33 seconds
  Configured hold time is 99, keepalive interval is 33 seconds

  Neighbor capabilities:
    multiprotocol:
        ipv4-unicast:	advertised and received
        ipv4-flowspec:	advertised and received
    route-refresh:	advertised and received
    4-octet-as:	advertised and received
  Message statistics:
                         Sent       Rcvd
    Opens:                  1          1
    Notifications:          0          0
    Updates:                0          0
    Keepalives:             1          1
    Route Refresh:          0          0
    Discarded:              0          0
    Total:                  2          2
  Route statistics:
    Advertised:             0
    Received:               0
    Accepted:               0
```
