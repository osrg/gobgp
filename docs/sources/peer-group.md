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

GoBGP chooses the value of each setting in this order:

1. The value of the neighbor, if the neighbor sets it.
2. The value of the peer group, if the peer group sets it.
3. The default.

The rule is the same for a neighbor in a configuration file and for a neighbor
added through the API.

The zero value of a type, such as `false`, `0`, `""` or an empty list, is also
a set value. For example, if the peer group has `passive-mode = true` and the
neighbor has `passive-mode = false`, the neighbor uses `false`. A neighbor can
use `auth-password = ""` to turn off the password of the peer group, or
`import-policy-list = []` to remove the policies of the peer group.

In the API, the configuration fields are `optional`. A field that is not
present is not set. For the policies, set `policies` of the `PeerPolicy`
message and leave `names` empty to set an empty list.

`treat-as-withdraw` and `enabled` of `afi-safis` are exceptions. They are
always true, and `false` is ignored.

### afi-safis

The `afi-safis` list is inherited as a whole, for both kinds of neighbors. A
neighbor that lists families keeps its own list, and takes no setting of a
family, such as `add-paths`, from the peer group. A neighbor that lists none
takes the list of the peer group.

### peer-as

`peer-as` follows the same rule as every other setting.

A neighbor with no `peer-as` at all, from the group or from itself, accepts
any AS number in the received OPEN message. Write `peer-as` on the peer
group, on the neighbor, or on both. `peer-as = 0` on the neighbor also accepts
any AS number, even if the peer group has a `peer-as`.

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
  Configured hold time is 99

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
