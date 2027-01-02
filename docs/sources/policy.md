# Policy Configuration

This page explains GoBGP policy feature for controlling the route
advertisement. It might be called Route Map in other BGP
implementations.

We explain the overview firstly, then the details.

## Prerequisites

Assumed that you finished [Getting Started](getting-started.md).

## Contents

- [Policy Configuration](#policy-configuration)
  - [Prerequisites](#prerequisites)
  - [Contents](#contents)
  - [Overview](#overview)
  - [Policy Model](#policy-model)
  - [Route Server Policy Model](#route-server-policy-model)
  - [Policy Structure](#policy-structure)
  - [Configure Policies](#configure-policies)
    - [1. Defining defined-sets](#1-defining-defined-sets)
      - [prefix-sets](#prefix-sets)
        - [Examples](#examples)
      - [neighbor-sets](#neighbor-sets)
        - [Examples](#examples-1)
    - [2. Defining bgp-defined-sets](#2-defining-bgp-defined-sets)
      - [community-sets](#community-sets)
        - [Examples](#examples-2)
      - [ext-community-sets](#ext-community-sets)
        - [Examples](#examples-3)
      - [as-path-sets](#as-path-sets)
        - [Examples](#examples-4)
    - [3. Defining policy-definitions](#3-defining-policy-definitions)
      - [Execution condition of Action](#execution-condition-of-action)
        - [Examples](#examples-5)
    - [4. Attaching policy](#4-attaching-policy)
      - [4.1 Attach policy to global rib](#41-attach-policy-to-global-rib)
      - [4.2. Attach policy to route-server-client](#42-attach-policy-to-route-server-client)
      - [4.3. Attach policy to regular peers and peer groups](#43-attach-policy-to-regular-peers-and-peer-groups)
  - [Policy Configuration Example](#policy-configuration-example)
  - [Policy and Soft Reset](#policy-and-soft-reset)

## Overview

Policy is a way to control how BGP routes inserted to RIB or advertised to
peers. Policy has two parts, **Condition** and **Action**.
When a policy is configured, **Action** is applied to routes which meet
**Condition** before routes proceed to next step.

GoBGP supports **Condition** like `prefix`, `neighbor`(source/destination of
the route), `aspath` etc.., and **Action** like `accept`, `reject`,
`MED/aspath/community manipulation` etc...

You can configure policy by configuration file, CLI or gRPC API.
Here, we show how to configure policy via configuration file.

## Policy Model

The following figure shows how policy works in normal BGP configuration.

![policy model](./policy.png)

There are **Import** and **Export** policy. **Import** policy is invoked
before best path calculation and pushing routes to RIB.
**Export** policy is invoked after that.

Regular peers use the global policy unless they have an import or export
assignment of their own, including an assignment inherited from a peer group.
The choice is independent for each direction. A peer assignment replaces the
global assignment for that direction; the two policy lists are not concatenated.
Locally injected routes continue to use the global import assignment.

You can check each policy by the following commands.

```shell
$ gobgp global policy import
$ gobgp global policy export
```

## Route Server Policy Model

The following figure shows how policy works in
[route server BGP configuration](route-server.md).

![route server policy model](./rs-policy.png)

In route server mode, **Import** and **Export** policies are defined
with respect to a peer.  The **Import** policy defines what routes
will be imported into the master RIB. The **Export** policy defines
what routes will be exported from the master RIB.

You can check each policy by the following commands.

```shell
$ gobgp neighbor <neighbor-addr> policy import
$ gobgp neighbor <neighbor-addr> policy export
```

## Policy Structure

![policy component](./policy-component.png)

A policy consists of statements. Each statement has condition(s) and action(s).

Conditions are categorized into attributes below:

- prefix
- neighbor
- aspath
- aspath length
- community
- extended community
- rpki validation result
- route type (internal/external/local)
- large community
- afi-safi in
- local pref
- med

As showed in the figure above, some of the conditions point to defined sets,
which are a container for each condition item (e.g. prefixes).

Actions are categorized into attributes below:

- accept or reject
- add/replace/remove community or remove all communities
- add/subtract or replace MED value
- set next-hop (specific address/own local address/don't modify)
- set local-pref
- prepend AS number in the AS_PATH attribute

When **ALL** conditions in the statement are `true`, the action(s) in the
statement are executed.

You can check policy configuration by the following commands.

```shell
$ gobgp policy
$ gobgp policy statement
$ gobgp policy prefix
$ gobgp policy neighbor
$ gobgp policy as-path
$ gobgp policy community
$ gobgp policy ext-community
$ gobgp policy large-community
```

## Configure Policies

Policy Configuration comes from two parts, definition and attachment. For definition, we have
[defined-sets](#1-defining-defined-sets) and [policy-definition](#3-defining-policy-definitions).
**defined-sets** defines condition item for some of the condition type.
**policy-definitions** defines policies based on actions and conditions.

- **defined-sets**
  A single **defined-sets** entry has prefix match that is named
  **prefix-sets** and neighbor match part that is named **neighbor-sets**. It
  also has **bgp-defined-sets**, a subset of **defined-sets** that defines
  conditions referring to BGP attributes such as aspath. This **defined-sets**
  has a name and it's used to refer to **defined-sets** items from outside.

- **policy-definitions**
  **policy-definitions** is a list of policy. A single element has
  **statements** part that combines conditions with an action.

Below are the steps for policy configuration

1. define defined-sets
    1. define prefix-sets
    1. define neighbor-sets
1. define bgp-defined-sets
    1. define community-sets
    1. define ext-community-sets
    1. define as-path-setList
    1. define large-community-sets
1. define policy-definitions
1. attach policies to the global RIB, a neighbor, or a peer group.

### 1. Defining defined-sets

defined-sets has prefix information and neighbor information in prefix-sets and
neighbor-sets section, and GoBGP uses these information to evaluate routes.
Defining defined-sets is needed at first.
prefix-sets and neighbor-sets section are prefix match part and neighbor match
part.

- defined-sets example

 ```toml
# prefix match part
[[defined-sets.prefix-sets]]
  prefix-set-name = "ps1"
  [[defined-sets.prefix-sets.prefix-list]]
    ip-prefix = "10.33.0.0/16"
    masklength-range = "21..24"

# neighbor match part
[[defined-sets.neighbor-sets]]
  neighbor-set-name = "ns1"
  neighbor-info-list = ["10.0.255.1"]
 ```

#### prefix-sets

prefix-sets has prefix-set-list, and prefix-set-list has prefix-set-name and
prefix-list as its element. prefix-set-list is used as a condition. Note that
prefix-sets has either v4 or v6 addresses.

**prefix-set-list** has 1 element and list of sub-elements.

| Element         | Description                        | Example | Optional |
| --------------- | ---------------------------------- | ------- | -------- |
| prefix-set-name | name of prefix-set                 | "ps1"   |          |
| prefix-list     | list of prefix and range of length |         |          |

**PrefixList** has 2 elements.

| Element          | Description     | Example               | Optional |
| ---------------- | --------------- | --------------------- | -------- |
| ip-prefix        | prefix value    | "10.33.0.0/16"        | Yes \*   |
| rtc-prefix       | rtc nlri value  | "65000:65000:100/96"  | Yes \*   |
| masklength-range | range of length | "21..24"              | Yes      |

\* `ip-prefix` and `rtc-prefix` are mutually exclusive; exactly one of them
must be specified per prefix-list entry. `rtc-prefix` matches Route Target
Constrain (RFC 4684) NLRI and reuses the same prefix-set machinery as
`ip-prefix`, so a prefix-set may contain either IP prefixes or RTC prefixes,
but not both.

The `rtc-prefix` format is `<origin-as>:<route-target>[/<masklen>]`, where:

- `<origin-as>` is a 4-octet AS number, either as a plain decimal (`65000`)
  or in asdot dotted form (`100.1000` = 6554600).
- `<route-target>` is a Route Target extended community in the same notation
  accepted elsewhere (e.g. `65000:100`, `100.1000:100`, `1.2.3.4:100`).
- `<masklen>` is the match depth over the 96-bit NLRI key
  `[origin-as:4][route-target:8]` and defaults to `96` (exact). Natural
  boundaries: `0` matches any RTC NLRI, `32` matches the origin-AS only,
  `64` matches a 2-octet-AS Route Target (local-admin ignored), `80` matches a
  4-octet-AS or IPv4-AS Route Target (local-admin ignored), `96` matches the
  full NLRI exactly.

`masklength-range` for an `rtc-prefix` entry ranges over the path NLRI Length
field (in bits), the same `min..max` notation as `ip-prefix`.

##### Address families

A prefix-set is matched against a prefix taken from the NLRI of the route.
Only the following address families have such a prefix:

| Address family                                 | Prefix that is matched                                                                                   |
| ---------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| ipv4-unicast, ipv6-unicast                     | the NLRI prefix                                                                                          |
| ipv4-multicast, ipv6-multicast                 | the NLRI prefix                                                                                          |
| ipv4-labelled-unicast, ipv6-labelled-unicast   | the NLRI prefix. The labels are not used.                                                                |
| l3vpn-ipv4-unicast, l3vpn-ipv6-unicast         | the NLRI prefix. The route distinguisher and the labels are not used.                                    |
| l3vpn-ipv4-multicast, l3vpn-ipv6-multicast     | the NLRI prefix. The route distinguisher and the labels are not used.                                    |
| l2vpn-evpn                                     | IP Prefix route (type 5): the IP prefix.<br>MAC/IP Advertisement route (type 2): the IP address as a /32 or /128 host prefix. |
| rtc                                            | the RTC NLRI. Only `rtc-prefix` entries match it.                                                        |

An `ip-prefix` entry matches only prefixes of the same IP version.

##### Examples

- example 1
  - Match routes whose high order 2 octets of NLRI is 10.33 and its prefix
    length is between from 21 to 24
  - If you define a prefix-list that doesn't have MasklengthRange, it matches
    routes that have just 10.33.0.0/16 as NLRI.

  ```toml
  # example 1
  [[defined-sets.prefix-sets]]
    prefix-set-name = "ps1"
    [[defined-sets.prefix-sets.prefix-list]]
      ip-prefix = "10.33.0.0/16"
      masklength-range = "21..24"
  ```

- example 2
  - If you want to evaluate multiple routes with a single prefix-set-list, you
    can do this by adding an another prefix-list like this:
  - This prefix-set-list match checks if a route has 10.33.0.0/21 to 24 or
    10.50.0.0/21 to 24.

  ```toml
  # example 2
  [[defined-sets.prefix-sets]]
    prefix-set-name = "ps1"
    [[defined-sets.prefix-sets.prefix-list]]
      ip-prefix = "10.33.0.0/16"
      masklength-range = "21..24"
    [[defined-sets.prefix-sets.prefix-list]]
      ip-prefix = "10.50.0.0/16"
      masklength-range = "21..24"
  ```

- example 3
  - prefix-set-name under prefix-set-list is reference to a single prefix-set.
  - If you want to add different prefix-set more, you can add other blocks that
    form the same structure with example 1.

  ```toml
  # example 3
  [[defined-sets.prefix-sets]]
    prefix-set-name = "ps1"
    [[defined-sets.prefix-sets.prefix-list]]
      ip-prefix = "10.33.0.0/16"
      masklength-range = "21..24"
  [[defined-sets.prefix-sets]]
    prefix-set-name = "ps2"
    [[defined-sets.prefix-sets.prefix-list]]
      ip-prefix = "10.50.0.0/16"
      masklength-range = "21..24"
  ```

- example 4
  - Match Route Target Constrain (RFC 4684) NLRI.
  - `/96` depth matches the full NLRI exactly; the `masklength-range` filters
    the path NLRI Length field, so `96..96` admits only full NLRI.
  - `/32` depth matches by origin-AS only; pair it with `32..96` to also admit
    full NLRI from that origin-AS (a bare `32..32` would only match AS-only
    NLRI, which carries no Route Target).

  ```toml
  # example 4
  [[defined-sets.prefix-sets]]
    prefix-set-name = "rtc1"
    [[defined-sets.prefix-sets.prefix-list]]
      rtc-prefix = "65000:65000:100/96"
      masklength-range = "96..96"
    [[defined-sets.prefix-sets.prefix-list]]
      rtc-prefix = "65000:0:0/32"
      masklength-range = "32..96"
  ```

#### neighbor-sets

neighbor-sets has neighbor-set-list, and neighbor-set-list has
neighbor-set-name and neighbor-info-list as its element. It is necessary to
specify a neighbor address in neighbor-info-list. neighbor-set-list is used as
a condition.
*Attention: an empty neighbor-set will match against ANYTHING and not invert based on the match option*

**neighbor-set-list** has 1 element and list of sub-elements.

| Element            | Description              | Example | Optional |
| ------------------ | ------------------------ | ------- | -------- |
| neighbor-set-name  | name of neighbor-set     | "ns1"   |          |
| neighbor-info-list | list of neighbor address |         |          |

**neighbor-info-list** has 1 element.

| Element | Description                | Example      | Optional |
| ------- | -------------------------- | ------------ | -------- |
| address | neighbor address or prefix | "10.0.255.1" |          |

An IPv6 link-local entry can have a zone, such as "fe80::1%eth0" or
"fe80::1%eth0/128". The zone is the interface name. An entry with a zone
matches only a neighbor on that interface. An entry without a zone matches
a neighbor on any interface.

##### Examples

- example 1

  ```toml
  # example 1
  [[defined-sets.neighbor-sets]]
    neighbor-set-name = "ns1"
    neighbor-info-list = ["10.0.255.1"]
  # Prefix representations are also acceptable.
  [[defined-sets.neighbor-sets]]
    neighbor-set-name = "ns2"
    neighbor-info-list = ["10.0.0.0/24"]
  ```

- example 2
  - As with prefix-set-list, neighbor-set-list can have multiple
    neighbor-info-list like this.

  ```toml
  # example 2
  [[defined-sets.neighbor-sets]]
    neighbor-set-name = "ns1"
    neighbor-info-list = ["10.0.255.1", "10.0.255.2"]
  ```

- example 3
  - As with prefix-set-list, multiple neighbor-set-lists can be defined.

  ```toml
  # example 3
  [[defined-sets.neighbor-sets]]
    neighbor-set-name = "ns1"
    neighbor-info-list = ["10.0.255.1"]
  # another neighbor-set-list
  [[defined-sets.neighbor-sets]]
    neighbor-set-name = "ns2"
    neighbor-info-list = ["10.0.254.1"]
  ```

### 2. Defining bgp-defined-sets

bgp-defined-sets has Community information, Extended Community
information and AS_PATH information in each Sets section
respectively. And it is a child element of defined-sets.
community-sets, ext-community-sets and as-path-sets section are each match
part. Like prefix-sets and neighbor-sets, each can have multiple sets and each
set can have multiple values.

- bgp-defined-sets example

 ```toml
 # Community match part
 [[defined-sets.bgp-defined-sets.community-sets]]
   community-set-name = "community1"
   community-list = ["65100:10"]
 # Extended Community match part
 [[defined-sets.bgp-defined-sets.ext-community-sets]]
   ext-community-set-name = "ecommunity1"
   ext-community-list = ["RT:65100:10"]
 # AS_PATH match part
 [[defined-sets.bgp-defined-sets.as-path-sets]]
   as-path-set-name = "aspath1"
   as-path-list = ["^65100"]
 # Large Community match part
 [[defined-sets.bgp-defined-sets.large-community-sets]]
   large-community-set-name = "lcommunity1"
   large-community-list = ["65100:100:100"]
 ```

#### community-sets

community-sets has community-set-name and community-list as its element. The
Community value are used to evaluate communities held by the destination.

| Element            | Description             | Example      | Optional |
| ------------------ | ----------------------- | ------------ | -------- |
| community-set-name | name of CommunitySet    | "community1" |          |
| community-list     | list of community value |              |          |

**community-list** has 1 element.

| Element   | Description     | Example    | Optional |
| --------- | --------------- | ---------- | -------- |
| community | community value | "65100:10" |          |

You can use regular expressions to specify community in community-list.

##### Examples

- example 1
  - Match routes which has "65100:10" as a community value.

  ```toml
  # example 1
  [[defined-sets.bgp-defined-sets.community-sets]]
    community-set-name = "community1"
    community-list = ["65100:10"]
  ```

- example 2
  - Specifying community by regular expression
  - You can use regular expressions based on POSIX 1003.2 regular expressions.

  ```toml
  # example 2
  [[defined-sets.bgp-defined-sets.community-sets]]
    community-set-name = "community2"
    community-list = ["6[0-9]+:[0-9]+"]
  ```

#### ext-community-sets

ext-community-sets has ext-community-set-name and ext-community-list as its
element. The values are used to evaluate extended communities held by the
destination.

| Element                | Description                      | Example       | Optional |
| ---------------------- | -------------------------------- | ------------- | -------- |
| ext-community-set-name | name of ExtCommunitySet          | "ecommunity1" |          |
| ext-community-list     | list of extended community value |               |          |

**ext-community-list** has 1 element.

| Element       | Description              | Example        | Optional |
| ------------- | ------------------------ | -------------- | -------- |
| ext-community | extended community value | "RT:65001:200" |          |

You can use regular expressions to specify extended community in
ext-community-list. However, the first one element separated by (part of "RT")
does not support to the regular expression. The part of "RT" indicates a
subtype of extended community and subtypes that can be used are as follows:

- RT: mean the route target.
- SoO: mean the site of origin(route origin).
- encap: mean the encapsulation tunnel type, currently gobgp supports the following encap tunnels:
    l2tp3
    gre
    ip-in-ip
    vxlan
    nvgre
    mpls
    mpls-in-gre
    vxlan-gre
    mpls-in-udp
    sr-policy
    geneve
- LB: mean the link-bandwidth (in bytes). A link-bandwidth community
  added by a policy is the transitive type (RFC 10005, type 0x00). The
  non-transitive type (type 0x40) can be set only through the gRPC API,
  with `is_transitive` of `LinkBandwidthExtended`.

A RT or SoO value without regular expression characters, such as
"RT:65001:200", "RT:65536:100", "RT:1.0:100" or "SoO:10.0.0.1:300", is
parsed as one extended community and matches only that community. A
four-octet AS can be written in asplain ("RT:65536:100") or in asdot
("RT:1.0:100"). Both match the same community. A value that is not a valid
extended community, such as "RT:65536:70000", is an error.

A pattern does not look at the transitive bit (T bit) of the type. For
example, "RT:65001:200" matches a community of type 0x00 and one of type
0x40, and "LB:65001:125000" matches both types of link-bandwidth
community. The same applies to the remove action of extended communities.

##### Examples

- example 1
  - Match routes which has "RT:65001:200" as a extended community value.

  ```toml
  # example 1
  [[defined-sets.bgp-defined-sets.ext-community-sets]]
    ext-community-set-name = "ecommunity1"
    ext-community-list = ["RT:65100:200"]
  ```

- example 2
  - Specifying extended community by regular expression
  - You can use regular expressions that is available in Golang.

  ```toml
  # example 2
  [[defined-sets.bgp-defined-sets.ext-community-sets]]
    ext-community-set-name = "ecommunity2"
    ext-community-list = ["RT:6[0-9]+:[0-9]+"]
  ```

- example 3
  - Specify link-bandwidth extended community.

  ```toml
  # example 3
  [policy-definitions.statements.actions.bgp-actions.set-ext-community.set-ext-community-method]
    communities-list = ["LB:65001:125000"]
  ```

#### as-path-sets

as-path-sets has as-path-set-name and as-path-list as its element. The numbers
are used to evaluate AS numbers in the destination's AS_PATH attribute.

| Element          | Description           | Example   | Optional |
| ---------------- | --------------------- | --------- | -------- |
| as-path-set-name | name of as-path-set   | "aspath1" |          |
| as-path-list     | list of as path value |           |          |

**as-path-list** has 1 elements.

| Element     | Description   | Example  | Optional |
| ----------- | ------------- | -------- | -------- |
| as-path-set | as path value | "^65100" |          |

The AS path regular expression is compatible with
[Quagga](http://www.nongnu.org/quagga/docs/docs-multi/AS-Path-Regular-Expression.html)
and Cisco. Note Character `_` has special meaning. It is abbreviation for
`(^|[,{}() ]|$)`.

Some examples follow:

- From: `^65100_` means the route is passed from AS 65100 directly.
- Any: `_65100_` means the route comes through AS 65100.
- Origin: `_65100$` means the route is originated by AS 65100.
- Only: `^65100$` means the route is originated by AS 65100 and comes from it
  directly.
- `^65100_65001`
- `65100_[0-9]+_.*$`
- `^6[0-9]_5.*_65.?00$`

##### Examples

- example 1
  - Match routes which come from AS 65100.

  ```toml
  # example 1
  [[defined-sets.bgp-defined-sets.as-path-sets]]
    as-path-set-name = "aspath1"
    as-path-list = ["^65100_"]
  ```

- example 2
  - Match routes which come Origin AS 65100 and use regular expressions to
    other AS.

  ```toml
  # example 2
  [[defined-sets.bgp-defined-sets.as-path-sets]]
    as-path-set-name = "aspath1"
    as-path-list = ["[0-9]+_65[0-9]+_65100$"]
  ```

### 3. Defining policy-definitions

policy-definitions consists of condition and action. Condition part is used to
evaluate routes from neighbors, if matched, action will be applied.

- an example of policy-definitions

```toml
  [[policy-definitions]]
    name = "example-policy"
    [[policy-definitions.statements]]
      name = "statement1"
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps1"
        match-set-options = "any"
      [policy-definitions.statements.conditions.match-neighbor-set]
        neighbor-set = "ns1"
        match-set-options = "invert"
      [policy-definitions.statements.conditions.bgp-conditions.match-community-set]
        community-set = "community1"
        match-set-options = "any"
      [policy-definitions.statements.conditions.bgp-conditions.match-ext-community-set]
        ext-community-set = "ecommunity1"
        match-set-options = "any"
      [policy-definitions.statements.conditions.bgp-conditions.match-as-path-set]
        as-path-set = "aspath1"
        match-set-options = "any"
      [policy-definitions.statements.conditions.bgp-conditions.as-path-length]
        operator = "eq"
        value = 2
      [policy-definitions.statements.conditions.bgp-conditions]
        afi-safi-in-list = ["l3vpn-ipv4-unicast", "ipv4-unicast"]
      [policy-definitions.statements.actions]
        route-disposition = "accept-route"
      [policy-definitions.statements.actions.bgp-actions]
        set-med = "-200"
        [policy-definitions.statements.actions.bgp-actions.set-as-path-prepend]
          as = "65005"
          repeat-n = 5
        [policy-definitions.statements.actions.bgp-actions.set-community]
          options = "add"
          [policy-definitions.statements.actions.bgp-actions.set-community.set-community-method]
            communities-list = ["65100:20"]
 ```

 The elements of policy-definitions are as follows:

- policy-definitions

  | Element | Description   | Example          |
  | ------- | ------------- | ---------------- |
  | name    | policy's name | "example-policy" |

- policy-definitions.statements

  | Element | Description       | Example      |
  | ------- | ----------------- | ------------ |
  | name    | statements's name | "statement1" |

- policy-definitions.statements.conditions.match-prefix-set

  | Element           | Description                                                                   | Example |
  | ----------------- | ----------------------------------------------------------------------------- | ------- |
  | prefix-set        | name for defined-sets.prefix-sets.prefix-set-list that is used in this policy | "ps1"   |
  | match-set-options | option for the check:<br> "any" or "invert". default is "any"                 | "any"   |

- policy-definitions.statements.conditions.match-neighbor-set

  | Element           | Description                                                                       | Example |
  | ----------------- | --------------------------------------------------------------------------------- | ------- |
  | neighbor-set      | name for defined-sets.neighbor-sets.neighbor-set-list that is used in this policy | "ns1"   |
  | match-set-options | option for the check:<br> "any" or "invert". default is "any"                     | "any"   |

- policy-definitions.statements.conditions.bgp-conditions.match-community-set

  | Element           | Description                                                                                        | Example      |
  | ----------------- | -------------------------------------------------------------------------------------------------- | ------------ |
  | community-set     | name for defined-sets.bgp-defined-sets.community-sets.CommunitySetList that is used in this policy | "community1" |
  | match-set-options | option for the check:<br> "any" or "all" or "invert". default is "any"                             | "invert"     |

- policy-definitions.statements.conditions.bgp-conditions.match-ext-community-set

  | Element           | Description                                                                           | Example       |
  | ----------------- | ------------------------------------------------------------------------------------- | ------------- |
  | ext-community-set | name for defined-sets.bgp-defined-sets.ext-community-sets that is used in this policy | "ecommunity1" |
  | match-set-options | option for the check:<br> "any" or "all" or "invert". default is "any"                | "invert"      |

- policy-definitions.statements.conditions.bgp-conditions.match-as-path-set

  | Element           | Description                                                                     | Example   |
  | ----------------- | ------------------------------------------------------------------------------- | --------- |
  | as-path-set       | name for defined-sets.bgp-defined-sets.as-path-sets that is used in this policy | "aspath1" |
  | match-set-options | option for the check:<br> "any" or "all" or "invert". default is "any"          | "invert"  |

- policy-definitions.statements.conditions.bgp-conditions.match-as-path-length

  | Element  | Description                                                                                                                                                                                                                                                                                                                                   | Example |
  | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
  | operator | operator to compare the length of AS number in AS_PATH attribute. <br> "eq","ge","le" can be used. <br> "eq" means that length of AS number is equal to Value element <br> "ge" means that length of AS number is equal or greater than the Value element <br> "le" means that length of AS number is equal or smaller than the Value element | "eq"    |
  | value    | value used to compare with the length of AS number in AS_PATH attribute                                                                                                                                                                                                                                                                       | 2       |

- policy-definitions.statements.actions

  | Element           | Description                                                                                                  | Example        |
  | ----------------- | ------------------------------------------------------------------------------------------------------------ | -------------- |
  | route-disposition | stop following policy/statement evaluation and accept/reject the route:<br> "accept-route" or "reject-route" | "accept-route" |

- policy-definitions.statements.actions.bgp-actions

  | Element | Description                                                                                                                                                                                                                        | Example |
  | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
  | set-med | set-med used to change the med value of the route. <br> If only numbers have been specified, replace the med value of route.<br> if number and operater(+ or -) have been specified, adding or subtracting the med value of route. | "-200"  |

- policy-definitions.statements.actions.bgp-actions.set-community

  | Element     | Description                                                                     | Example    |
  | ----------- | ------------------------------------------------------------------------------- | ---------- |
  | options     | operator to manipulate Community attribute in the route                         | "ADD"      |
  | communities | communities used to manipulate the route's community according to options below | "65100:20" |

- policy-definitions.statements.actions.bgp-actions.set-as-path-prepend

  | Element  | Description                                                                                            | Example |
  | -------- | ------------------------------------------------------------------------------------------------------ | ------- |
  | as       | AS number to prepend. You can use "last-as" to prepend the leftmost AS number in the aspath attribute. | "65100" |
  | repeat-n | repeat count to prepend AS                                                                             | 5       |

#### Execution condition of Action

 Action statement is executed when the result of each Condition, including
 match-set-options is all true.
 **match-set-options** is defined how to determine the match result, in the
 condition with multiple evaluation set as follows:

 | Value  | Description                                                               |
 | ------ | ------------------------------------------------------------------------- |
 | any    | match is true if given value matches any member of the defined set        |
 | all    | match is true if given value matches all members of the defined set       |
 | invert | match is true if given value does not match any member of the defined set |

##### Examples

- example 1
  - This policy definition has prefix-set *ps1* and neighbor-set *ns1* as its
    condition and routes matches the condition is rejected.

  ```toml
  # example 1
  [[policy-definitions]]
    name = "policy1"
    [[policy-definitions.statements]]
      name = "statement1"
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps1"
      [policy-definitions.statements.conditions.match-neighbor-set]
        neighbor-set = "ns1"
      [policy-definitions.statements.actions]
        route-disposition = "reject-route"
  ```

- example 2
  - policy-definition has two statements
  - If a route matches the condition inside the first statement(1), GoBGP
    applies its action and quits the policy evaluation.

  ```toml
  # example 2
  [[policy-definitions]]
    name = "policy1"
    # first statement - (1)
    [[policy-definitions.statements]]
      name = "statement1"
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps1"
      [policy-definitions.statements.conditions.match-neighbor-set]
        neighbor-set = "ns1"
      [policy-definitions.statements.actions]
        route-disposition = "reject-route"
    # second statement - (2)
    [[policy-definitions.statements]]
      name = "statement2"
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps2"
      [policy-definitions.statements.conditions.match-neighbor-set]
        neighbor-set = "ns2"
      [policy-definitions.statements.actions]
        route-disposition = "reject-route"
  ```

- example 3
  - If you want to add other policies, just add policy-definitions block
    following the first one like this

  ```toml
  # example 3
  # first policy
  [[policy-definitions]]
    name = "policy1"
    [[policy-definitions.statements]]
      name = "statement1"
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps1"
      [policy-definitions.statements.conditions.match-neighbor-set]
        neighbor-set = "ns1"
      [policy-definitions.statements.actions]
        route-disposition = "reject-route"
  # second policy
  [[policy-definitions]]
    name = "policy2"
    [[policy-definitions.statements]]
      name = "statement2"
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps2"
      [policy-definitions.statements.conditions.match-neighbor-set]
        neighbor-set = "ns2"
      [policy-definitions.statements.actions]
        route-disposition = "reject-route"
  ```

- example 4
  - This PolicyDefinition has multiple conditions including BgpConditions as
    follows:
    - prefix-set: *ps1*
    - neighbor-set: *ns1*
    - community-set: *community1*
    - ext-community-set: *ecommunity1*
    - as-path-set: *aspath1*
    - as-path length: *equal 2*
  - If a route matches all these conditions, it will be accepted with community
    "65100:20", next-hop 10.0.0.1, local-pref 110, med subtracted 200, as-path
    prepended 65005 five times.

  ```toml
  # example 4
  [[policy-definitions]]
    name = "policy1"
    [[policy-definitions.statements]]
      name = "statement1"
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps1"
      [policy-definitions.statements.conditions.match-neighbor-set]
        neighbor-set = "ns1"
      [policy-definitions.statements.conditions.bgp-conditions.match-community-set]
        community-set = "community1"
      [policy-definitions.statements.conditions.bgp-conditions.match-ext-community-set]
        ext-community-set = "ecommunity1"
      [policy-definitions.statements.conditions.bgp-conditions.match-as-path-set]
        as-path-set = "aspath1"
      [policy-definitions.statements.conditions.bgp-conditions.as-path-length]
        operator = "eq"
        value = 2
      [policy-definitions.statements.actions]
        route-disposition = "accept-route"
      [policy-definitions.statements.actions.bgp-actions]
        set-med = "-200"
        set-next-hop = "10.0.0.1"
        set-local-pref = 110
      [policy-definitions.statements.actions.bgp-actions.set-as-path-prepend]
        as = "65005"
        repeat-n = 5
      [policy-definitions.statements.actions.bgp-actions.set-community]
        options = "ADD"
      [policy-definitions.statements.actions.bgp-actions.set-community.set-community-method]
        communities-list = ["65100:20"]
  ```

- example 5
  - example of multiple statement

  ```toml
  # example 5
  [[policy-definitions]]
    name = "policy1"
    [[policy-definitions.statements]]
    # statement without route-disposition continues to the next statement
      [policy-definitions.statements.actions.bgp-actions]
        set-med = "+100"
        set-next-hop = "self"
    [[policy-definitions.statements]]
    # if matched with "ps1", reject the route and stop evaluating
    # following statements
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps1"
      [policy-definitions.statements.actions]
        route-disposition = "reject-route"
    [[policy-definitions.statements]]
    # if matched with "ps2", accept the route and stop evaluating
    # following statements
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps2"
      [policy-definitions.statements.actions]
        route-disposition = "accept-route"
    [[policy-definitions.statements]]
    # since this is the last statement, if the route matched with "ps3",
    # add 10 to MED value and continue to the next policy if exists.
    # If not, default-policy is applied.
      [policy-definitions.statements.conditions.match-prefix-set]
        prefix-set = "ps3"
      [policy-definitions.statements.actions.bgp-actions]
        set-med = "+10"
        set-next-hop = "unchanged"
  ```

### 4. Attaching policy

Here we explain how to attach defined policies to
[global rib](#41-attach-policy-to-global-rib),
[route server clients](#42-attach-policy-to-route-server-client), and
[regular peers and peer groups](#43-attach-policy-to-regular-peers-and-peer-groups).

#### 4.1 Attach policy to global rib

To attach policies to global rib, add policy name to
`global.apply-policy.config`.

```toml
[global.apply-policy.config]
import-policy-list = ["policy1"]
export-policy-list = ["policy2"]
default-import-policy = "accept-route"
default-export-policy = "accept-route"
```

| Element               | Description                                                                                                                                                                 | Example        |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| import-policy         | policy-definitions.name for Import policy                                                                                                                                   | "policy1"      |
| export-policy         | policy-definitions.name for Export policy                                                                                                                                   | "policy2"      |
| default-import-policy | action when the route doesn't match any policy or none of the matched policy specifies `route-disposition`:<br> "accept-route" or "reject-route". default is "accept-route" | "accept-route" |
| default-export-policy | action when the route doesn't match any policy or none of the matched policy specifies `route-disposition`:<br> "accept-route" or "reject-route". default is "accept-route" | "accept-route" |

#### 4.2. Attach policy to route-server-client

You can use policies defined above as Import or Export or In policy by
attaching them to neighbors which is configured to be route-server client.

To attach policies to neighbors, you need to add policy's name to
`neighbors.apply-policy` in the neighbor's setting.
This example attaches *policy1* to Import policy and *policy2* to Export policy
and *policy3* is used as the In policy.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.255.2"
    peer-as = 65002
  [neighbors.route-server.config]
    route-server-client = true
  [neighbors.apply-policy.config]
    import-policy-list = ["policy1"]
    export-policy-list = ["policy2"]
    default-import-policy = "accept-route"
    default-export-policy = "accept-route"
```

neighbors has a section to specify policies and the section's name is
apply-policy. The apply-policy has 6 elements.

| Element               | Description                                                                                                                                                                 | Example        |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| import-policy         | policy-definitions.name for Import policy                                                                                                                                   | "policy1"      |
| export-policy         | policy-definitions.name for Export policy                                                                                                                                   | "policy2"      |
| default-import-policy | action when the route doesn't match any policy or none of the matched policy specifies `route-disposition`:<br> "accept-route" or "reject-route". default is "accept-route" | "accept-route" |
| default-export-policy | action when the route doesn't match any policy or none of the matched policy specifies `route-disposition`:<br> "accept-route" or "reject-route". default is "accept-route" | "accept-route" |

#### 4.3. Attach policy to regular peers and peer groups

Regular peers support the same `neighbors.apply-policy.config` as route server
clients. Their routes still share the global RIB; only the policy assignment
is selected per neighbor. Import uses the source neighbor's assignment and
export uses the destination neighbor's assignment.

For example, assign common policies to a group:

```toml
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "customers"
    peer-as = 65002
  [peer-groups.apply-policy.config]
    import-policy-list = ["customer-import"]
    export-policy-list = ["customer-export"]
    default-import-policy = "reject-route"
    default-export-policy = "reject-route"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-group = "customers"
```

Static and dynamic members inherit the group's policy configuration. Fields
explicitly configured on the neighbor override the corresponding group fields,
using the existing peer-group inheritance rules. `UpdatePeerGroup` does not
change the existing members, see
[Changing a peer group](peer-group.md#changing-a-peer-group). After you update
an import policy, use a soft reset to reprocess existing routes, as with other
policy changes.

In each direction, a non-empty policy list or an explicit default action selects
the peer assignment. If a list is supplied without a default, the assignment's
default is implicitly `accept-route` while the list is non-empty; the default
is kept unspecified. An empty list with an explicit default is also an
assignment: it can accept or reject all routes without running the global policy.
If neither a list nor a default is supplied after peer-group inheritance, the
peer uses the current global assignment. The assignment API can override an
inherited list with an empty list and an explicit default. An empty list in
`apply_policy` of `AddPeer` also overrides the list of the peer group.

The global assignment is a fallback for an absent assignment, not for a route
that the peer policy rejects. An import-only assignment leaves global export in
effect, and an export-only assignment leaves global import in effect.

In the API, set the policy of a new neighbor with `apply_policy` of `AddPeer`.
It is used from the first route. To change the policy later, use the policy
assignment API. `UpdatePeer` does not change the policy, and `ListPeer` does
not return it. Use `ListPolicyAssignment` to get it.

The existing policy assignment API and CLI also support regular peers:

```shell
$ gobgp neighbor 192.0.2.1 policy import
$ gobgp neighbor 192.0.2.1 policy export
```

These show the neighbor's assignment. An unspecified default and empty list
mean that a regular peer inherits global policy in that direction. Assignment
API changes affect the live neighbor; change the peer-group configuration to
configure policy for future members as well. Deleting the entire neighbor
assignment restores global policy. Removing the last policy also restores global
policy if no default was explicitly set. Route server clients keep their separate
assignments and do not inherit global policy.

## Policy Configuration Example

Neighbor 10.0.255.1 advertises 10.33.0.0/16 and 10.3.0.0/16 routes. We
define an import policy for neighbor 10.0.255.2 that drops
10.33.0.0/16 route from Neighbor 10.0.255.1.

```toml
[global.config]
  as = 64512
  router-id = "192.168.255.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.255.1"
    peer-as = 65001
  [neighbors.route-server.config]
    route-server-client = true

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.255.2"
    peer-as = 65002
  [neighbors.route-server.config]
    route-server-client = true
  [neighbors.apply-policy.config]
    import-policy-list = ["pd2"]

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.255.3"
    peer-as = 65003
  [neighbors.route-server.config]
    route-server-client = true

[[defined-sets.prefix-sets]]
  prefix-set-name = "ps2"
  [[defined-sets.prefix-sets.prefix-list]]
    ip-prefix = "10.33.0.0/16"
  [[defined-sets.prefix-sets.prefix-list]]
    ip-prefix = "10.50.0.0/16"

[[defined-sets.neighbor-sets]]
  neighbor-set-name = "ns1"
  neighbor-info-list = ["10.0.255.1"]

[[policy-definitions]]
  name = "pd2"
  [[policy-definitions.statements]]
    name = "statement1"
    [policy-definitions.statements.conditions.match-prefix-set]
      prefix-set = "ps2"
      match-set-options = "any"
    [policy-definitions.statements.conditions.match-neighbor-set]
      neighbor-set = "ns1"
      match-set-options = "any"
    [policy-definitions.statements.actions]
      route-disposition = "reject-route"
```

Neighbor 10.0.255.2 has pd2 policy. The pd2 policy consists of ps2 prefix match
and ns1 neighbor match. The ps2 specifies 10.33.0.0 and 10.50.0.0 address. The
ps2 specifies the mask with **MASK** keyword. **masklength-range** keyword can
specify the range of mask length like ```masklength-range 24..26```. The *ns1*
specifies neighbor 10.0.255.1.

The pd2 sets multiple condition, This means that only when all match conditions
meets, the policy will be applied.

The match-prefix-set sets match-set-options to "any". This means that when
match to any of prefix-list, the policy will be applied. the policy will be
applied to 10.33.0.0/16 or 10.50.0.0 route from neighbor 10.0.255.1.

If the match-prefix-set sets match-set-options to "invert", It does not match
to any of prefix-list, the policy will be applied. the policy will be applied
to other than 10.33.0.0/16 or 10.50.0.0 route from neighbor 10.0.255.1

"invert" applies only to routes that have a prefix of the same IP version as
the prefix-set (see [Address families](#address-families)). Other routes do
not match the prefix-set, with or without "invert".

Let's confirm that 10.0.255.1 neighbor advertises two routes.

```bash
$ gobgp neighbor 10.0.255.1 adj-in
   Network            Next Hop        AS_PATH    Age        Attrs
   10.3.0.0/16        10.0.255.1      [65001]    00:51:57   [{Origin: 0} {Med: 0}]
   10.33.0.0/16       10.0.255.1      [65001]    00:51:57   [{Origin: 0} {Med: 0}]
```

Now let's check out if the policy works as expected.

```bash
$ gobgp neighbor 10.0.255.2 local
   Network            Next Hop        AS_PATH    Age        Attrs
*> 10.3.0.0/16        10.0.255.1      [65001]    00:49:36   [{Origin: 0} {Med: 0}]
$ gobgp neighbor 10.0.255.3 local
   Network            Next Hop        AS_PATH    Age        Attrs
*> 10.3.0.0/16        10.0.255.1      [65001]    00:49:38   [{Origin: 0} {Med: 0}]
*> 10.33.0.0/16       10.0.255.1      [65001]    00:49:38   [{Origin: 0} {Med: 0}]
```

Routes accepted or rejected by import policy can be checked using `gobgp neighbor 10.0.255.2 accepted|rejected` command.

## Policy and Soft Reset

A policy change applies only to routes that are received or sent after the
change. This is the same for the configuration reload, the gRPC API and the
CLI. Run a soft reset to apply the new policy to the existing routes.

After you change an import policy, run `softresetin`. GoBGP runs the import
policy again for the routes received from the neighbor. If the new policy
rejects a route, GoBGP withdraws it from the peers that it was sent to.

```bash
$ gobgp neighbor 10.0.255.1 softresetin
```

After you change an export policy, run `softresetout`. GoBGP sends the routes
to the neighbor again with the new policy. If the new policy rejects a route
that was already sent, GoBGP withdraws it.

```bash
$ gobgp neighbor 10.0.255.1 softresetout
```
