# Copyright (C) 2026 The GoBGP Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied.
# See the License for the specific language governing permissions and
# limitations under the License.


import collections
import time
import unittest

from lib import base
from lib.base import (
    BGP_FSM_ESTABLISHED,
    assert_several_times,
)
from lib.frr import FRRContainer
from lib.gobgp import GoBGPContainer, extract_path_attribute
from lib.noseplugin import parser_option

collections.Callable = collections.abc.Callable

BGP_ATTR_TYPE_ONLY_TO_CUSTOMER = 35


# BGP Role (RFC 9234) against FRR. p1 and p2 are providers of g1. c1 and n1 are
# its customers. n1 has a session with p1 too. p2 and n1 do not use a role. FRR
# with a role adds OTC and rejects leaks itself, which hides what g1 does.
class GoBGPTestBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        base.TEST_PREFIX = parser_option.test_prefix

        g1 = GoBGPContainer(name='g1', asn=65000, router_id='192.168.0.1',
                            ctn_image_name=parser_option.gobgp_image,
                            log_level=parser_option.gobgp_log_level)
        p1 = FRRContainer(name='p1', asn=65001, router_id='192.168.0.2')
        p2 = FRRContainer(name='p2', asn=65002, router_id='192.168.0.3')
        c1 = FRRContainer(name='c1', asn=65003, router_id='192.168.0.4')
        n1 = FRRContainer(name='n1', asn=65004, router_id='192.168.0.5')
        m1 = FRRContainer(name='m1', asn=65005, router_id='192.168.0.6')

        p1.add_route('10.1.0.0/16')
        p2.add_route('10.2.0.0/16')
        c1.add_route('10.3.0.0/16')

        time.sleep(max(ctn.run() for ctn in [g1, p1, p2, c1, n1, m1]))
        g1.add_route('10.0.0.0/16')

        timers = {'connect-retry': 5}
        g1.add_peer(p1, local_role='customer', timers=timers)
        p1.add_peer(g1, local_role='provider')
        g1.add_peer(p2, local_role='customer', strict_roles=False, timers=timers)
        p2.add_peer(g1)
        g1.add_peer(c1, local_role='provider', timers=timers)
        c1.add_peer(g1, local_role='customer')
        g1.add_peer(n1, local_role='provider', strict_roles=False, timers=timers)
        n1.add_peer(g1)
        p1.add_peer(n1, local_role='provider', strict_roles=False)
        n1.add_peer(p1)

        cls.g1, cls.p1, cls.p2, cls.c1, cls.n1, cls.m1 = g1, p1, p2, c1, n1, m1
        cls.timers = timers

    def _otc_in_frr(self, ctn, prefix, aspath):
        return [p.get('otc') for p in ctn.get_global_rib(prefix) if p['aspath']['string'] == aspath]

    def _otc_in_gobgp(self, path):
        attr = extract_path_attribute(path, BGP_ATTR_TYPE_ONLY_TO_CUSTOMER)
        return attr['as'] if attr else None

    # The sessions with p1 and c1 are strict, so they need the roles of both sides.
    def test_01_neighbor_established(self):
        for ctn in [self.p1, self.p2, self.c1, self.n1]:
            self.g1.wait_for(expected_state=BGP_FSM_ESTABLISHED, peer=ctn)
        self.n1.wait_for(expected_state=BGP_FSM_ESTABLISHED, peer=self.p1)

        self.assertEqual(self.p1.get_neighbor(self.g1)['remoteRole'], 'customer')
        self.assertEqual(self.c1.get_neighbor(self.g1)['remoteRole'], 'provider')

    # A provider gets the routes of g1 and of its customer, but not the routes of
    # the other provider.
    def test_02_routes_to_provider(self):
        def _received():
            self.assertIn('10.1.0.0/16', [d['prefix'] for d in self.g1.get_global_rib()])
        assert_several_times(_received)

        # If g1 sent the route of p1, it would be before this one.
        self.g1.add_route('10.4.0.0/16')

        def _f():
            self.assertEqual(set(self.p2.get_global_rib()),
                             {'10.0.0.0/16', '10.2.0.0/16', '10.3.0.0/16', '10.4.0.0/16'})
        assert_several_times(_f)

    # A customer gets all routes, with OTC. g1 adds it to the routes of p2 on
    # receipt, and to its own routes and the ones of c1 when it sends them.
    def test_03_routes_to_customer(self):
        def _f():
            for ctn, prefix, aspath, otc in [
                (self.c1, '10.0.0.0/16', '65000', 65000),
                (self.c1, '10.1.0.0/16', '65000 65001', 65001),
                (self.c1, '10.2.0.0/16', '65000 65002', 65002),
                (self.n1, '10.0.0.0/16', '65000', 65000),
                (self.n1, '10.2.0.0/16', '65000 65002', 65002),
                (self.n1, '10.3.0.0/16', '65000 65003', 65000),
            ]:
                self.assertEqual(self._otc_in_frr(ctn, prefix, aspath), [otc], (ctn.name, prefix))
        assert_several_times(_f)

    # n1 sends the route of p1 to g1. OTC of p1 shows that it is a leak.
    def test_04_route_leak(self):
        def _f():
            leaked = [p for p in self.g1.get_adj_rib_in(self.n1) if p['prefix'] == '10.1.0.0/16']
            self.assertEqual([p['aspath'] for p in leaked], [[65004, 65001]])
            self.assertEqual(self._otc_in_gobgp(leaked[0]), 65001)

            rib = {d['prefix']: d['paths'] for d in self.g1.get_global_rib()}
            self.assertEqual([p['aspath'] for p in rib['10.1.0.0/16']], [[65001]])
            self.assertEqual(self._otc_in_gobgp(rib['10.1.0.0/16'][0]), 65001)
            self.assertIsNone(self._otc_in_gobgp(rib['10.3.0.0/16'][0]))
        assert_several_times(_f)

    def test_05_role_mismatch(self):
        self.g1.add_peer(self.m1, local_role='customer', timers=self.timers)
        self.m1.add_peer(self.g1, local_role='customer')

        def _f():
            self.assertIn('Role Mismatch', self.m1.get_neighbor(self.g1).get('lastNotificationReason', ''))
        assert_several_times(_f)
        self.assertNotEqual(self.g1.get_neighbor_state(self.m1), BGP_FSM_ESTABLISHED)
