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

import json

from lib.base import (
    BGPContainer,
    CmdBuffer,
    BGP_FSM_ACTIVE,
    BGP_FSM_ESTABLISHED,
    BGP_FSM_IDLE,
    indent,
    wait_for_completion,
    yellow,
)


class FRRContainer(BGPContainer):

    SHARED_VOLUME = '/etc/frr'
    # The names of the roles in GoBGP that FRR has another name for.
    LOCAL_ROLES = {'rs': 'rs-server'}

    def __init__(self, name, asn, router_id,
                 ctn_image_name='quay.io/frrouting/frr:10.5.1'):
        super(FRRContainer, self).__init__(name, asn, router_id,
                                           ctn_image_name)
        self.shared_volumes.append((self.config_dir, self.SHARED_VOLUME))

    def run(self):
        super(FRRContainer, self).run()

        def _is_running():
            return self.local("vtysh -d bgpd -c 'show bgp summary'"
                              " > /dev/null 2>&1; echo $?", capture=True) == '0'

        wait_for_completion(_is_running)
        return self.WAIT_FOR_BOOT

    def create_config(self):
        with open('{0}/daemons'.format(self.config_dir), 'w') as f:
            f.write('bgpd=yes\nvtysh_enable=yes\n')
        with open('{0}/vtysh.conf'.format(self.config_dir), 'w') as f:
            f.write('service integrated-vtysh-config\n')

        c = CmdBuffer()
        c << 'router bgp {0}'.format(self.asn)
        c << ' bgp router-id {0}'.format(self.router_id)
        c << ' no bgp ebgp-requires-policy'
        c << ' no bgp network import-check'
        for info in self.peers.values():
            addr = info['neigh_addr'].split('/')[0]
            c << ' neighbor {0} remote-as {1}'.format(addr, info['remote_as'])
            c << ' neighbor {0} timers connect 5'.format(addr)
            if info['local_role']:
                role = self.LOCAL_ROLES.get(info['local_role'], info['local_role'])
                strict = '' if info['strict_roles'] is False else ' strict-mode'
                c << ' neighbor {0} local-role {1}{2}'.format(addr, role, strict)
        c << ' address-family ipv4 unicast'
        for prefix in self._extract_routes(['ipv4']):
            c << '  network {0}'.format(prefix)
        c << ' exit-address-family'

        with open('{0}/frr.conf'.format(self.config_dir), 'w') as f:
            print(yellow('[{0}\'s new frr.conf]'.format(self.name)))
            print(yellow(indent(str(c))))
            f.write(str(c) + '\n')

    # This adds to the running configuration. It does not remove anything.
    def reload_config(self):
        self.local('vtysh -f {0}/frr.conf'.format(self.SHARED_VOLUME), capture=True)

    def _show_json(self, cmd):
        return json.loads(self.local("vtysh -c '{0} json'".format(cmd), capture=True))

    def get_global_rib(self, prefix='', rf='ipv4'):
        rib = self._show_json('show bgp {0} unicast {1}'.format(rf, prefix))
        if prefix:
            return rib.get('paths', [])
        return rib.get('routes', {})

    def get_neighbor(self, peer):
        addr = self.peer_name(peer)
        return self._show_json('show bgp neighbors {0}'.format(addr))[addr]

    def get_neighbor_state(self, peer):
        return {
            'Idle': BGP_FSM_IDLE,
            'Active': BGP_FSM_ACTIVE,
            'Established': BGP_FSM_ESTABLISHED,
        }.get(self.get_neighbor(peer)['bgpState'], 'unknown')
