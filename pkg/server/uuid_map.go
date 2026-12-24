// Copyright (C) 2026 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"sync"

	"github.com/google/uuid"

	"github.com/osrg/gobgp/v4/internal/pkg/table"
)

// uuidMap finds the path in the global table by the UUID that AddPath gave
// to it. It has a lock because a route received from a peer can remove a
// local path (EVPN MAC mobility), and that does not run in a management
// operation.
type uuidMap struct {
	mu    sync.Mutex
	paths map[uuid.UUID]*table.Path
}

func newUUIDMap() *uuidMap {
	return &uuidMap{paths: make(map[uuid.UUID]*table.Path)}
}

func (m *uuidMap) get(id uuid.UUID) *table.Path {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.paths[id]
}

func (m *uuidMap) clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.paths)
}

// update applies the result of a table update for path. Most paths have no
// UUID, and the lock is not taken for them.
func (m *uuidMap) update(path *table.Path, updates []*table.Update) {
	for _, u := range updates {
		if u.Removed == nil {
			continue
		}
		if id := u.Removed.UUID(); id != nil {
			m.mu.Lock()
			delete(m.paths, *id)
			m.mu.Unlock()
		}
	}
	if path.IsWithdraw {
		return
	}
	if id := path.UUID(); id != nil {
		m.mu.Lock()
		m.paths[*id] = path
		m.mu.Unlock()
	}
}
