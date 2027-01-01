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

package main

import (
	"context"
	"testing"

	"github.com/osrg/gobgp/v5/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func Test_ParseNeighborSet(t *testing.T) {
	ds, err := parseNeighborSet([]string{"ns1", "10.0.0.1", "2001:db8::1", "10.0.0.0/24", "2001:db8::/64"})
	require.NoError(t, err)
	assert.Equal(t, api.DefinedType_DEFINED_TYPE_NEIGHBOR, ds.DefinedType)
	assert.Equal(t, "ns1", ds.Name)
	assert.Equal(t, []string{"10.0.0.1/32", "2001:db8::1/128", "10.0.0.0/24", "2001:db8::/64"}, ds.List)

	_, err = parseNeighborSet([]string{"ns1", "10.0.0.0/33"})
	assert.Error(t, err)

	ds, err = parseNeighborSet([]string{"ns1", "fe80::1%eth0", "fe80::1%eth1/128"})
	require.NoError(t, err)
	assert.Equal(t, []string{"fe80::1%eth0", "fe80::1%eth1/128"}, ds.List)
}

type fakeStatementClient struct {
	api.GoBgpServiceClient
	added   *api.Statement
	deleted *api.Statement
}

func (c *fakeStatementClient) AddStatement(_ context.Context, r *api.AddStatementRequest, _ ...grpc.CallOption) (*api.AddStatementResponse, error) {
	c.added = r.Statement
	return &api.AddStatementResponse{}, nil
}

func (c *fakeStatementClient) DeleteStatement(_ context.Context, r *api.DeleteStatementRequest, _ ...grpc.CallOption) (*api.DeleteStatementResponse, error) {
	c.deleted = r.Statement
	return &api.DeleteStatementResponse{}, nil
}

func Test_ModConditionEq(t *testing.T) {
	previousClient := client
	t.Cleanup(func() { client = previousClient })

	for _, op := range []string{cmdAdd, cmdDel} {
		t.Run(op, func(t *testing.T) {
			fake := &fakeStatementClient{}
			client = fake
			sent := func() *api.Statement {
				if op == cmdAdd {
					return fake.added
				}
				return fake.deleted
			}

			require.NoError(t, modCondition("s1", op, []string{"local-pref-eq", "200"}))
			require.NotNil(t, sent().GetConditions().GetLocalPrefEq())
			assert.Equal(t, uint32(200), sent().Conditions.LocalPrefEq.Value)
			assert.Nil(t, sent().Conditions.MedEq)

			require.NoError(t, modCondition("s1", op, []string{"med-eq", "100"}))
			require.NotNil(t, sent().GetConditions().GetMedEq())
			assert.Equal(t, uint32(100), sent().Conditions.MedEq.Value)
			assert.Nil(t, sent().Conditions.LocalPrefEq)
		})
	}
}
