// Copyright (C) 2026 The GoBGP Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oc

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicyZeroValueFieldPresence(t *testing.T) {
	config := `
[global.config]
  as = 65000
  router-id = "192.0.2.1"

[[policy-definitions]]
  name = "zero-values"
  [[policy-definitions.statements]]
    name = "explicit-zero"
    [policy-definitions.statements.conditions.bgp-conditions]
      med-eq = 0
      local-pref-eq = 0
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
    [policy-definitions.statements.actions.bgp-actions]
      set-local-pref = 0
  [[policy-definitions.statements]]
    name = "omitted"
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
`
	cfg, err := ReadConfig(strings.NewReader(config), "toml")
	require.NoError(t, err)
	require.Len(t, cfg.PolicyDefinitions, 1)
	require.Len(t, cfg.PolicyDefinitions[0].Statements, 2)

	explicit := cfg.PolicyDefinitions[0].Statements[0]
	assert.True(t, explicit.Conditions.BgpConditions.MedEqSet)
	assert.True(t, explicit.Conditions.BgpConditions.LocalPrefEqSet)
	assert.True(t, explicit.Actions.BgpActions.SetLocalPrefSet)
	assert.Equal(t, uint32(0), explicit.Conditions.BgpConditions.MedEq)
	assert.Equal(t, uint32(0), explicit.Conditions.BgpConditions.LocalPrefEq)
	assert.Equal(t, uint32(0), explicit.Actions.BgpActions.SetLocalPref)

	omitted := cfg.PolicyDefinitions[0].Statements[1]
	assert.False(t, omitted.Conditions.BgpConditions.MedEqSet)
	assert.False(t, omitted.Conditions.BgpConditions.LocalPrefEqSet)
	assert.False(t, omitted.Actions.BgpActions.SetLocalPrefSet)
}
