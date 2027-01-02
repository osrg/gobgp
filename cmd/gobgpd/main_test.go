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
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckTLSOptions(t *testing.T) {
	tests := []struct {
		name                        string
		enabled                     bool
		certFile, keyFile, clientCA string
		err                         string
	}{
		{name: "no TLS option"},
		{name: "TLS", enabled: true, certFile: "cert", keyFile: "key", clientCA: "ca"},
		{name: "client CA without --tls", certFile: "cert", keyFile: "key", clientCA: "ca", err: "--tls-client-ca-file requires --tls"},
		{name: "cert without --tls", certFile: "cert", err: "--tls-cert-file requires --tls"},
		{name: "key without --tls", keyFile: "key", err: "--tls-key-file requires --tls"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkTLSOptions(tt.enabled, tt.certFile, tt.keyFile, tt.clientCA)
			if tt.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.err)
			}
		})
	}
}
