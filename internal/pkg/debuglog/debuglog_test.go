// Copyright (C) 2026 The GoBGP Authors.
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

package debuglog_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/internal/pkg/debuglog"
)

type countedStringer struct{ calls int }

func (v *countedStringer) String() string {
	v.calls++
	return "a quoted \"value\"\nwith a newline"
}

func TestLazyDisabled(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo}))
	value := &countedStringer{}
	debuglog.Log(logger, "ignored", slog.Any("value", debuglog.Lazy(value)))
	if value.calls != 0 {
		t.Fatalf("String called %d times with debug disabled", value.calls)
	}
}

func TestLazyOutput(t *testing.T) {
	for _, json := range []bool{false, true} {
		name := "text"
		if json {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			var want, got bytes.Buffer
			options := &slog.HandlerOptions{Level: slog.LevelDebug, ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
				if attr.Key == slog.TimeKey {
					return slog.Attr{}
				}
				return attr
			}}
			makeLogger := func(w io.Writer) *slog.Logger {
				if json {
					return slog.New(slog.NewJSONHandler(w, options))
				}
				return slog.New(slog.NewTextHandler(w, options))
			}
			value := &countedStringer{}
			addr := netip.MustParseAddr("2001:db8::1")
			makeLogger(&want).Debug("message", slog.String("Topic", "Table"),
				slog.String("value", value.String()), slog.String("address", addr.String()),
				slog.Int("number", 42), slog.Any("data", []string{"a", "b"}), slog.Bool("enabled", true))
			value.calls = 0
			debuglog.Log(makeLogger(&got), "message", slog.String("Topic", "Table"),
				slog.Any("value", debuglog.Lazy(value)), slog.Any("address", debuglog.Lazy(addr)),
				slog.Int("number", 42), slog.Any("data", []string{"a", "b"}), slog.Bool("enabled", true))
			if value.calls != 1 {
				t.Fatalf("String called %d times, want 1", value.calls)
			}
			if got.String() != want.String() {
				t.Fatalf("output changed:\ngot:  %s\nwant: %s", &got, &want)
			}
		})
	}
}
