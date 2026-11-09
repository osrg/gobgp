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

package debuglog

import (
	"context"
	"fmt"
	"log/slog"
)

type lazy[T fmt.Stringer] struct{ v T }

func (l lazy[T]) LogValue() slog.Value { return slog.StringValue(l.v.String()) }

// Lazy defers String until the logging handler resolves the value.
func Lazy[T fmt.Stringer](v T) slog.LogValuer { return lazy[T]{v} }

func Log(l *slog.Logger, msg string, attrs ...slog.Attr) {
	l.LogAttrs(context.Background(), slog.LevelDebug, msg, attrs...)
}
