// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"math"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteEventFlushesACompleteJSONFrame(t *testing.T) {
	response := httptest.NewRecorder()
	if err := WriteEvent(response, "changed", map[string]any{"message": "hello\nworld"}); err != nil {
		t.Fatal(err)
	}
	if response.Body.String() != "event: changed\ndata: {\"message\":\"hello\\nworld\"}\n\n" || !response.Flushed || response.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatal("event was not encoded and flushed", response)
	}
}

func TestWriteEventRejectsNamesSizesAndInvalidJSONBeforeWriting(t *testing.T) {
	for _, test := range []struct {
		name  string
		value any
	}{{"dropped", true}, {"snapshot", true}, {"bad\nevent", true}, {"UPPER", true}, {"ok", strings.Repeat("x", 16384)}, {"ok", math.Inf(1)}} {
		response := httptest.NewRecorder()
		if err := WriteEvent(response, test.name, test.value); err == nil || response.Body.Len() != 0 {
			t.Fatal("invalid event was written", test)
		}
	}
}
