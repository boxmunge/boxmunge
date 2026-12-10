// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
)

var eventName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// WriteEvent writes and flushes one JSON event after request verification.
// Send heartbeat comments while idle; the relay's idle deadline is 90 seconds.
// The relay also applies manifest max_event_bytes (4096 by default).
// Names snapshot and dropped are reserved for relay control records.
func WriteEvent(w http.ResponseWriter, name string, value any) error {
	if !eventName.MatchString(name) || name == "dropped" || name == "snapshot" {
		return errors.New("invalid app event name")
	}
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(body) > 16384 {
		return errors.New("event JSON exceeds 16 KiB")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	if _, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, body); err != nil {
		return err
	}
	return http.NewResponseController(w).Flush()
}
