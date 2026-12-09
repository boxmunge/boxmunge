// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// FileReplay uses one private directory shared by all workers. Transactions
// lock a stable file while atomically replacing the claim data and fsyncing it.
type FileReplay struct {
	Directory string
	Capacity  int
	Clock     func() time.Time
	mu        sync.Mutex
}

type claim struct {
	Scope   string `json:"scope"`
	Value   string `json:"value"`
	Expires int64  `json:"expires"`
}

type claims struct {
	Version int     `json:"version"`
	Entries []claim `json:"entries"`
}

func NewFileReplay(directory string, capacity int) (*FileReplay, error) {
	if directory == "" || capacity < 1 || capacity > 65536 {
		return nil, errors.New("replay storage needs a private directory and capacity 1–65536")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	if err := privateDirectory(directory); err != nil {
		return nil, err
	}
	return &FileReplay{Directory: directory, Capacity: capacity, Clock: time.Now}, nil
}

func (store *FileReplay) Claim(scope, value string, expires int64) (bool, error) {
	if store == nil {
		return false, errors.New("durable replay storage is required")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(scope) == 0 || len(scope) > 256 || len(value) == 0 || len(value) > 256 || store.Clock == nil {
		return false, errors.New("invalid replay claim or clock")
	}
	accepted := false
	err := lockFile(filepath.Join(store.Directory, "lock"), func() error {
		if err := privateDirectory(store.Directory); err != nil {
			return err
		}
		now := store.Clock().Unix()
		if expires < now {
			return nil
		}
		doc := claims{Version: 1, Entries: []claim{}}
		raw, err := readPlain(filepath.Join(store.Directory, "claims.json"), 16*1024*1024)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&doc); err != nil {
				return err
			}
			if err := decoder.Decode(new(any)); err != io.EOF {
				return errors.New("invalid trailing replay data")
			}
		}
		if err == nil {
			normalized, marshalError := json.Marshal(doc)
			if marshalError != nil || !bytes.Equal(normalized, raw) {
				return errors.New("replay storage is not in its canonical format")
			}
		}
		if doc.Version != 1 || doc.Entries == nil || len(doc.Entries) > store.Capacity {
			return errors.New("invalid replay storage version or capacity")
		}
		live, seen := make([]claim, 0, len(doc.Entries)+1), map[[2]string]bool{}
		for _, entry := range doc.Entries {
			pair := [2]string{entry.Scope, entry.Value}
			if entry.Scope == "" || len(entry.Scope) > 256 || entry.Value == "" || len(entry.Value) > 256 || entry.Expires < 0 || seen[pair] {
				return errors.New("invalid replay claim record")
			}
			seen[pair] = true
			if entry.Expires >= now {
				live = append(live, entry)
			}
		}
		for _, entry := range live {
			if entry.Scope == scope && entry.Value == value {
				return nil
			}
		}
		if len(live) >= store.Capacity {
			return nil
		}
		live = append(live, claim{Scope: scope, Value: value, Expires: expires})
		raw, err = json.Marshal(claims{Version: 1, Entries: live})
		if err != nil {
			return err
		}
		if err := durableReplace(store.Directory, "claims.json", raw); err != nil {
			return err
		}
		accepted = true
		return nil
	})
	return accepted, err
}

func durableReplace(directory, name string, body []byte) error {
	f, err := os.CreateTemp(directory, ".claim-")
	if err != nil {
		return err
	}
	temporary := f.Name()
	defer os.Remove(temporary)
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, filepath.Join(directory, name)); err != nil {
		return err
	}
	parent, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
