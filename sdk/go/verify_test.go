//go:build linux || darwin

// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type vectorKey struct {
	ID     string `json:"id"`
	Public string `json:"public"`
}
type vectorAttempt struct {
	Headers [][2]string `json:"headers"`
}
type vectorCase struct {
	Rule     string          `json:"rule"`
	Name     string          `json:"name"`
	Method   string          `json:"method"`
	Target   string          `json:"path"`
	Body     string          `json:"body_base64"`
	Headers  [][2]string     `json:"headers"`
	Audience string          `json:"audience"`
	Now      float64         `json:"now"`
	Expected []bool          `json:"expected"`
	Attempts []vectorAttempt `json:"attempts"`
	Keys     *[]vectorKey    `json:"keys"`
	Claim    string          `json:"claim"`
}
type keyCase struct {
	Name     string          `json:"name"`
	Document json.RawMessage `json:"document"`
	Raw      string          `json:"raw"`
	Kind     string          `json:"kind"`
	Expected bool            `json:"expected"`
}
type suite struct {
	Version  int          `json:"version"`
	Keys     []vectorKey  `json:"keys"`
	Cases    []vectorCase `json:"cases"`
	KeyFiles []keyCase    `json:"key_files"`
}

func vectors(t *testing.T) suite {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var result suite
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Version != 2 {
		t.Fatal("unsupported conformance suite version")
	}
	return result
}

type memoryClaims struct {
	used map[[2]string]bool
	mode string
}

func (store *memoryClaims) Claim(scope, value string, expires int64) (bool, error) {
	if store.mode == "error" {
		return false, errors.New("synthetic storage failure")
	}
	// The typed Go interface cannot return a truthy non-boolean.
	if store.mode == "false" || store.mode == "truthy" {
		return false, nil
	}
	pair := [2]string{scope, value}
	if store.used[pair] {
		return false, nil
	}
	store.used[pair] = true
	return true, nil
}

func TestSharedRequestVectors(t *testing.T) {
	suite := vectors(t)
	for _, vector := range suite.Cases {
		t.Run(vector.Name, func(t *testing.T) {
			selected := suite.Keys
			if vector.Keys != nil {
				selected = *vector.Keys
			}
			keys := Keys{Audience: vector.Audience, Public: map[string]ed25519.PublicKey{}}
			for _, entry := range selected {
				key, err := base64.RawURLEncoding.DecodeString(entry.Public)
				if err != nil {
					t.Fatal(err)
				}
				keys.Public[entry.ID] = ed25519.PublicKey(key)
			}
			body, err := base64.StdEncoding.DecodeString(vector.Body)
			if err != nil {
				t.Fatal(err)
			}
			store := &memoryClaims{used: map[[2]string]bool{}, mode: vector.Claim}
			for index, expected := range vector.Expected {
				headers := vector.Headers
				if len(vector.Attempts) > index && vector.Attempts[index].Headers != nil {
					headers = vector.Attempts[index].Headers
				}
				seconds := int64(vector.Now)
				now := time.Unix(seconds, int64((vector.Now-float64(seconds))*1e9))
				_, err := Verify(Request{Method: vector.Method, Target: vector.Target, Body: body, Headers: headers}, keys, store, now)
				if (err == nil) != expected {
					t.Fatalf("attempt %d: accepted=%v, expected=%v: %v", index, err == nil, expected, err)
				}
			}
			anyAccepted := false
			for _, expected := range vector.Expected {
				anyAccepted = anyAccepted || expected
			}
			if vector.Rule != "replay" && !anyAccepted && len(store.used) != 0 {
				t.Fatal("invalid request consumed a replay claim")
			}

		})
	}
}

func TestSharedPublicKeyFiles(t *testing.T) {
	for _, vector := range vectors(t).KeyFiles {
		t.Run(vector.Name, func(t *testing.T) {
			dir := t.TempDir()
			path, source := filepath.Join(dir, "keys.json"), filepath.Join(dir, "source.json")
			body := []byte(vector.Document)
			if vector.Raw != "" {
				body = []byte(vector.Raw)
			}
			if vector.Kind == "oversize" {
				body = append(body, make([]byte, 16385)...)
			}
			if err := os.WriteFile(source, body, 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch vector.Kind {
			case "symlink":
				err = os.Symlink(source, path)
			case "hardlink":
				err = os.Link(source, path)
			case "fifo":
				err = makeFIFO(path)
			default:
				err = os.WriteFile(path, body, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = LoadProjectKeys(path)
			if (err == nil) != vector.Expected {
				t.Fatalf("accepted=%v, expected=%v: %v", err == nil, vector.Expected, err)
			}
		})
	}
}
