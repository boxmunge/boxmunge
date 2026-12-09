// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// LoadProjectKeys reads BOXMUNGE_ADMIN_KEYS when path is empty. Reload for each
// request, or watch the file and retry unknown key ids after reloading.
func LoadProjectKeys(path string) (Keys, error) {
	if path == "" {
		path = os.Getenv("BOXMUNGE_ADMIN_KEYS")
	}
	if path == "" {
		return Keys{}, errors.New("set BOXMUNGE_ADMIN_KEYS to the platform public key file")
	}
	var raw []byte
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		raw, err = readPlain(path, 16384)
		if !errors.Is(err, errReplaced) {
			break
		}
	}
	if err != nil {
		return Keys{}, err
	}
	var doc struct {
		Version int    `json:"version"`
		Project string `json:"project"`
		Keys    []struct {
			ID     string `json:"id"`
			Public string `json:"public"`
		} `json:"keys"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return Keys{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Keys{}, errors.New("invalid trailing public key data")
	}
	if doc.Version != 1 || !uuidPattern.MatchString(doc.Project) || len(doc.Keys) < 1 || len(doc.Keys) > 8 {
		return Keys{}, errors.New("invalid platform public key document")
	}
	result := Keys{Audience: doc.Project, Public: map[string]ed25519.PublicKey{}}
	for _, entry := range doc.Keys {
		key, err := rawBase64(entry.Public, ed25519.PublicKeySize)
		if err != nil {
			return Keys{}, err
		}
		hash := sha256.Sum256(key)
		if hex.EncodeToString(hash[:]) != entry.ID || result.Public[entry.ID] != nil {
			return Keys{}, errors.New("invalid or duplicate public key id")
		}
		result.Public[entry.ID] = ed25519.PublicKey(key)
	}
	return result, nil
}
