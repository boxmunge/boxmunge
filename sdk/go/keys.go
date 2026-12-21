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
	doc, err := keyObject(raw, "version", "project", "keys")
	if err != nil {
		return Keys{}, err
	}
	var version int
	var project string
	var entries []json.RawMessage
	if json.Unmarshal(doc["version"], &version) != nil || version != 1 ||
		json.Unmarshal(doc["project"], &project) != nil || !uuidPattern.MatchString(project) ||
		json.Unmarshal(doc["keys"], &entries) != nil || len(entries) < 1 || len(entries) > 8 {
		return Keys{}, errors.New("invalid platform public key document")
	}
	result := Keys{Audience: project, Public: map[string]ed25519.PublicKey{}}
	for _, rawEntry := range entries {
		entry, err := keyObject(rawEntry, "id", "public")
		if err != nil {
			return Keys{}, err
		}
		var id, public string
		if json.Unmarshal(entry["id"], &id) != nil || json.Unmarshal(entry["public"], &public) != nil {
			return Keys{}, errors.New("invalid platform public key entry")
		}
		key, err := rawBase64(public, ed25519.PublicKeySize)
		if err != nil {
			return Keys{}, err
		}
		hash := sha256.Sum256(key)
		if hex.EncodeToString(hash[:]) != id || result.Public[id] != nil {
			return Keys{}, errors.New("invalid or duplicate public key id")
		}
		result.Public[id] = ed25519.PublicKey(key)
	}
	return result, nil
}

// keyObject keeps exact field names and refuses duplicates before decoding values.
func keyObject(raw []byte, fields ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("public key fields must be an object")
	}
	allowed := make(map[string]bool, len(fields))
	for _, field := range fields {
		allowed[field] = true
	}
	result := make(map[string]json.RawMessage, len(fields))
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || !allowed[name] || result[name] != nil {
			return nil, errors.New("unknown or duplicate public key document field")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		result[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF || len(result) != len(fields) {
		return nil, errors.New("missing fields or trailing public key data")
	}
	return result, nil
}
