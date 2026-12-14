// SPDX-License-Identifier: Apache-2.0
// Package admin verifies requests to an application's private admin listener.
package admin

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ReplayStore must atomically and durably insert an unexpired unique pair.
// Every application worker must share the same store. Errors deny the request.
type ReplayStore interface {
	Claim(scope, value string, expires int64) (bool, error)
}

type Request struct {
	Method  string
	Target  string
	Body    []byte
	Headers [][2]string
}

type Keys struct {
	Audience string
	Public   map[string]ed25519.PublicKey
}

type Identity struct {
	Project   string `json:"project"`
	Principal string `json:"principal"`
	Approval  string `json:"approval,omitempty"`
	Expires   int64  `json:"expires"`
}

var (
	headerName       = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	visible          = regexp.MustCompile(`^[!-~]{1,256}$`)
	pathPattern      = regexp.MustCompile(`^/(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/)*[A-Za-z0-9_.-]*$`)
	uuidPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	principalPattern = regexp.MustCompile(`^(plugin|project):[a-z0-9][a-z0-9-]{0,62}$`)
	ulidPattern      = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	decimalPattern   = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`)
	base64Pattern    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	signedNames      = map[string]bool{"key-id": true, "project": true, "principal": true,
		"approval": true, "timestamp": true, "expires": true, "nonce": true, "signature": true}
)

func rawBase64(value string, size int) ([]byte, error) {
	if !base64Pattern.MatchString(value) {
		return nil, errors.New("invalid base64url value")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != size || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, errors.New("invalid base64url length or encoding")
	}
	return raw, nil
}

func validTarget(target string) bool {
	if len(target) > 8192 || strings.ContainsAny(target, "#\\") {
		return false
	}
	path, query, hasQuery := strings.Cut(target, "?")
	if len(path) > 256 || !pathPattern.MatchString(path) || strings.Contains(path, "//") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	if !hasQuery {
		return true
	}
	if query == "" {
		return false
	}
	for i := 0; i < len(query); i++ {
		c := query[i]
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@/?%", rune(c)) {
			return false
		}
		if c == '%' {
			if i+2 >= len(query) {
				return false
			}
			if _, err := hex.DecodeString(query[i+1 : i+3]); err != nil {
				return false
			}
			i += 2
		}
	}
	return true
}

// Verify binds the exact raw request target and body. It never normalizes URLs
// or JSON. A verified request is returned only after both replay claims persist.
func Verify(request Request, keys Keys, replay ReplayStore, now time.Time) (Identity, error) {
	deny := func(message string) (Identity, error) { return Identity{}, errors.New(message) }
	values := map[string]string{}
	for _, header := range request.Headers {
		if !headerName.MatchString(header[0]) {
			return deny("invalid header name")
		}
		name := strings.ToLower(header[0])
		if !strings.HasPrefix(name, "boxmunge-") {
			continue
		}
		name = strings.TrimPrefix(name, "boxmunge-")
		if !signedNames[name] || values[name] != "" || !visible.MatchString(header[1]) {
			return deny("unknown, duplicate or malformed signed header")
		}
		values[name] = header[1]
	}
	if len(values) != len(signedNames) {
		return deny("missing signed request headers")
	}
	if (request.Method != "GET" && request.Method != "POST") || !validTarget(request.Target) ||
		len(request.Body) > 16384 || (request.Method == "GET" && len(request.Body) != 0) {
		return deny("invalid admin method, target or body size")
	}
	if !uuidPattern.MatchString(values["project"]) || values["project"] != keys.Audience {
		return deny("request belongs to another project")
	}
	if !principalPattern.MatchString(values["principal"]) || (request.Method == "POST" && strings.HasPrefix(values["principal"], "project:")) {
		return deny("invalid principal")
	}
	if (request.Method == "GET" && values["approval"] != "-") ||
		(request.Method == "POST" && !ulidPattern.MatchString(values["approval"])) {
		return deny("invalid action approval id")
	}
	if !decimalPattern.MatchString(values["timestamp"]) || !decimalPattern.MatchString(values["expires"]) {
		return deny("invalid request time")
	}
	timestampRaw, err1 := strconv.ParseUint(values["timestamp"], 10, 53)
	expiresRaw, err2 := strconv.ParseUint(values["expires"], 10, 53)
	if err1 != nil || err2 != nil {
		return deny("request time exceeds the supported range")
	}
	timestamp, expires := int64(timestampRaw), int64(expiresRaw)
	clock := float64(now.Unix()) + float64(now.Nanosecond())/1e9
	if expires-timestamp != 60 || float64(timestamp) > clock+5 || clock > float64(expires) {
		return deny("request expired or its clock is wrong")
	}
	if _, err := rawBase64(values["nonce"], 32); err != nil {
		return deny(err.Error())
	}
	key := keys.Public[values["key-id"]]
	keyHash := sha256.Sum256(key)
	if len(key) != ed25519.PublicKeySize || hex.EncodeToString(keyHash[:]) != values["key-id"] {
		return deny("signing key is unknown; reload the platform public key file")
	}
	bodyHash := sha256.Sum256(request.Body)
	message := strings.Join([]string{"boxmunge-app-v1", values["key-id"], request.Method, request.Target,
		hex.EncodeToString(bodyHash[:]), values["project"], values["principal"], values["approval"],
		values["timestamp"], values["expires"], values["nonce"], ""}, "\n")
	signature, err := rawBase64(values["signature"], ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(key, []byte(message), signature) {
		return deny("request signature is invalid")
	}
	if replay == nil {
		return deny("durable replay storage is required")
	}
	accepted, err := replay.Claim(values["key-id"], values["nonce"], expires+5)
	if err != nil || !accepted {
		return deny("request was replayed or replay storage is unavailable")
	}
	approval := values["approval"]
	if request.Method == "POST" {
		accepted, err = replay.Claim("approval:"+keys.Audience, approval, timestamp+86400)
		if err != nil || !accepted {
			return deny("approval was replayed or replay storage is unavailable")
		}
	} else {
		approval = ""
	}
	return Identity{Project: keys.Audience, Principal: values["principal"], Approval: approval, Expires: expires}, nil
}
