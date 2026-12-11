//go:build !linux && !darwin

// SPDX-License-Identifier: Apache-2.0
package admin

import "errors"

var errReplaced = errors.New("storage inode replaced during publication")
var errUnsupported = errors.New("platform key files and replay storage require Linux or macOS; supply Keys and a durable ReplayStore on this platform")

func readPlain(path string, limit int64) ([]byte, error) { return nil, errUnsupported }
func lockFile(path string, operation func() error) error { return errUnsupported }
func privateDirectory(path string) error                 { return errUnsupported }
