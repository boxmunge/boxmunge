//go:build linux || darwin

// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// OpenAdminListener reads BOXMUNGE_ADMIN_SOCKET when path is empty. It refuses
// a live listener and non-socket entries; a stale socket is removed under a lock.
func OpenAdminListener(path string) (net.Listener, error) {
	if path == "" {
		path = os.Getenv("BOXMUNGE_ADMIN_SOCKET")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("set BOXMUNGE_ADMIN_SOCKET to an absolute private socket path")
	}
	// The platform gives the app a private parent; bind/chmod is hidden inside it.
	if err := privateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	var listener *net.UnixListener
	err := lockFile(path+".listen.lock", func() error {
		old, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			if old.Mode()&os.ModeSocket == 0 {
				return errors.New("admin path is not a socket; inspect it before restarting")
			}
			connection, probe := net.DialTimeout("unix", path, time.Second)
			if probe == nil {
				connection.Close()
				return errors.New("an admin server is already listening; stop it first")
			}
			if !staleProbeError(probe) {
				return probe
			}
			current, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if !os.SameFile(old, current) {
				return errors.New("admin socket changed during startup; retry")
			}
			if err := os.Remove(path); err != nil {
				return err
			}
		}
		listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			return err
		}
		if err := os.Chmod(path, 0600); err != nil {
			listener.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return listener, nil
}

func staleProbeError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

// ListenAdmin serves an existing handler on the private admin socket. Verify
// signed requests in the handler before reading or changing application data.
func ListenAdmin(handler http.Handler) error {
	listener, err := OpenAdminListener("")
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	return server.Serve(listener)
}

// VerifyHTTP preserves the body for the handler and uses the raw wire target.
// The server's Header map retains repeated values, which Verify refuses.
func VerifyHTTP(request *http.Request, keys Keys, replay ReplayStore, now time.Time) (Identity, error) {
	var source io.Reader = bytes.NewReader(nil)
	if request.Body != nil {
		source = request.Body
	}
	body, err := io.ReadAll(io.LimitReader(source, 16385))
	if err != nil {
		return Identity{}, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	headers := make([][2]string, 0, len(request.Header))
	for name, values := range request.Header {
		for _, value := range values {
			headers = append(headers, [2]string{name, value})
		}
	}
	target := request.RequestURI
	if target == "" {
		target = request.URL.RequestURI()
	}
	return Verify(Request{Method: request.Method, Target: target, Body: body, Headers: headers}, keys, replay, now)
}
