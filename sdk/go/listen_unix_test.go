//go:build linux || darwin

// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestStaleProbeErrors(t *testing.T) {
	for _, code := range []syscall.Errno{syscall.ECONNREFUSED, syscall.EACCES, syscall.EPERM, syscall.ETIMEDOUT, syscall.EIO} {
		want := code == syscall.ECONNREFUSED || code == syscall.EACCES || code == syscall.EPERM
		wrapped := fmt.Errorf("connect: %w", code)
		if got := staleProbeError(wrapped); got != want {
			t.Errorf("staleProbeError(%v)=%v, want %v", wrapped, got, want)
		}
	}
	if staleProbeError(nil) {
		t.Fatal("successful probe treated as stale")
	}
}

func socketDirectory(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bm-go-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestAdminListenerRefusesLiveAndRemovesStaleSockets(t *testing.T) {
	path := filepath.Join(socketDirectory(t), "admin.sock")
	first, err := OpenAdminListener(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("socket mode=%o", info.Mode().Perm())
	}
	if other, err := OpenAdminListener(path); err == nil {
		other.Close()
		t.Fatal("live listener accepted")
	}
	first.(*net.UnixListener).SetUnlinkOnClose(false)
	first.Close()
	second, err := OpenAdminListener(path)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("closed socket remains: %v", err)
	}
}

func TestAdminListenerRefusesOtherEntries(t *testing.T) {
	dir := socketDirectory(t)
	path := filepath.Join(dir, "admin.sock")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if listener, err := OpenAdminListener(path); err == nil {
		listener.Close()
		t.Fatal("regular file accepted")
	}
	if body, err := os.ReadFile(path); err != nil || string(body) != "keep" {
		t.Fatal("regular entry changed")
	}
	os.Remove(path)
	target := filepath.Join(dir, "another")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if listener, err := OpenAdminListener(path); err == nil {
		listener.Close()
		t.Fatal("symlink accepted")
	}
}

func TestHTTPVerificationPreservesRawBodyAndQuery(t *testing.T) {
	suite := vectors(t)
	var vector vectorCase
	for _, candidate := range suite.Cases {
		if candidate.Name == "valid_query" {
			vector = candidate
		}
	}
	dir := socketDirectory(t)
	path := filepath.Join(dir, "admin.sock")
	listener, err := OpenAdminListener(path)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "keys.json")
	for _, file := range suite.KeyFiles {
		if file.Name == "valid_multiple_keys" {
			if err := os.WriteFile(keyFile, file.Document, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	keys, err := LoadProjectKeys(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := NewFileReplay(filepath.Join(dir, "replay"), 8192)
	if err != nil {
		t.Fatal(err)
	}
	replay.Clock = func() time.Time { return time.Unix(1000, 0) }
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := VerifyHTTP(r, keys, replay, time.Unix(1000, 0))
		if err != nil {
			http.Error(w, err.Error(), 403)
			return
		}
		if identity.Project != vector.Audience {
			t.Error("wrong identity")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != 0 {
			t.Error("body changed")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"verified":true}`)
	})}
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() { server.Close(); <-done }()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	request, err := http.NewRequest(vector.Method, "http://admin"+vector.Target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range vector.Headers {
		request.Header.Add(header[0], header[1])
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || string(body) != `{"verified":true}` {
		t.Fatalf("reply=%d %s: %v", response.StatusCode, body, err)
	}
	// The same signed request cannot be used for a second delivery.
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatalf("replay status=%d", response.StatusCode)
	}
}

func TestAdminListenerUsesEnvironment(t *testing.T) {
	path := filepath.Join(socketDirectory(t), "admin.sock")
	t.Setenv("BOXMUNGE_ADMIN_SOCKET", path)
	listener, err := OpenAdminListener("")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("environment socket: %v", err)
	}
}

func TestAdminListenerRequiresAPrivateParent(t *testing.T) {
	directory := socketDirectory(t)
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if listener, err := OpenAdminListener(filepath.Join(directory, "admin.sock")); err == nil {
		listener.Close()
		t.Fatal("public socket parent accepted")
	}
}
