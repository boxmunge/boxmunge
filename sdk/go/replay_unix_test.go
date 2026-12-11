//go:build linux || darwin

// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func makeFIFO(path string) error { return syscall.Mkfifo(path, 0600) }

func TestFileReplayPersistsAcrossProcesses(t *testing.T) {
	if os.Getenv("BOXMUNGE_REPLAY_HELPER") == "1" {
		store, err := NewFileReplay(os.Getenv("BOXMUNGE_REPLAY_DIRECTORY"), 2)
		if err != nil {
			t.Fatal(err)
		}
		store.Clock = func() time.Time { return time.Unix(1000, 0) }
		accepted, err := store.Claim("approval:project", "approval", 2000)
		if err != nil || accepted {
			t.Fatalf("persisted approval accepted=%v: %v", accepted, err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "replay")
	store, err := NewFileReplay(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	store.Clock = func() time.Time { return time.Unix(1000, 0) }
	if accepted, err := store.Claim("approval:project", "approval", 2000); err != nil || !accepted {
		t.Fatalf("claim=%v: %v", accepted, err)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestFileReplayPersistsAcrossProcesses$")
	command.Env = append(os.Environ(), "BOXMUNGE_REPLAY_HELPER=1", "BOXMUNGE_REPLAY_DIRECTORY="+path)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
}

func TestFileReplayIsAtomicAndBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay")
	first, err := NewFileReplay(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewFileReplay(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	first.Clock = func() time.Time { return time.Unix(1000, 0) }
	second.Clock = first.Clock
	results := make(chan bool, 2)
	var group sync.WaitGroup
	for _, store := range []*FileReplay{first, second} {
		group.Add(1)
		go func(store *FileReplay) {
			defer group.Done()
			accepted, err := store.Claim("key", "nonce", 1065)
			if err != nil {
				t.Error(err)
			}
			results <- accepted
		}(store)
	}
	group.Wait()
	close(results)
	count := 0
	for accepted := range results {
		if accepted {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("accepted %d duplicate claims", count)
	}
	if accepted, err := second.Claim("key", "different", 1065); err != nil || accepted {
		t.Fatalf("full store=%v: %v", accepted, err)
	}
	second.Clock = func() time.Time { return time.Unix(1066, 0) }
	if accepted, err := second.Claim("key", "different", 1125); err != nil || !accepted {
		t.Fatalf("expired entry=%v: %v", accepted, err)
	}
}

func TestFileReplayRefusesCorruptOrLinkedStorage(t *testing.T) {
	for _, kind := range []string{"corrupt", "symlink", "hardlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "replay")
			store, err := NewFileReplay(dir, 2)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "claims.json")
			target := filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(target, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "corrupt":
				err = os.WriteFile(path, []byte(`{}`), 0600)
			case "symlink":
				err = os.Symlink(target, path)
			case "hardlink":
				err = os.Link(target, path)
			case "fifo":
				err = makeFIFO(path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if accepted, err := store.Claim("key", "nonce", time.Now().Unix()+60); err == nil || accepted {
				t.Fatalf("invalid store=%v: %v", accepted, err)
			}
		})
	}
}

func TestFileReplayPrunesBeforeApplyingLowerCapacity(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "replay")
	store, err := NewFileReplay(directory, 3)
	if err != nil {
		t.Fatal(err)
	}
	store.Clock = func() time.Time { return time.Unix(1000, 0) }
	for _, value := range []string{"one", "two", "three"} {
		if accepted, err := store.Claim("key", value, 1001); err != nil || !accepted {
			t.Fatalf("initial claim=%v: %v", accepted, err)
		}
	}
	restarted, err := NewFileReplay(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	restarted.Clock = func() time.Time { return time.Unix(1000, 0) }
	if accepted, err := restarted.Claim("key", "full", 1065); err != nil || accepted {
		t.Fatalf("live claims must still fill the lower capacity: %v %v", accepted, err)
	}
	restarted.Clock = func() time.Time { return time.Unix(1002, 0) }
	if accepted, err := restarted.Claim("key", "fresh", 1065); err != nil || !accepted {
		t.Fatalf("expired claims should be pruned: %v %v", accepted, err)
	}
}
