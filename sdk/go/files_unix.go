//go:build linux || darwin

// SPDX-License-Identifier: Apache-2.0
package admin

import (
	"errors"
	"io"
	"os"
	"syscall"
)

var errReplaced = errors.New("storage inode replaced during publication")

func openPlain(path string, flags int, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
	if err != nil {
		return nil, err
	}
	stat, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	native, ok := stat.Sys().(*syscall.Stat_t)
	if stat.Mode().IsRegular() && ok && native.Nlink == 0 {
		f.Close()
		return nil, errReplaced
	}
	if !stat.Mode().IsRegular() || !ok || native.Nlink != 1 {
		f.Close()
		return nil, errors.New("storage must be a regular file with one link")
	}
	return f, nil
}

func readPlain(path string, limit int64) ([]byte, error) {
	f, err := openPlain(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("storage file exceeds its size limit")
	}
	return data, nil
}

func lockFile(path string, operation func() error) error {
	f, err := openPlain(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	native := info.Sys().(*syscall.Stat_t)
	if info.Mode().Perm() != 0600 || native.Uid != uint32(os.Geteuid()) {
		return errors.New("replay lock must belong to this app user with mode 0600")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return operation()
}

func privateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	native, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 || !ok || native.Uid != uint32(os.Geteuid()) {
		return errors.New("replay directory must belong to this app user with mode 0700")
	}
	return nil
}
