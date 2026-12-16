package contexts

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// requireAbsolute refuses a relative config directory before anything is
// created: it would resolve against the working directory, typically putting
// credentials inside whatever repository the command ran from.
func requireAbsolute(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("config dir must be an absolute path, got %q", dir)
	}
	return nil
}

// ensurePrivateDir creates dir with mode 0700 and clears group and other bits
// on an existing one, leaving the owner bits alone. Windows has no such bits.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return os.Chmod(dir, perm&^0o077)
	}
	return nil
}

// readConfigFile reads name inside dir, returning nil data when it doesn't
// exist. A symlink, or anything other than a regular file, is refused; the
// type is checked before opening so a FIFO can't block the read.
func readConfigFile(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	before, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := requireRegularFile(name, before.Mode()); err != nil {
		return nil, err
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, opened) {
		return nil, fmt.Errorf("%s changed while it was being opened", name)
	}
	return io.ReadAll(f)
}

func requireRegularFile(name string, mode fs.FileMode) error {
	if mode&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to follow it", name)
	}
	if mode.Type()&^fs.ModeIrregular != 0 {
		return fmt.Errorf("%s is not a regular file", name)
	}
	return nil
}

// writeConfigFile atomically replaces name inside dir with data, mode 0600. A
// symlink at name is replaced, not followed.
func writeConfigFile(dir, name string, data []byte) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	tmp, tmpName, err := createTemp(root, name)
	if err != nil {
		return err
	}
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := root.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := root.Rename(tmpName, name); err != nil {
		return err
	}
	tmp = nil
	return nil
}

func createTemp(root *os.Root, name string) (*os.File, string, error) {
	var buf [8]byte
	for range 100 {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, "", err
		}
		candidate := name + "." + hex.EncodeToString(buf[:]) + ".tmp"
		f, err := root.OpenFile(candidate, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, candidate, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("could not create a temporary file for %s", name)
}
