package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// publish moves a finished output to its destination and never replaces what is there,
// even if another invocation won the race.
func publish(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	if err != unix.EINVAL {
		return err
	}
	// The filesystem lacks RENAME_NOREPLACE, like a gVisor volume with shared file access.
	if info, statErr := os.Lstat(from); statErr != nil || !info.IsDir() {
		return fmt.Errorf("publish %s: its filesystem cannot rename without replacing: %w", to, err)
	}
	// Mkdir claims the name or fails if anything has it. The rename can then replace only
	// an empty directory, so content that appears in between makes it fail.
	if err := os.Mkdir(to, 0o700); err != nil {
		return err
	}
	// os.Rename refuses every existing directory.
	if err := unix.Rename(from, to); err != nil {
		_ = unix.Rmdir(to) // Release the claim. This fails if it got content.
		return fmt.Errorf("publish %s: %w", to, err)
	}
	return nil
}
