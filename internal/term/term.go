// SPDX-License-Identifier: Apache-2.0

// Package term reports whether an output file is an interactive terminal.
package term

import "os"

// IsTerminal reports whether f is a character device (an interactive
// terminal). Pipes and regular files return false so machine-readable output
// stays the default there.
func IsTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
