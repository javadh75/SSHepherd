//go:build unix

package main

import "syscall"

// Opening must return even if a FIFO replaces the file between stat and open.
const patchInventoryOpenFlags = syscall.O_NONBLOCK
