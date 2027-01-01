//go:build unix && !linux

package coredump

// hide does nothing, because the limit is enough here.
func hide() {}
