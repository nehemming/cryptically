// Package coredump keeps secrets out of the files that a crash can leave behind.
package coredump

// Forbid does nothing, because Windows does not write such files unless someone has
// changed its error reporting settings.
func Forbid() (allow func()) { return func() {} }
