//go:build !ffitrack

package libsignal

func trackOwned[T any](v *T) *T { return v }
func releaseOwned[T any](*T)    {}
