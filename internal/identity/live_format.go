//go:build !integration

package identity

// Production never selects the frozen source format for live operations.
const currentFormat = canonical
