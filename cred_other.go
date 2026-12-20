//go:build !windows

package main

// readCredential is a no-op outside Windows: the API key is read from the
// FIREWORKS_API_KEY environment variable instead.
func readCredential(target string) string { return "" }
