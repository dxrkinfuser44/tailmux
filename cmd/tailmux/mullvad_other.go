//go:build !linux

package main

import (
	"github.com/GrowlyX/tailmux/internal/mullvad"
	"github.com/GrowlyX/tailmux/internal/mux"
)

func beChild([]string) bool { return false }

// Wrapping in the Mullvad app is Linux only so far.
func mullvadWrapper(*mux.Config) *mullvad.Wrapper { return nil }
