package main

import (
	"testing"
	"time"
)

// TestDefaultAgentRateMatchesPlugin covers #155.
func TestDefaultAgentRateMatchesPlugin(t *testing.T) {
	a := &agent{}
	now := time.Now()
	for i := 0; i < 6; i++ {
		if !a.allow(now) {
			t.Fatalf("default request %d refused", i)
		}
	}
	if a.allow(now) {
		t.Fatal("default rate allowed more than 6 requests in one minute")
	}
}
