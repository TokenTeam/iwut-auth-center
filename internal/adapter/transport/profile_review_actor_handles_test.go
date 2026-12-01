package transport

import (
	"testing"
	"time"
)

func TestProfileReviewActorHandleLimiterUsesIndependentBudgets(t *testing.T) {
	now := time.Now()
	var identities profileReviewActorHandleLimiter
	for range 4 {
		if !identities.allow(now, 100) {
			t.Fatal("identity burst rejected too early")
		}
	}
	for range 25 {
		if identities.allow(now, 1) {
			t.Fatal("empty identity budget accepted")
		}
	}
	if identities.allow(now.Add(time.Second), 51) || !identities.allow(now.Add(time.Second), 50) {
		t.Fatal("expected refill of exactly 50 IDs, with no debit for failed admission")
	}
	var requests profileReviewActorHandleLimiter
	for range 20 {
		if !requests.allow(now, 1) {
			t.Fatal("request burst rejected too early")
		}
	}
	if requests.allow(now, 1) || !requests.allow(now.Add(500*time.Millisecond), 1) {
		t.Fatal("expected one request token after half a second")
	}
}
