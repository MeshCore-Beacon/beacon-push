// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"github.com/MeshCore-Beacon/beacon-push/internal/push"
	"testing"
	"time"
)

type panickingSender struct{ started chan context.Context }

func (s panickingSender) Send(ctx context.Context, _ push.Message) error {
	s.started <- ctx
	panic("provider stopped")
}
func TestProviderContextEndsAfterPanic(t *testing.T) {
	h := newHarness(t)
	id, auth := h.register("A", "a@example.org", "")
	handles := h.devices(id, 1)
	started := make(chan context.Context, 1)
	h.relay.push = panickingSender{started}
	h.relay.sendLimit = time.Minute
	res, resp := h.send(auth, items(handles...)...)
	if resp.StatusCode != 200 || len(res) != 1 || res[0].Status != StatusFailed {
		t.Fatalf("response: %d %+v", resp.StatusCode, res)
	}
	select {
	case ctx := <-started:
		if ctx.Err() != context.Canceled {
			t.Fatalf("provider context remains active after panic: %v", ctx.Err())
		}
	default:
		t.Fatal("provider was not called")
	}
}
