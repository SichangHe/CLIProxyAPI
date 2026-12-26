package auth

import (
	"context"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type streamResultHook struct {
	NoopHook
	request string
}

func (h *streamResultHook) OnResult(_ context.Context, result Result) {
	h.request = string(result.Options.OriginalRequest)
}

func TestStreamHookReceivesOriginalRequest(t *testing.T) {
	hook := &streamResultHook{}
	manager := NewManager(nil, nil, hook)
	const body = `{"model":"test"}`
	chunks := make(chan executor.StreamChunk)
	close(chunks)
	stream := manager.wrapStreamResult(t.Context(), &Auth{ID: "test"}, "claude", "test", "test", nil, nil, chunks,
		OAuthModelAliasResult{}, true, executor.Options{OriginalRequest: []byte(body)}, 1)
	for range stream.Chunks {
	}
	if hook.request != body {
		t.Fatalf("hook got %q, want %q", hook.request, body)
	}
}
