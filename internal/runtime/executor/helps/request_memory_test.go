package helps

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestReleasableRequestSendsBodyAndLetsGo(t *testing.T) {
	const body = `{"model":"m"}`
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if string(got) != body || r.ContentLength != int64(len(body)) {
			t.Errorf("got body %q, length %d", got, r.ContentLength)
		}
		if hits++; hits == 1 { // 307 makes the client send the body again through GetBody.
			http.Redirect(w, r, "/again", http.StatusTemporaryRedirect)
		}
	}))
	defer server.Close()
	req, release, err := NewReleasableRequest(context.Background(), http.MethodPost, server.URL, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if hits != 2 {
		t.Fatalf("got %d requests, want 2", hits)
	}
	release()
	if _, errBody := req.GetBody(); !errors.Is(errBody, errRequestBodyReleased) {
		t.Fatalf("GetBody after release: %v", errBody)
	}
}

func TestPreparationSlotsAreBoundedAndCancelable(t *testing.T) {
	var releases []func()
	for range maxConcurrentPreparations {
		release, err := AcquirePreparationSlot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := AcquirePreparationSlot(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("with all slots taken: %v", err)
	}
	defer func(wait time.Duration) { maxPreparationWait = wait }(maxPreparationWait)
	maxPreparationWait = 10 * time.Millisecond
	overflow, err := AcquirePreparationSlot(context.Background())
	if err != nil {
		t.Fatalf("with all slots stuck: %v", err)
	}
	overflow()
	if n := len(preparationSlots); n != maxConcurrentPreparations {
		t.Fatalf("release without a slot left %d slots taken, want %d", n, maxConcurrentPreparations)
	}
	for _, release := range releases {
		release()
		release()
	}
	if n := len(preparationSlots); n != 0 {
		t.Fatalf("%d slots still taken", n)
	}
}
