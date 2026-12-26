package helps

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// maxConcurrentPreparations bounds how many requests are rewritten for the provider at the same moment.
// Rewriting needs several times the size of the request in short-lived copies, so without a bound
// a burst of requests multiplies the peak memory.
const maxConcurrentPreparations = 4

var preparationSlots = make(chan struct{}, maxConcurrentPreparations)

// maxPreparationWait is far above the wait in a burst of 110 requests, which is about 1 s.
// After it the slot holders are probably stuck, and using more memory is better than stopping every new request.
var maxPreparationWait = 10 * time.Second

// AcquirePreparationSlot waits for a turn to rewrite a request, or goes on without one after maxPreparationWait.
// The caller must call release before it waits for the network; it may be called more than once.
func AcquirePreparationSlot(ctx context.Context) (release func(), err error) {
	timer := time.NewTimer(maxPreparationWait)
	defer timer.Stop()
	select {
	case preparationSlots <- struct{}{}:
		return sync.OnceFunc(func() { <-preparationSlots }), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		LogWithRequestID(ctx).Warnf("all %d request preparation slots were taken for %s; going on without one", maxConcurrentPreparations, maxPreparationWait)
		return func() {}, nil
	}
}

var errRequestBodyReleased = errors.New("request body was already released")

// onceReadBody lets go of its bytes when they have been read, because net/http keeps the request,
// and so its body, until the whole reply is read.
type onceReadBody struct {
	reader *bytes.Reader
}

func (b *onceReadBody) Read(p []byte) (int, error) {
	if b.reader == nil {
		return 0, io.EOF
	}
	n, err := b.reader.Read(p)
	if err == io.EOF {
		b.reader = nil
	}
	return n, err
}

func (b *onceReadBody) Close() error { return nil }

// NewReleasableRequest is http.NewRequestWithContext for a body that must not outlive the upload.
// The caller calls release when the provider has accepted the request; it can not be resent afterwards.
func NewReleasableRequest(ctx context.Context, method, url string, body []byte) (req *http.Request, release func(), err error) {
	req, err = http.NewRequestWithContext(ctx, method, url, http.NoBody)
	if err != nil || len(body) == 0 {
		return req, func() {}, err
	}
	var held atomic.Pointer[[]byte]
	held.Store(&body)
	req.ContentLength = int64(len(body))
	req.Body = &onceReadBody{reader: bytes.NewReader(body)}
	req.GetBody = func() (io.ReadCloser, error) {
		data := held.Load()
		if data == nil {
			return nil, errRequestBodyReleased
		}
		return &onceReadBody{reader: bytes.NewReader(*data)}, nil
	}
	return req, func() { held.Store(nil) }, nil
}
