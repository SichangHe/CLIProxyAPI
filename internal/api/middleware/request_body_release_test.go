package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
)

// errorLogAfter posts a 2 MB request to a handler that reads it like the API handlers do,
// and returns the error log written for it.
func errorLogAfter(t *testing.T, reply func(c *gin.Context, capture *logging.DeferredAPICapture)) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	engine := gin.New()
	engine.Use(RequestLoggingMiddleware(logging.NewFileRequestLogger(false, dir, "", 10)))
	engine.POST("/v1/messages", func(c *gin.Context) {
		body, err := handlers.ReadRawRequestBody(c)
		if err != nil || len(body) < 2<<20 {
			t.Errorf("read %d bytes: %v", len(body), err)
		}
		capture := logging.DeferredAPICaptureFromContext(c.Request.Context())
		capture.RecordSharedRequest(body, func(_ int, _ time.Time, captured []byte, _, _ bool) logging.DeferredAPIRequest {
			return func() []byte { return append([]byte("=== API REQUEST 1 ===\n"), captured...) }
		})
		reply(c, capture)
	})
	server := httptest.NewServer(engine)
	defer server.Close()
	resp, err := http.Post(server.URL+"/v1/messages", "application/json", strings.NewReader(`{"text":"`+strings.Repeat("a", 2<<20)+`THE END"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "error-*.log"))
	if len(files) != 1 {
		t.Fatalf("got %d error logs, want 1", len(files))
	}
	content, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestErrorLogKeepsRequestThatWasRefused(t *testing.T) {
	log := errorLogAfter(t, func(c *gin.Context, _ *logging.DeferredAPICapture) {
		c.JSON(http.StatusBadGateway, gin.H{"error": "refused"})
	})
	if n := strings.Count(log, "THE END"); n != 2 {
		t.Fatalf("request appears %d times, want 2 (as received, as sent on)", n)
	}
}

func TestErrorLogOfBrokenReplySaysRequestWasNotKept(t *testing.T) {
	log := errorLogAfter(t, func(c *gin.Context, capture *logging.DeferredAPICapture) {
		c.Header("Content-Type", "text/event-stream")
		_, _ = c.Writer.Write([]byte(": keep-alive\n\n"))
		if len(capture.RenderAPIRequests()) < 2<<20 {
			t.Error("a keep-alive must not release the request")
		}
		_, _ = c.Writer.WriteString("event: error\ndata: {}\n\n")
		if len(capture.RenderAPIRequests()) < 2<<20 {
			t.Error("an error must not release the request")
		}
		_, _ = c.Writer.Write([]byte("event: message_start\ndata: {}\n\n"))
		if len(capture.RenderAPIRequests()) > 200 {
			t.Error("the first event must release the request")
		}
		c.Writer.Flush()
		panic("reply broke")
	})
	if strings.Contains(log, "THE END") || !strings.Contains(log, "NOT KEPT") {
		t.Fatal("the log must say that the request was not kept")
	}
}
