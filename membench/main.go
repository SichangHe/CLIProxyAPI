// Command membench measures the memory of a CLIProxyAPI binary under a replay of our real load.
//
// It starts the binary with made-up OAuth accounts, and stands in for the providers as an HTTPS proxy with its own
// certificate authority, so that the binary runs its real OAuth path unmodified and never reaches the internet.
// It prints memory per phase, and writes what the provider received, to compare two binaries byte for byte.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
)

var (
	bin       = flag.String("bin", "", "proxy binary")
	outDir    = flag.String("out", "", "folder for results")
	port      = flag.Int("port", 28318, "port of the proxy under test; +1 is the fake provider, +2 pprof")
	profile   = flag.Bool("profile", false, "save heap profiles; the forced collections change the memory numbers")
	burst     = flag.Int("burst", 110, "requests at once in the burst")
	steadySec = flag.Int("steady", 12, "seconds of steady load")
	server    = flag.String("server", "", "extra fields of the config's server section, e.g. 'commercial-mode: true'")
	env       = flag.String("env", "", "extra environment for the proxy, comma separated")
	soak      = flag.Duration("soak", 0, "instead of the phases: repeat steady load of -steady seconds and a burst for this long, with clients that hang up")
	hungUp    atomic.Int64
	benchID   = regexp.MustCompile(`BENCH-(\d+)-`)
	failed    atomic.Int64
	served    atomic.Int64
	recMu     sync.Mutex
	records   = map[string]record{}
	refuse    = flag.Bool("refuse", false, "refuse the first attempt of every third request as overloaded")
	delaysMs  []int // per request of the phase: time to the first reply byte beyond the provider's own delay
)

const providerDelayMs = 1500

type record struct {
	Host, Path, SHA string
	Len             int
	Header          map[string]string
	Attempts        int
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "membench"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der := must(x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key))
	return must(x509.ParseCertificate(der)), key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// chanListener hands hijacked connections to an http.Server.
type chanListener struct {
	conns chan net.Conn
	addr  net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) { return <-l.conns, nil }
func (l *chanListener) Close() error              { return nil }
func (l *chanListener) Addr() net.Addr            { return l.addr }

func serveProvider(ca *x509.Certificate, caKey *ecdsa.PrivateKey) {
	leafKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	var certs sync.Map
	getCert := func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c, ok := certs.Load(h.ServerName); ok {
			return c.(*tls.Certificate), nil
		}
		t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: h.ServerName}, DNSNames: []string{h.ServerName},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, &leafKey.PublicKey, caKey)
		if err != nil {
			return nil, err
		}
		c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}
		certs.Store(h.ServerName, c)
		return c, nil
	}
	ln := must(net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port+1)))
	inner := &chanListener{conns: make(chan net.Conn), addr: ln.Addr()}
	srv := &http.Server{Handler: http.HandlerFunc(provider), TLSConfig: &tls.Config{GetCertificate: getCert, NextProtos: []string{"h2", "http/1.1"}}}
	go srv.ServeTLS(inner, "", "")
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT", 404)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		inner.conns <- c
	}))
}

func provider(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = nil
	m := benchID.FindSubmatch(body)
	isClaude := strings.HasSuffix(r.URL.Path, "/v1/messages")
	if m == nil || !(isClaude || strings.HasSuffix(r.URL.Path, "/responses")) {
		http.Error(w, "{}", 404)
		return
	}
	h := map[string]string{}
	for k, v := range r.Header {
		h[k] = strings.Join(v, "|")
	}
	n, _ := strconv.Atoi(string(m[1]))
	recMu.Lock()
	earlier := records[string(m[1])]
	now := record{r.Host, r.URL.RequestURI(), fmt.Sprintf("%x", sha256.Sum256(body)), len(body), h, earlier.Attempts + 1}
	records[string(m[1])] = now
	if *soak > 0 { // only the last ones, or a long run fills our own memory
		delete(records, strconv.Itoa(n-5000))
	}
	recMu.Unlock()
	if *refuse && n%3 == 0 && now.Attempts == 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(529)
		io.WriteString(w, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
		return
	}
	if n < 4 {
		os.WriteFile(filepath.Join(*outDir, fmt.Sprintf("body-%d.json", n)), body, 0o600)
	}
	body = nil
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Request-Id", "req_bench"+string(m[1]))
	event := func(kind, data string) {
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, data)
		w.(http.Flusher).Flush()
	}
	time.Sleep(providerDelayMs * time.Millisecond)
	word := strings.Repeat("token ", 12)
	if isClaude {
		event("message_start", `{"type":"message_start","message":{"id":"msg_`+string(m[1])+`","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"stop_reason":null,"usage":{"input_tokens":5,"cache_read_input_tokens":90000,"cache_creation_input_tokens":900,"output_tokens":1}}}`)
		event("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
		for range 60 {
			event("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"`+word+`"}}`)
			time.Sleep(50 * time.Millisecond)
		}
		event("content_block_stop", `{"type":"content_block_stop","index":0}`)
		event("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":720}}`)
		event("message_stop", `{"type":"message_stop"}`)
		return
	}
	id := "resp_" + string(m[1])
	event("response.created", `{"type":"response.created","sequence_number":0,"response":{"id":"`+id+`","object":"response","status":"in_progress","output":[]}}`)
	event("response.output_item.added", `{"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}}`)
	for i := range 60 {
		event("response.output_text.delta", fmt.Sprintf(`{"type":"response.output_text.delta","sequence_number":%d,"item_id":"msg_1","output_index":0,"content_index":0,"delta":"%s"}`, i+2, word))
		time.Sleep(50 * time.Millisecond)
	}
	item := `{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"` + strings.Repeat(word, 60) + `","annotations":[]}]}`
	event("response.output_item.done", `{"type":"response.output_item.done","sequence_number":62,"output_index":0,"item":`+item+`}`)
	event("response.completed", `{"type":"response.completed","sequence_number":63,"response":{"id":"`+id+`","object":"response","status":"completed","model":"gpt-6-astra","output":[`+item+`],"usage":{"input_tokens":50000,"input_tokens_details":{"cached_tokens":40000},"output_tokens":720,"output_tokens_details":{"reasoning_tokens":10},"total_tokens":50720}}}`)
}

const (
	device  = "3f0c5b1e8a7d4c2f9b6e1d0a5c8f7b2e4d9a6c3f1b8e5d2a7c4f9b0e6d3a8c5f"
	account = "11111111-2222-4333-8444-555555555555"
	apiKey  = "bench-client-key"
	mgmtKey = "bench-management-key"
)

// size draws a body size as in our traffic: 95k tokens median, 290k at 90%, 380k at most, 4 bytes each.
func size(r *mrand.Rand) int {
	switch q := r.Float64(); {
	case q < 0.5:
		return 80_000 + int(q/0.5*300_000)
	case q < 0.9:
		return 380_000 + int((q-0.5)/0.4*790_000)
	default:
		return 1_170_000 + int((q-0.9)/0.1*350_000)
	}
}

func jstr(s string) string { return string(must(json.Marshal(s))) }

func text(r *mrand.Rand, n int) string {
	words := []string{"func ", "return ", "\"path\": ", "the ", "proxy ", "memory\n", "<tag> ", "if err != nil {\n", "\tvalue := ", "分配 ", "0x1f ", "& "}
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(words[r.Intn(len(words))])
	}
	return b.String()
}

func claudeBody(id, n int, r *mrand.Rand, session string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":[{"type":"text","text":"<system-reminder>\nBENCH-` + strconv.Itoa(id) + `- context\n</system-reminder>"},{"type":"text","text":"start"}]}`)
	turn := 0
	for b.Len() < n {
		turn++
		fmt.Fprintf(&b, `,{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"%s"},{"type":"tool_use","id":"toolu_%06d","name":"Bash","input":{"command":%s,"description":"List"}}]}`,
			base64.StdEncoding.EncodeToString([]byte(text(r, 900))), turn, jstr(text(r, 200)))
		fmt.Fprintf(&b, `,{"role":"user","content":[{"tool_use_id":"toolu_%06d","type":"tool_result","content":%s,"is_error":false}]}`, turn, jstr(text(r, 1000+r.Intn(9000))))
	}
	b.WriteString(`,{"role":"assistant","content":[{"type":"text","text":"ok"}]},{"role":"user","content":[{"type":"text","text":"go on","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]`)
	b.WriteString(`,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.358.05a; cc_entrypoint=cli; cch=00000;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude.","cache_control":{"type":"ephemeral","ttl":"1h"}},{"type":"text","text":` + jstr(text(mrand.New(mrand.NewSource(1)), 12000)) + `,"cache_control":{"type":"ephemeral","ttl":"1h"}}],"tools":[`)
	tr := mrand.New(mrand.NewSource(2))
	for i, name := range []string{"Agent", "Bash", "Edit", "Read", "Skill", "Write"} {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"%s","description":%s,"input_schema":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"command":{"description":"The command","type":"string"},"description":{"type":"string"}},"required":["command"],"additionalProperties":false}}`, name, jstr(text(tr, 3000)))
	}
	user := jstr(`{"device_id":"` + device + `","account_uuid":"` + account + `","session_id":"` + session + `"}`)
	b.WriteString(`],"metadata":{"user_id":` + user + `},"max_tokens":64000,"thinking":{"type":"adaptive","display":"omitted"},"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]},"output_config":{"effort":"medium"},"stream":true}`)
	return b.Bytes()
}

func codexBody(id, n int, r *mrand.Rand, session string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"model":"gpt-6-astra","instructions":` + jstr(text(mrand.New(mrand.NewSource(3)), 12000)) + `,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"BENCH-` + strconv.Itoa(id) + `- start"}]}`)
	for turn := 1; b.Len() < n; turn++ {
		fmt.Fprintf(&b, `,{"type":"reasoning","summary":[],"encrypted_content":"%s"}`, base64.StdEncoding.EncodeToString([]byte(text(r, 900))))
		fmt.Fprintf(&b, `,{"type":"function_call","name":"shell","arguments":%s,"call_id":"call_%06d"}`, jstr(`{"command":`+jstr(text(r, 200))+`}`), turn)
		fmt.Fprintf(&b, `,{"type":"function_call_output","call_id":"call_%06d","output":%s}`, turn, jstr(text(r, 1000+r.Intn(9000))))
	}
	b.WriteString(`],"tools":[{"type":"function","name":"shell","description":"Run","strict":false,"parameters":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"],"additionalProperties":false}}],"tool_choice":"auto","parallel_tool_calls":true,"reasoning":{"effort":"medium","summary":"auto"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"prompt_cache_key":"` + session + `"}`)
	return b.Bytes()
}

var client = &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 200}}

// send runs one request; the same id always gives the same bytes.
func send(id int) {
	r := mrand.New(mrand.NewSource(int64(id)))
	session := fmt.Sprintf("aaaaaaaa-bbbb-4ccc-8ddd-%012d", id%40)
	n := size(r)
	codex := id%11 == 10
	path, body, want := "/v1/messages?beta=true", []byte(nil), "message_stop"
	if codex {
		path, body, want = "/v1/responses", codexBody(id, n, r, session), "response.completed"
	} else {
		body = claudeBody(id, n, r, session)
	}
	req := must(http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d%s", *port, path), bytes.NewReader(body)))
	h := req.Header
	h.Set("Authorization", "Bearer "+apiKey)
	h.Set("Content-Type", "application/json")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	if codex {
		h.Set("User-Agent", "codex_cli_rs/0.140.0 (Ubuntu 24.4.0; x86_64) tmux")
		h.Set("Originator", "codex_cli_rs")
		h.Set("Session_id", session)
		h.Set("Accept", "text/event-stream")
	} else {
		for _, kv := range [][2]string{{"X-App", "cli"}, {"Anthropic-Dangerous-Direct-Browser-Access", "true"}, {"X-Stainless-Retry-Count", "0"}, {"X-Stainless-Runtime-Version", "v26.12.1"},
			{"X-Stainless-Arch", "x64"}, {"Accept", "application/json"}, {"X-Claude-Code-Session-Id", session}, {"X-Stainless-Lang", "js"}, {"User-Agent", "claude-cli/2.1.358 (external, cli)"},
			{"X-Stainless-Package-Version", "0.128.0"}, {"X-Stainless-Runtime", "node"}, {"X-Stainless-Timeout", "600"}, {"X-Stainless-Os", "Linux"}, {"Anthropic-Version", "2023-06-01"},
			{"Anthropic-Beta", "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,effort-2025-11-24,extended-cache-ttl-2025-04-11"}} {
			h.Set(kv[0], kv[1])
		}
	}
	body = nil
	hangUp := time.Duration(0)
	if *soak > 0 && id%17 == 5 {
		hangUp = time.Second // before the reply starts
	} else if *soak > 0 && id%17 == 6 {
		hangUp = 3 * time.Second // in the middle of the reply
	}
	if hangUp > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), hangUp)
		defer cancel()
		req = req.WithContext(ctx)
	}
	sent := time.Now()
	resp, err := client.Do(req)
	req = nil
	if err != nil {
		if hangUp > 0 {
			hungUp.Add(1)
			return
		}
		failed.Add(1)
		fmt.Println("request failed:", err)
		return
	}
	defer resp.Body.Close()
	sum, ok, first := sha256.New(), false, ""
	reply := io.Reader(resp.Body)
	if resp.Header.Get("Content-Encoding") == "zstd" {
		zr := must(zstd.NewReader(resp.Body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true)))
		defer zr.Close()
		reply = zr
	}
	sc := bufio.NewScanner(reply)
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		if first == "" {
			first = sc.Text()
			recMu.Lock()
			delaysMs = append(delaysMs, int(time.Since(sent).Milliseconds())-providerDelayMs)
			recMu.Unlock()
		}
		sum.Write(sc.Bytes())
		ok = ok || strings.Contains(sc.Text(), want)
	}
	if hangUp > 0 && !ok {
		hungUp.Add(1)
		return
	}
	if resp.StatusCode != 200 || !ok {
		if failed.Add(1) < 4 {
			fmt.Println("bad reply", id, resp.StatusCode, first[:min(300, len(first))])
		}
		return
	}
	served.Add(1)
	recMu.Lock()
	rec := records[strconv.Itoa(id)]
	if rec.Header == nil {
		rec.Header = map[string]string{}
	}
	rec.Header["(reply sha)"] = fmt.Sprintf("%x", sum.Sum(nil))
	records[strconv.Itoa(id)] = rec
	recMu.Unlock()
}

func status(pid int) (rssKB, anonKB, peakKB int) {
	for _, l := range strings.Split(string(must(os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)))), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.Atoi(f[1])
		switch f[0] {
		case "VmRSS:":
			rssKB = v
		case "RssAnon:":
			anonKB = v
		case "VmHWM:":
			peakKB = v
		}
	}
	return
}

func fetch(url, auth, file string) error {
	req := must(http.NewRequest("GET", url, nil))
	req.Header.Set("Authorization", "Bearer "+auth)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return errors.New(resp.Status)
	}
	if file != "" {
		return os.WriteFile(filepath.Join(*outDir, file), b, 0o600)
	}
	return nil
}

func jwt(claims string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"none"}`)) + "." + e([]byte(claims)) + "." + e([]byte("sig"))
}

func main() {
	flag.Parse()
	if *bin == "" || *outDir == "" {
		flag.Usage()
		os.Exit(2)
	}
	auths := filepath.Join(*outDir, "auths")
	if err := os.MkdirAll(auths, 0o700); err != nil {
		panic(err)
	}
	ca, caKey, caPEM := newCA()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(*outDir, name), []byte(s), 0o600); err != nil {
			panic(err)
		}
	}
	write("ca.pem", string(caPEM))
	expiry := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)
	write("auths/claude-bench.json", `{"type":"claude","email":"bench@example.com","access_token":"sk-ant-oat01-bench","refresh_token":"bench","id_token":"","account_uuid":"`+account+`","organization_uuid":"99999999-2222-4333-8444-555555555555","organization_name":"bench","claude_device_ids":["`+device+`"],"disabled":false,"priority":1,"last_refresh":"2026-12-24T00:00:00Z","expired":"`+expiry+`"}`)
	id := jwt(`{"email":"bench@example.com","https://api.openai.com/auth":{"chatgpt_account_id":"` + account + `","chatgpt_plan_type":"pro"}}`)
	write("auths/codex-bench.json", `{"type":"codex","email":"bench@example.com","plan_type":"pro","account_id":"`+account+`","access_token":"`+id+`","id_token":"`+id+`","refresh_token":"bench","disabled":false,"priority":1,"last_refresh":"2026-12-24T00:00:00Z","expired":"`+expiry+`"}`)
	for _, kind := range []string{"claude", "codex"} { // a second account of lower priority takes what the first refuses
		first := string(must(os.ReadFile(filepath.Join(auths, kind+"-bench.json"))))
		second := strings.NewReplacer("bench@example.com", "second@example.com", account, "22222222-2222-4333-8444-555555555555", device, strings.Repeat("ab", 32), `"priority":1`, `"priority":0`, "oat01-bench", "oat01-second").Replace(first)
		write("auths/"+kind+"-second.json", second)
	}
	write("config.yaml", fmt.Sprintf(`config-version: 8
routing:
    session-affinity: false
    cooldown: {disable-cooling: false, transient-error-cooldown-seconds: -1}
    retry: {request-retry: 3, max-retry-interval: 30}
requests:
    proxy-url: "http://127.0.0.1:%d"
observability:
    logs: {request-log: false, logging-to-file: true}
    usage: {usage-statistics-enabled: true, redis-usage-queue-retention-seconds: 600}
    pprof: {enable: true, addr: "127.0.0.1:%d"}
access:
    api-keys: ["%s"]
server: {host: "127.0.0.1", port: %d, %s}
management: {allow-remote: false, secret-key: "%s", disable-control-panel: true}
oauth: {auth-dir: "%s"}
upstream:
    codex: {stream-bootstrap-buffering: true, stream-bootstrap-timeout: "20s"}
`, *port+1, *port+2, apiKey, *port, *server, mgmtKey, auths))
	serveProvider(ca, caKey)

	logFile := must(os.Create(filepath.Join(*outDir, "proxy.log")))
	cmd := exec.Command(must(filepath.Abs(*bin)), "-config", "config.yaml", "-local-model")
	cmd.Dir, cmd.Stdout, cmd.Stderr = *outDir, logFile, logFile
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+filepath.Join(must(filepath.Abs(*outDir)), "ca.pem"), "SSL_CERT_DIR=/nonexistent")
	if *env != "" {
		cmd.Env = append(cmd.Env, strings.Split(*env, ",")...)
	}
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pid := cmd.Process.Pid
	ready := false
	for range 100 {
		if fetch(fmt.Sprintf("http://127.0.0.1:%d/v1/models", *port), apiKey, "models.json") == nil {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		fmt.Println("the proxy did not start; see proxy.log")
		return
	}
	time.Sleep(2 * time.Second)
	go func() { // the usage collector asks this often
		for range time.Tick(3 * time.Second) {
			fetch(fmt.Sprintf("http://127.0.0.1:%d/v0/management/usage-queue?count=1000", *port), mgmtKey, "")
		}
	}()
	snapshot := func(name string) {
		if *profile {
			if err := fetch(fmt.Sprintf("http://127.0.0.1:%d/debug/pprof/heap?gc=1", *port+2), "", name+".heap"); err != nil {
				fmt.Println("no heap profile:", err)
			}
		}
	}
	var maxAnon atomic.Int64
	go func() {
		for range time.Tick(20 * time.Millisecond) {
			if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err != nil || len(b) == 0 {
				return
			}
			if _, a, _ := status(pid); int64(a) > maxAnon.Load() {
				maxAnon.Store(int64(a))
			}
		}
	}()
	lastCPU := 0.0
	report := func(phase string) {
		rss, anon, peak := status(pid)
		stat := string(must(os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))))
		f := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
		cpu := (float64(must(strconv.Atoi(f[11]))) + float64(must(strconv.Atoi(f[12])))) / 100
		recMu.Lock()
		sort.Ints(delaysMs)
		delay := ""
		if n := len(delaysMs); n > 0 {
			delay = fmt.Sprintf("  added delay ms p50 %d p90 %d max %d", delaysMs[n/2], delaysMs[n*9/10], delaysMs[n-1])
		}
		delaysMs = nil
		recMu.Unlock()
		fmt.Printf("%-14s rss %4d MB  anon %4d MB  phase max anon %4d MB  peak rss %4d MB  served %d failed %d  cpu %.1f s%s\n", phase, rss>>10, anon>>10, maxAnon.Swap(0)>>10, peak>>10, served.Load(), failed.Load(), cpu-lastCPU, delay)
		lastCPU = cpu
	}
	report("started")
	snapshot("started")

	var next atomic.Int64
	var wg sync.WaitGroup
	for _, id := range []int{900, 901, 902, 903, 904, 905, 906, 907, 908, 909, 910} { // both providers must answer before the load starts
		wg.Go(func() { send(id) })
	}
	wg.Wait()
	if failed.Load() > 0 {
		return
	}
	steady := func(sec int) {
		end := time.Now().Add(time.Duration(sec) * time.Second)
		for i := range 11 {
			wg.Go(func() {
				time.Sleep(time.Duration(i) * 400 * time.Millisecond)
				for time.Now().Before(end) {
					send(int(next.Add(1) - 1))
				}
			})
		}
		wg.Wait()
	}
	if *soak > 0 {
		for end := time.Now().Add(*soak); time.Now().Before(end); {
			steady(*steadySec)
			report(time.Now().UTC().Format("15:04") + " steady")
			for range *burst {
				wg.Go(func() { send(int(next.Add(1) - 1)) })
			}
			wg.Wait()
			report(fmt.Sprintf("      burst, %d hung up", hungUp.Load()))
			snapshot("last")
		}
		return
	}
	steady(*steadySec)
	report("steady 11")
	snapshot("steady")
	next.Store(1000)
	for range *burst {
		wg.Go(func() { send(int(next.Add(1) - 1)) })
	}
	time.Sleep(3 * time.Second)
	snapshot("burst")
	wg.Wait()
	report(fmt.Sprintf("burst %d", *burst))
	next.Store(2000)
	steady(8)
	report("steady again")
	snapshot("after")

	keys := make([]string, 0, len(records))
	for k := range records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	f := must(os.Create(filepath.Join(*outDir, "received.jsonl")))
	for _, k := range keys {
		fmt.Fprintf(f, "%s %s\n", k, must(json.Marshal(records[k])))
	}
	f.Close()
}
