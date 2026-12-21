package meshclient

// The local proxy's own parts without a mesh (docs/mesh.md, "Requests and the connection"): the 502 it answers says
// whether anything went out, and a listener the phone took away comes back on the same address.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyErrorSaysWhetherAnythingWentOut(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{ErrRemoved, "removed"},
		{dialError{ErrRemoved}, "removed"},
		{dialError{errors.New("taskdesk is not on the mesh (yet)")}, "unreachable"},
		{fmt.Errorf("wrapped: %w", dialError{errors.New("i/o timeout")}), "unreachable"},
		{io.ErrUnexpectedEOF, "broken"},
		{errors.New("connection reset by peer"), "broken"},
	} {
		w := httptest.NewRecorder()
		proxyError(w, httptest.NewRequest("POST", "/api/tasks", nil), c.err)
		if w.Code != http.StatusBadGateway || w.Header().Get(ErrorHeader) != c.want {
			t.Fatalf("%v: got %d %q, want 502 %q", c.err, w.Code, w.Header().Get(ErrorHeader), c.want)
		}
	}
}

// A real reverse proxy: a dial that fails the way dial does (a dialError) answers 502 "unreachable"; a server that
// took the request and dropped the connection answers 502 "broken".
func TestProxyAnswersThroughTheTransport(t *testing.T) {
	var got atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Add(1)
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close() // took it, answered nothing
	}))
	defer up.Close()
	target, _ := url.Parse(up.URL)
	for _, c := range []struct {
		name string
		dial func(ctx context.Context, network, addr string) (net.Conn, error)
		want string
	}{
		{"no path", func(context.Context, string, string) (net.Conn, error) { return nil, dialError{errors.New("no path yet")} }, "unreachable"},
		{"dropped", (&net.Dialer{}).DialContext, "broken"},
	} {
		rp := httputil.NewSingleHostReverseProxy(target)
		rp.Transport = &http.Transport{DialContext: c.dial, DisableKeepAlives: true}
		rp.ErrorHandler = proxyError
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, httptest.NewRequest("POST", "/api/tasks", nil))
		if w.Code != http.StatusBadGateway || w.Header().Get(ErrorHeader) != c.want {
			t.Fatalf("%s: got %d %q, want 502 %q", c.name, w.Code, w.Header().Get(ErrorHeader), c.want)
		}
	}
	if got.Load() != 1 {
		t.Fatalf("the server got %d requests, want 1 (none when there was no path)", got.Load())
	}
}

func TestProxyListensAgainOnTheSameAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
	var done atomic.Bool
	go serve(srv, ln, done.Load, t.Logf)
	get := func() error {
		c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		r, err := c.Get("http://" + addr + "/")
		if err != nil {
			return err
		}
		defer r.Body.Close()
		if b, _ := io.ReadAll(r.Body); string(b) != "ok" {
			return fmt.Errorf("answer %q", b)
		}
		return nil
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	// The phone takes the socket away (iOS while the app sleeps): the listener fails under the server.
	ln.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err = get(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the proxy did not come back on %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Closed for good: it stays closed.
	done.Store(true)
	srv.Close()
	time.Sleep(200 * time.Millisecond)
	if get() == nil {
		t.Fatal("the proxy answered after Close")
	}
}

func TestTCPForwardPipesBytesAndStopsOnClose(t *testing.T) {
	// Echo server standing in for sshd on the mesh.
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var done atomic.Bool
	go serveTCP(ln, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", up.Addr().String())
	}, done.Load, t.Logf)

	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := "SSH-2.0-OpenSSH_9.6\r\n"
	if _, err := io.WriteString(c, want); err != nil {
		t.Fatal(err)
	}
	closeWrite(c)
	got, err := io.ReadAll(c)
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	done.Store(true)
	ln.Close()
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), 500*time.Millisecond); err == nil {
		t.Fatal("TCP forward still accepted after Close")
	}
}

func TestSSHListenRejectsNonLoopback(t *testing.T) {
	_, err := Start(context.Background(), Config{
		ControlURL: "https://mesh.example.com",
		StateDir:   t.TempDir(),
		Target:     "taskdesk.mesh.internal:80",
		SSHListen:  "0.0.0.0:2222",
	})
	if err == nil {
		t.Fatal("expected non-loopback SSHListen to be rejected")
	}
}

func TestParseShareLocalHost(t *testing.T) {
	id, ok := parseShareLocalHost("0123456789abcdef.share.localhost:23456", "23456")
	if !ok || id != "0123456789abcdef" {
		t.Fatalf("got (%q, %v), want (0123456789abcdef, true)", id, ok)
	}
	for _, bad := range []string{
		"0123456789abcdef.share.localhost:9999",
		"short.share.localhost:23456",
		"not-hex-id-1234.share.localhost:23456",
		"evil.localhost:23456",
		"127.0.0.1:23456",
	} {
		if _, ok := parseShareLocalHost(bad, "23456"); ok {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

// Only the app's own page becomes the server's page. Another page of this computer (another port) must not reach the
// server with its own loopback Origin, which a loopback check could take for one of its own.
func TestPageHeadersOnlyTheAppsOwnPage(t *testing.T) {
	self, origin := "http://127.0.0.1:41000", "http://taskdesk.mesh.internal"
	for _, c := range []struct{ in, want string }{
		{self, origin},
		{"http://127.0.0.1:5173", "null"},
		{"http://localhost:41000", "null"},
		{"http://127.0.0.1:5270", "null"},
		{"https://evil.example", "null"},
		{"", ""},
	} {
		in, out := http.Header{}, http.Header{}
		if c.in != "" {
			in.Set("Origin", c.in)
			out.Set("Origin", c.in) // httputil copies the incoming headers before Rewrite
		}
		pageHeaders(in, out, self, origin, "/api/tasks")
		if got := out.Get("Origin"); got != c.want {
			t.Fatalf("Origin %q: got %q, want %q", c.in, got, c.want)
		}
	}
	in, out := http.Header{}, http.Header{}
	in.Set("Referer", self+"/tasks?x=1")
	pageHeaders(in, out, self, origin, "/tasks")
	if got := out.Get("Referer"); got != origin+"/tasks?x=1" {
		t.Fatalf("Referer: got %q", got)
	}
}

// The Chrome extension's bridge (the app's Chrome relay forwards /chromebridge?v=2 and /chromebridge/pair) keeps the extension's Origin,
// which the server's bridge requires; anywhere else, or any other Origin on that path, it is still "null".
func TestPageHeadersKeepTheExtensionOnTheBridge(t *testing.T) {
	self, origin := "http://127.0.0.1:41000", "http://taskdesk.mesh.internal"
	ext := "chrome-extension://" + strings.Repeat("a", 32)
	for _, c := range []struct{ in, path, want string }{
		{ext, "/chromebridge", ext},
		{ext, "/api/tasks", "null"},
		{ext, "/chromebridge/pair", ext},
		{ext, "/chromebridge/other", "null"},
		{"chrome-extension://" + strings.Repeat("z", 32), "/chromebridge", "null"},
		{"chrome-extension://short", "/chromebridge", "null"},
		{"https://evil.example", "/chromebridge", "null"},
		{"http://127.0.0.1:5173", "/chromebridge", "null"},
	} {
		in, out := http.Header{}, http.Header{}
		in.Set("Origin", c.in)
		out.Set("Origin", c.in)
		pageHeaders(in, out, self, origin, c.path)
		if got := out.Get("Origin"); got != c.want {
			t.Fatalf("Origin %q on %s: got %q, want %q", c.in, c.path, got, c.want)
		}
	}
}

// A share's own origin goes to the server's own name with ShareHeader: the server's node answers only its own names,
// so a Host of `<id>.share.<name>` never reached Dreamshift. The app's own page never carries the header, also when a
// page sets it itself.
func TestShareGoesToTheServersNameWithItsHeader(t *testing.T) {
	n := &Node{Addr: "127.0.0.1:41000"}
	rewrite := n.rewrite("taskdesk.mesh.internal:80")
	id := "0123456789abcdef"
	for _, c := range []struct {
		host, origin, wantShare, wantOrigin string
	}{
		{id + ".share.localhost:41000", "http://" + id + ".share.localhost:41000", id, "http://" + id + ".share.taskdesk.mesh.internal"},
		{"127.0.0.1:41000", "http://127.0.0.1:41000", "", "http://taskdesk.mesh.internal"},
	} {
		in := httptest.NewRequest("GET", "http://"+c.host+"/page", nil)
		in.Host = c.host
		in.Header.Set("Origin", c.origin)
		in.Header.Set(ShareHeader, "fedcba9876543210") // a page's own try: replaced or dropped
		out := in.Clone(context.Background())
		rewrite(&httputil.ProxyRequest{In: in, Out: out})
		if out.Host != "taskdesk.mesh.internal" || out.URL.Host != "taskdesk.mesh.internal:80" {
			t.Fatalf("%s: went to Host %q, URL %q", c.host, out.Host, out.URL.Host)
		}
		if got := out.Header.Get(ShareHeader); got != c.wantShare {
			t.Fatalf("%s: %s %q, want %q", c.host, ShareHeader, got, c.wantShare)
		}
		if got := out.Header.Get("Origin"); got != c.wantOrigin {
			t.Fatalf("%s: Origin %q, want %q", c.host, got, c.wantOrigin)
		}
	}
}

// The desktop app puts the secret header on every request, its first page included. ?taskdesk-net=<secret> must still
// become a cookie and a clean address, never go on to the server: the server would see the secret in the address (and
// in the Referer of the page's own requests). There is no mesh here: a request that wrongly goes on reaches the dial
// and stops the test run with a nil pointer. A request that sends the header gets only the redirect: a cookie for
// 127.0.0.1 is not bound to a port, so it would go to every other local server the person opens in the app.
func TestSecretInTheAddressNeverGoesOn(t *testing.T) {
	n := &Node{Addr: "127.0.0.1:41000", Secret: strings.Repeat("ab", 8)}
	h := n.handler("taskdesk.mesh.internal:80")
	for _, c := range []struct {
		name, uri, header, cookie string
		wantCode                  int
		wantLocation              string
		wantCookie                bool
	}{
		{"no header", "/?a=1&taskdesk-net=" + n.Secret, "", "", http.StatusFound, "/?a=1", true},
		{"header", "/?a=1&taskdesk-net=" + n.Secret, n.Secret, "", http.StatusFound, "/?a=1", false},
		{"cookie", "/?taskdesk-net=" + n.Secret, "", SecretName + "=" + n.Secret, http.StatusFound, "/", true},
		{"twice", "/?taskdesk-net=x&taskdesk-net=" + n.Secret + "&b=2", n.Secret, "", http.StatusFound, "/?b=2", false},
		{"wrong secret, no header", "/?taskdesk-net=nope", "", "", http.StatusForbidden, "", false},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", c.uri, nil)
		r.Host = n.Addr
		if c.header != "" {
			r.Header.Set(SecretName, c.header)
		}
		if c.cookie != "" {
			r.Header.Set("Cookie", c.cookie)
		}
		h.ServeHTTP(w, r)
		if w.Code != c.wantCode || w.Header().Get("Location") != c.wantLocation {
			t.Errorf("%s: got %d %q, want %d %q", c.name, w.Code, w.Header().Get("Location"), c.wantCode, c.wantLocation)
		}
		if got := strings.Contains(w.Header().Get("Set-Cookie"), SecretName+"="+n.Secret); got != c.wantCookie {
			t.Errorf("%s: cookie set %v, want %v (Set-Cookie %q)", c.name, got, c.wantCookie, w.Header().Get("Set-Cookie"))
		}
	}
}
