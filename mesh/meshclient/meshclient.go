// Package meshclient is the Dreamshift network inside the apps: a userspace WireGuard node (tsnet) that joins the
// server's own coordination server (Headscale, run by scripts/server/mesh.sh) and a small local proxy to the
// Dreamshift server on that network. The desktop app (cmd/taskdesk-net) and the phone apps (package mobile) use it;
// no Tailscale app, account or system VPN is needed.
//
// The proxy listens on 127.0.0.1 only and forwards to exactly one address on the mesh (the server's name and port).
// Every request must carry the per-start secret (header X-Taskdesk-Net, or the cookie of the same name the proxy sets
// on the first request that brings it), so another local process or a web page in the person's browser cannot use
// the person's mesh identity. Host must be the proxy's own address (no DNS rebinding). The server sees the request as
// coming from this device's node and names its person from the node's user, as with Tailscale.
package meshclient

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/logtail"
	"tailscale.com/tsnet"
)

func init() {
	// tsnet uploads its debug logs to log.tailscale.com by default. The Dreamshift network is the server's own: nothing
	// of it goes to Tailscale's servers.
	logtail.Disable()
	envknob.SetNoLogsNoSupport()
}

// Header and cookie that carry the per-start secret.
const SecretName = "X-Taskdesk-Net"

// ErrorHeader is on the proxy's own 502 answers: "unreachable" when it could not reach the server at all (no path to
// it yet: nothing of the request left the phone, so the app may send it again, a change too), "broken" when the
// connection to the server broke after the request went out (the server may have done it), "removed" when the
// coordination server says this device was removed from the network (it must join again with a new invite link).
// docs/mesh.md, "Requests and the connection".
const ErrorHeader = "X-Taskdesk-Net-Error"

// ErrRemoved is returned when the coordination server says this device is no longer registered on the network
// (the node was deleted or expired, so tsnet entered NeedsLogin without an AuthKey).
var ErrRemoved = errors.New("meshclient: device removed from the network")

// ShareHeader names the share a request of a per-share origin (`<id>.share.localhost:<port>`) is for. The server's
// node answers only its own names (`tailscale serve` has no wildcard), so the share cannot ride in the Host: the
// request goes to the server's own name with this header, and the server routes it like `<id>.share.<name>`
// (server/meshshare.ts, shareIdOf). Never sent for the app's own page.
const ShareHeader = "X-Taskdesk-Share"

// DialTimeout bounds how long the proxy looks for a path to the server before it answers 502 "unreachable". Shorter
// than the apps' own timeout per try (10 s and more), so they learn that nothing went out and can try again at once.
const DialTimeout = 8 * time.Second

// Config of one node.
type Config struct {
	ControlURL string // https://<server's public mesh host> (the Headscale it runs)
	AuthKey    string // a one-time join key from the invite link; empty once the node is registered (StateDir keeps it)
	StateDir   string // where the node keeps its keys; one folder per server
	Hostname   string // the device's name on the mesh, e.g. "janiks-macbook"
	Target     string // the server on the mesh, "taskdesk.mesh.internal:80"
	Listen     string // the local proxy, default "127.0.0.1:0"
	SSHListen  string // optional local loopback TCP forward for SSH (e.g. "127.0.0.1:0"); empty = off
	SSHTarget  string // the server's SSH address on the mesh (default: Target's host on port 22)
	Logf       func(format string, args ...any)
}

// Node is a running mesh node with its local proxy.
type Node struct {
	ts          *tsnet.Server
	closed      atomic.Bool
	removed     atomic.Bool
	watchCancel context.CancelFunc
	transport   *http.Transport
	http        *http.Server
	sshLn       net.Listener
	Addr        string // "127.0.0.1:<port>"
	target      string // the server's "host:port" the proxy and the previews go to
	SSHAddr     string // "127.0.0.1:<port>" when SSHListen is set, else ""
	Secret      string // must come with every proxied request
}

// Start brings the node up (registers it with AuthKey the first time) and opens the local proxy.
func Start(ctx context.Context, cfg Config) (*Node, error) {
	if cfg.ControlURL == "" || cfg.StateDir == "" || cfg.Target == "" {
		return nil, errors.New("meshclient: ControlURL, StateDir and Target are required")
	}
	if u, err := url.Parse(cfg.ControlURL); err != nil || (u.Scheme != "https" && !loopbackHTTP(u)) {
		// Plain http only to this machine itself (tests): the control connection must be TLS.
		return nil, fmt.Errorf("meshclient: the control URL must be https: %q", cfg.ControlURL)
	}
	if _, _, err := net.SplitHostPort(cfg.Target); err != nil {
		return nil, fmt.Errorf("meshclient: target %q: %w", cfg.Target, err)
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	if h, _, err := net.SplitHostPort(listen); err != nil || !net.ParseIP(h).IsLoopback() {
		return nil, fmt.Errorf("meshclient: the proxy listens on loopback only, not %q", listen)
	}
	sshTarget := cfg.SSHTarget
	if cfg.SSHListen != "" {
		if h, _, err := net.SplitHostPort(cfg.SSHListen); err != nil || !net.ParseIP(h).IsLoopback() {
			return nil, fmt.Errorf("meshclient: the SSH forward listens on loopback only, not %q", cfg.SSHListen)
		}
		if sshTarget == "" {
			host, _, _ := net.SplitHostPort(cfg.Target)
			sshTarget = net.JoinHostPort(host, "22")
		}
		if _, _, err := net.SplitHostPort(sshTarget); err != nil {
			return nil, fmt.Errorf("meshclient: SSH target %q: %w", sshTarget, err)
		}
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	hadState := hasNodeState(cfg.StateDir)
	ts := &tsnet.Server{
		Dir:        cfg.StateDir,
		Hostname:   cfg.Hostname,
		ControlURL: cfg.ControlURL,
		AuthKey:    cfg.AuthKey,
		Logf:       logf,
		UserLogf:   logf,
	}
	if err := upNode(ctx, ts, cfg.ControlURL, cfg.AuthKey != "", hadState); err != nil {
		ts.Close()
		return nil, err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		ts.Close()
		return nil, err
	}
	var sshLn net.Listener
	if cfg.SSHListen != "" {
		sshLn, err = net.Listen("tcp", cfg.SSHListen)
		if err != nil {
			ln.Close()
			ts.Close()
			return nil, err
		}
	}
	n := &Node{ts: ts, sshLn: sshLn, Addr: ln.Addr().String(), Secret: newSecret(), target: cfg.Target}
	n.http = &http.Server{Handler: n.handler(cfg.Target), ReadHeaderTimeout: 30 * time.Second}
	n.watchRemoved()
	go serve(n.http, ln, n.closed.Load, logf)
	if sshLn != nil {
		n.SSHAddr = sshLn.Addr().String()
		go serveTCP(sshLn, func(dctx context.Context) (net.Conn, error) { return n.dial(dctx, "tcp", sshTarget) }, n.closed.Load, logf)
	}
	return n, nil
}

// Logout takes the node kept in cfg.StateDir off the network: it tells the coordination server that its key is no
// longer good (Headscale expires the node) and forgets the key in the folder. A new join (another person, or the same
// one again) must never start on an old node's keys: tsnet ignores a join key while it has a key of its own, and
// Headscale then ends up with two nodes of the same machine key, the new one never online (#1112). Nothing to do when
// the folder holds no node. Best effort for the caller: an error means the server may still list the old node.
func Logout(ctx context.Context, cfg Config) error {
	if cfg.ControlURL == "" || cfg.StateDir == "" {
		return errors.New("meshclient: ControlURL and StateDir are required")
	}
	if u, err := url.Parse(cfg.ControlURL); err != nil || (u.Scheme != "https" && !loopbackHTTP(u)) {
		return fmt.Errorf("meshclient: the control URL must be https: %q", cfg.ControlURL)
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ts := &tsnet.Server{Dir: cfg.StateDir, Hostname: cfg.Hostname, ControlURL: cfg.ControlURL, Logf: logf, UserLogf: logf}
	defer ts.Close()
	lc, err := ts.LocalClient() // starts the node on its saved keys, without a join key
	if err != nil {
		return fmt.Errorf("meshclient: starting the old node: %w", err)
	}
	if err := lc.Logout(ctx); err != nil {
		return fmt.Errorf("meshclient: logging the old node out: %w", err)
	}
	return nil
}

// Pipe brings up a mesh node (without a local HTTP proxy) and connects r/w to cfg.Target over TCP.
// Used by `taskdesk-net nc` as an SSH ProxyCommand.
func Pipe(ctx context.Context, cfg Config, r io.Reader, w io.Writer) error {
	if cfg.ControlURL == "" || cfg.StateDir == "" || cfg.Target == "" {
		return errors.New("meshclient: ControlURL, StateDir and Target are required")
	}
	if u, err := url.Parse(cfg.ControlURL); err != nil || (u.Scheme != "https" && !loopbackHTTP(u)) {
		return fmt.Errorf("meshclient: the control URL must be https: %q", cfg.ControlURL)
	}
	if _, _, err := net.SplitHostPort(cfg.Target); err != nil {
		return fmt.Errorf("meshclient: target %q: %w", cfg.Target, err)
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	hadState := hasNodeState(cfg.StateDir)
	ts := &tsnet.Server{
		Dir:        cfg.StateDir,
		Hostname:   cfg.Hostname,
		ControlURL: cfg.ControlURL,
		AuthKey:    cfg.AuthKey,
		Logf:       logf,
		UserLogf:   logf,
	}
	defer ts.Close()
	if err := upNode(ctx, ts, cfg.ControlURL, cfg.AuthKey != "", hadState); err != nil {
		return err
	}
	n := &Node{ts: ts}
	remote, err := n.dial(ctx, "tcp", cfg.Target)
	if err != nil {
		return err
	}
	defer remote.Close()
	go func() {
		<-ctx.Done()
		_ = remote.Close()
	}()
	go func() {
		_, _ = io.Copy(remote, r)
		closeWrite(remote)
	}()
	_, err = io.Copy(w, remote)
	_ = remote.Close()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// serveTCP accepts local loopback connections and forwards each one over the mesh (e.g. SSH to port 22).
// Unlike the HTTP proxy, the server's sshd authenticates with the person's SSH key rather than the mesh identity.
func serveTCP(ln net.Listener, dial func(context.Context) (net.Conn, error), done func() bool, logf func(string, ...any)) {
	for {
		local, err := ln.Accept()
		if err != nil {
			if done() || errors.Is(err, net.ErrClosed) {
				return
			}
			logf("meshclient: tcp accept: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go pipeTCP(local, dial, logf)
	}
}

func pipeTCP(local net.Conn, dial func(context.Context) (net.Conn, error), logf func(string, ...any)) {
	defer local.Close()
	remote, err := dial(context.Background())
	if err != nil {
		logf("meshclient: tcp dial: %v", err)
		return
	}
	defer remote.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, local)
		closeWrite(remote)
	}()
	_, _ = io.Copy(local, remote)
	closeWrite(local)
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// serve runs the local proxy and keeps it on the same address: a phone may take a sleeping app's sockets (iOS does),
// and the listener then fails while the node itself still runs. It listens again on the same port, so the app's
// address and secret stay good and its next request goes through, instead of the whole node starting again (seconds).
// Ends when the node is closed (`done`).
func serve(srv *http.Server, ln net.Listener, done func() bool, logf func(string, ...any)) {
	addr := ln.Addr().String()
	for {
		err := srv.Serve(ln)
		if done() || errors.Is(err, http.ErrServerClosed) {
			return
		}
		logf("meshclient: the local proxy stopped (%v); listening again on %s", err, addr)
		wait := 50 * time.Millisecond
		for {
			time.Sleep(wait)
			if done() {
				return
			}
			if l, lerr := net.Listen("tcp", addr); lerr == nil {
				ln = l
				break
			}
			if wait < time.Second {
				wait *= 2
			}
		}
	}
}

func loopbackHTTP(u *url.URL) bool {
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && ip != nil && ip.IsLoopback()
}

func newSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Close ends the proxy and the node.
func (n *Node) Close() error {
	n.closed.Store(true)
	if n.watchCancel != nil {
		n.watchCancel()
	}
	if n.sshLn != nil {
		_ = n.sshLn.Close()
	}
	if n.http != nil {
		_ = n.http.Close()
	}
	return n.ts.Close()
}

func hasNodeState(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "tailscaled.state"))
	return err == nil
}

// upNode brings ts up to Running. When reconnecting a previously registered node without an AuthKey, entering
// NeedsLogin means the coordination server removed or expired this device: fail immediately with ErrRemoved instead
// of waiting out the 60 s ts.Up timeout.
func upNode(ctx context.Context, ts *tsnet.Server, controlURL string, withAuthKey, hadState bool) error {
	upCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var revoked atomic.Bool
	if !withAuthKey && hadState {
		lc, err := ts.LocalClient()
		if err != nil {
			return upError(ctx, controlURL, err)
		}
		watchCtx, watchCancel := context.WithCancel(upCtx)
		defer watchCancel()
		if w, err := lc.WatchIPNBus(watchCtx, ipn.NotifyInitialState); err == nil {
			go func() {
				defer w.Close()
				for {
					nt, err := w.Next()
					if err != nil {
						return
					}
					if nt.State != nil && *nt.State == ipn.NeedsLogin {
						revoked.Store(true)
						cancel()
						return
					}
					if nt.State != nil && *nt.State == ipn.Running {
						return
					}
				}
			}()
		}
	}
	if _, err := ts.Up(upCtx); err != nil {
		if revoked.Load() {
			return ErrRemoved
		}
		return upError(ctx, controlURL, err)
	}
	return nil
}

// watchRemoved listens for the running node being deleted or expired by the coordination server (Running -> NeedsLogin).
// Once removed, the proxy answers 502 with ErrorHeader "removed" immediately so apps sign out instead of hanging.
func (n *Node) watchRemoved() {
	lc, err := n.ts.LocalClient()
	if err != nil {
		return
	}
	wctx, cancel := context.WithCancel(context.Background())
	n.watchCancel = cancel
	w, err := lc.WatchIPNBus(wctx, 0)
	if err != nil {
		cancel()
		return
	}
	go func() {
		defer w.Close()
		for {
			nt, err := w.Next()
			if err != nil {
				return
			}
			if nt.State != nil && *nt.State == ipn.NeedsLogin {
				n.removed.Store(true)
				if n.transport != nil {
					n.transport.CloseIdleConnections()
				}
				return
			}
		}
	}()
}

// NetworkChanged tells the node that the device's network changed (Wi-Fi to mobile data, another Wi-Fi), as the
// Tailscale apps do from the system's network callbacks: it checks the interfaces again, binds its sockets anew, finds
// its paths again and reconnects to the relay and the coordination server, while it keeps running with the same proxy
// address and secret. A phone's sandbox hides most network events from the node itself (Android: none at all), so
// without this call it stays on a network that is gone until it is restarted. ifName is the new default interface
// ("wlan0", "rmnet0", "en0", "pdp_ip0") and gateway its gateway (Android only), "" when not known.
func (n *Node) NetworkChanged(ifName, gateway string) {
	SetDefaultRoute(ifName, gateway)
	if nm, ok := n.ts.Sys().NetMon.GetOK(); ok {
		nm.InjectEvent()
	}
}

// SetDefaultRoute records the device's default interface (and gateway, Android) without a running node. The record
// is the process's, not the node's (tailscale's netmon keeps it), and a new node binds its sockets to that interface:
// a phone that changed its network while its node was stopped (the app in the background) must tell it before the
// next start, else that node binds to the interface that is gone and never reaches its coordination server
// ("tsnet.Up: context deadline exceeded").
func SetDefaultRoute(ifName, gateway string) {
	setDefaultRoute(ifName, gateway)
}

// IP is the node's own mesh address (empty while it has none).
func (n *Node) IP() string {
	v4, _ := n.ts.TailscaleIPs()
	if v4.IsValid() {
		return v4.String()
	}
	return ""
}

// parseShareLocalHost checks whether reqHost is `<id>.share.localhost:<localPort>` for a valid 12..32 hex share id.
func parseShareLocalHost(reqHost, localPort string) (string, bool) {
	suffix := ".share.localhost:" + localPort
	h := strings.ToLower(reqHost)
	if !strings.HasSuffix(h, suffix) {
		return "", false
	}
	id := strings.TrimSuffix(h, suffix)
	if len(id) < 12 || len(id) > 32 {
		return "", false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	return id, true
}

// rewrite is the proxy's Rewrite: every request goes to target, and only the app's own page or a share's own origin
// keeps its Origin.
func (n *Node) rewrite(target string) func(*httputil.ProxyRequest) {
	host, port, _ := net.SplitHostPort(target)
	_, localPort, _ := net.SplitHostPort(n.Addr)
	origin := "http://" + host
	if port != "80" {
		origin = "http://" + target
	}
	self := "http://" + n.Addr
	targetHost := strings.TrimSuffix(target, ":80")
	return func(r *httputil.ProxyRequest) {
		r.Out.URL.Scheme = "http"
		r.Out.URL.Host = target
		if shareID, isShare := parseShareLocalHost(r.In.Host, localPort); isShare {
			// Per-share origin (#1240): the server routes it exclusively to the shared port and never to
			// Dreamshift's `/api` or `/ws`. It goes to the server's own name with ShareHeader: the server's node
			// answers only its own names, so `<id>.share.<targetHost>` never reached Dreamshift (a plain 404).
			r.Out.Host = targetHost
			r.Out.Header.Set(ShareHeader, shareID)
			shareSelf := "http://" + strings.ToLower(r.In.Host)
			shareOrigin := "http://" + shareID + ".share." + host
			if port != "80" {
				shareOrigin += ":" + port
			}
			if strings.EqualFold(r.In.Header.Get("Origin"), shareSelf) {
				r.Out.Header.Set("Origin", shareOrigin)
			}
			if ref := r.In.Header.Get("Referer"); strings.HasPrefix(strings.ToLower(ref), shareSelf+"/") || strings.EqualFold(ref, shareSelf) {
				r.Out.Header.Set("Referer", shareOrigin+ref[len(shareSelf):])
			}
		} else {
			r.Out.Host = targetHost
			r.Out.Header.Del(ShareHeader)
			pageHeaders(r.In.Header, r.Out.Header, self, origin, r.In.URL.Path)
		}
		r.Out.Header.Del(SecretName)
		dropSecretCookie(r.Out)
		// Never let the device claim an identity: the server's serve sets these from the node.
		for k := range r.Out.Header {
			if strings.HasPrefix(strings.ToLower(k), "tailscale-") {
				r.Out.Header.Del(k)
			}
		}
	}
}

func (n *Node) handler(target string) http.Handler {
	host, _, _ := net.SplitHostPort(target)
	_, localPort, _ := net.SplitHostPort(n.Addr)
	origin := "http://" + host
	if _, port, _ := net.SplitHostPort(target); port != "80" {
		origin = "http://" + target
	}
	self := "http://" + n.Addr
	tr := &http.Transport{
		DialContext:           n.dial,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0,
	}
	n.transport = tr
	rp := &httputil.ReverseProxy{
		Rewrite:   n.rewrite(target),
		Transport: tr,
		FlushInterval: -1, // stream (server-sent events, long polls)
		// The proxy's own answer when the server could not be reached: whether anything went out (ErrorHeader).
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if n.removed.Load() {
				proxyError(w, r, ErrRemoved)
				return
			}
			proxyError(w, r, err)
		},
		ModifyResponse: func(res *http.Response) error {
			// Redirects to the server's own name (or a per-share origin) stay on the proxy.
			if loc := res.Header.Get("Location"); loc != "" {
				if strings.HasPrefix(loc, origin) {
					res.Header.Set("Location", self+strings.TrimPrefix(loc, origin))
				} else if u, err := url.Parse(loc); err == nil && u.Scheme == "http" {
					shareSuffix := ".share." + strings.ToLower(host)
					if h := strings.ToLower(u.Hostname()); strings.HasSuffix(h, shareSuffix) {
						id := strings.TrimSuffix(h, shareSuffix)
						if _, ok := parseShareLocalHost(id+".share.localhost:"+localPort, localPort); ok {
							u.Host = id + ".share.localhost:" + localPort
							res.Header.Set("Location", u.String())
						}
					}
				}
			}
			return nil
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, isShare := parseShareLocalHost(r.Host, localPort)
		if r.Host != n.Addr && !isShare {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		// First page load of the desktop app: ?taskdesk-net=<secret> once, then a cookie for this origin. This runs
		// whatever else the request carries: the app puts the header on every request, the first page included, and
		// the secret must not go on to the server in the address. A request that sends the header needs no cookie
		// (a cookie for 127.0.0.1 is not bound to a port, so the browser would send it to other local servers too).
		if qs := r.URL.Query(); hasSecret(qs["taskdesk-net"], n.Secret) {
			if !same(r.Header.Get(SecretName), n.Secret) {
				http.SetCookie(w, &http.Cookie{Name: SecretName, Value: n.Secret, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			}
			u := *r.URL
			qs.Del("taskdesk-net")
			u.RawQuery = qs.Encode()
			http.Redirect(w, r, u.RequestURI(), http.StatusFound)
			return
		}
		given := r.Header.Get(SecretName)
		if given == "" {
			if c, err := r.Cookie(SecretName); err == nil {
				given = c.Value
			}
		}
		if !same(given, n.Secret) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if n.removed.Load() {
			w.Header().Set(ErrorHeader, "removed")
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		rp.ServeHTTP(w, r)
	})
}

// extensionOrigin is a Chrome extension's Origin (its id: 32 letters a-p).
var extensionOrigin = regexp.MustCompile(`^chrome-extension://[a-p]{32}$`)

// pageHeaders turns the app's own page (self, the proxy's address) into the server's page (origin) for the server's
// Origin check. Any other Origin never goes on as it came: a page on another port of this computer (a dev server, any
// local web app) is a foreign site, but the server cannot tell it from a loopback page of its own, so it becomes
// "null", which the server refuses. No Origin (not a browser page) stays none. The one other Origin that goes on is
// the Chrome extension's on the bridge (the WebSocket /chromebridge and its pairing POST /chromebridge/pair, both from
// the app's Chrome relay, electron/chromerelay.cjs): no web page can send a chrome-extension:// Origin, and the
// server's bridge accepts only that one (server/chromebridge.ts); as "null" the extension's v2 bridge got 403.
func pageHeaders(in, out http.Header, self, origin, path string) {
	if o := in.Get("Origin"); o == self {
		out.Set("Origin", origin)
	} else if (path == "/chromebridge" || path == "/chromebridge/pair") && extensionOrigin.MatchString(o) {
		out.Set("Origin", o)
	} else if o != "" {
		out.Set("Origin", "null")
	}
	if ref := in.Get("Referer"); strings.HasPrefix(ref, self+"/") || ref == self {
		out.Set("Referer", origin+strings.TrimPrefix(ref, self))
	}
}

// proxyError answers 502 with ErrorHeader: "removed" when this device left the network, "unreachable" when the dial
// failed (nothing went out), else "broken".
func proxyError(w http.ResponseWriter, r *http.Request, err error) {
	kind := "broken"
	var d dialError
	if errors.Is(err, ErrRemoved) {
		kind = "removed"
	} else if errors.As(err, &d) {
		kind = "unreachable"
	}
	w.Header().Set(ErrorHeader, kind)
	w.WriteHeader(http.StatusBadGateway)
}

// dialError: the proxy found no way to the server; nothing of the request went out.
type dialError struct{ err error }

func (d dialError) Error() string { return "meshclient: no connection to the server: " + d.err.Error() }
func (d dialError) Unwrap() error { return d.err }

// dial reaches a mesh name through the node's own peer list (the Go resolver does not know MagicDNS names), within
// DialTimeout. Its errors are dialErrors (ErrorHeader "unreachable").
func (n *Node) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	c, err := n.dialMesh(ctx, network, addr)
	if err != nil {
		return nil, dialError{err}
	}
	return c, nil
}

func (n *Node) dialMesh(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) == nil {
		ip, err := n.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		addr = net.JoinHostPort(ip, port)
	}
	return n.ts.Dial(ctx, network, addr)
}

func (n *Node) lookup(ctx context.Context, name string) (string, error) {
	lc, err := n.ts.LocalClient()
	if err != nil {
		return "", err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return "", err
	}
	if st.BackendState == "NeedsLogin" {
		n.removed.Store(true)
		return "", ErrRemoved
	}
	want := strings.TrimSuffix(strings.ToLower(name), ".")
	for _, p := range st.Peer {
		dns := strings.TrimSuffix(strings.ToLower(p.DNSName), ".")
		short, _, _ := strings.Cut(dns, ".")
		if (dns == want || short == want) && len(p.TailscaleIPs) > 0 {
			return p.TailscaleIPs[0].String(), nil
		}
	}
	return "", fmt.Errorf("meshclient: %s is not on the mesh (yet)", name)
}

func same(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// hasSecret says whether one of the values of the ?taskdesk-net= parameter is the secret.
func hasSecret(values []string, secret string) bool {
	for _, v := range values {
		if v != "" && same(v, secret) {
			return true
		}
	}
	return false
}

func dropSecretCookie(r *http.Request) {
	cs := r.Cookies()
	if len(cs) == 0 {
		return
	}
	r.Header.Del("Cookie")
	for _, c := range cs {
		if c.Name != SecretName {
			r.AddCookie(c)
		}
	}
}
