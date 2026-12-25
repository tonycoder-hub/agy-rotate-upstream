package upstream

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setProxyHandshakeTimeoutForTest(t *testing.T, d time.Duration) {
	t.Helper()
	orig := proxyHandshakeTimeoutNs.Swap(int64(d))
	t.Cleanup(func() { proxyHandshakeTimeoutNs.Store(orig) })
}

func setTestTLSConfig(rt http.RoundTripper, cfg *tls.Config) {
	switch v := rt.(type) {
	case *http.Transport:
		v.TLSClientConfig = cfg.Clone()
	case *httpProxyTransport:
		v.httpTr.TLSClientConfig = cfg.Clone()
		v.httpsTr.TLSClientConfig = cfg.Clone()
	case *fallbackRoundTripper:
		setTestTLSConfig(v.primary, cfg)
		setTestTLSConfig(v.fallback, cfg)
	}
}

type trackableConnectProxy struct {
	*httptest.Server
	mu    sync.Mutex
	conns []net.Conn
}

func (p *trackableConnectProxy) killAll() {
	p.mu.Lock()
	conns := append([]net.Conn(nil), p.conns...)
	p.conns = nil
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	p.CloseClientConnections()
	p.Close()
}

func startConnectProxy(t *testing.T, authUser, authPass string, hits *atomic.Int32) *trackableConnectProxy {
	t.Helper()
	var wantAuth string
	if authUser != "" || authPass != "" {
		wantAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(authUser+":"+authPass))
	}
	p := &trackableConnectProxy{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if wantAuth != "" && r.Header.Get("Proxy-Authorization") != wantAuth {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			up.Close()
			return
		}
		p.mu.Lock()
		p.conns = append(p.conns, conn, up)
		p.mu.Unlock()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(up, conn); up.Close() }()
		_, _ = io.Copy(conn, up)
		conn.Close()
	}))
	p.Server = srv
	t.Cleanup(p.killAll)
	return p
}

func startBlackholeTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

type socks5Opts struct {
	wantUser     string
	wantPass     string
	replyATYP    byte // 0x01 default, 0x03 domain, 0x04 ipv6
	overrideRep  byte // 0x00 default
	overrideRSV  byte // 0x00 default
	overrideHost string
	gotATYP      *atomic.Int32
	gotHost      *atomic.Value
	hits         *atomic.Int32
}

func startSOCKS5Proxy(t *testing.T, opts socks5Opts) string {
	t.Helper()
	if opts.replyATYP == 0 {
		opts.replyATYP = 0x01
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if opts.hits != nil {
					opts.hits.Add(1)
				}
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if opts.wantUser != "" || opts.wantPass != "" {
					_, _ = c.Write([]byte{0x05, 0x02})
					var ah [2]byte
					if _, err := io.ReadFull(c, ah[:]); err != nil || ah[0] != 0x01 {
						return
					}
					u := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(c, u); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(c, pl[:]); err != nil {
						return
					}
					p := make([]byte, int(pl[0]))
					if _, err := io.ReadFull(c, p); err != nil {
						return
					}
					if string(u) != opts.wantUser || string(p) != opts.wantPass {
						_, _ = c.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = c.Write([]byte{0x01, 0x00})
				} else {
					_, _ = c.Write([]byte{0x05, 0x00})
				}
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				if opts.gotATYP != nil {
					opts.gotATYP.Store(int32(req[3]))
				}
				var host string
				switch req[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(c, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x04:
					var ip [16]byte
					if _, err := io.ReadFull(c, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					d := make([]byte, int(l[0]))
					if _, err := io.ReadFull(c, d); err != nil {
						return
					}
					host = string(d)
				default:
					return
				}
				if opts.gotHost != nil {
					opts.gotHost.Store(host)
				}
				var pb [2]byte
				if _, err := io.ReadFull(c, pb[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(pb[:])
				if opts.overrideRep != 0 || opts.overrideRSV != 0 {
					_, _ = c.Write([]byte{0x05, opts.overrideRep, opts.overrideRSV, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				target := net.JoinHostPort(host, strconv.Itoa(int(port)))
				if opts.overrideHost != "" {
					target = opts.overrideHost
				}
				up, err := net.Dial("tcp", target)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				switch opts.replyATYP {
				case 0x03:
					dom := "proxy.local"
					rep := append([]byte{0x05, 0x00, 0x00, 0x03, byte(len(dom))}, dom...)
					rep = append(rep, 0, 0)
					_, _ = c.Write(rep)
				case 0x04:
					rep := make([]byte, 4+16+2)
					rep[0], rep[3], rep[19] = 0x05, 0x04, 1
					_, _ = c.Write(rep)
				default:
					_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				}
				go func() { _, _ = io.Copy(up, c); up.Close() }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestParseProxyURLAndRedaction(t *testing.T) {
	for _, raw := range []string{"", "  ", "direct", "NONE"} {
		u, err := ParseProxyURL(raw)
		if err != nil || u != nil {
			t.Errorf("ParseProxyURL(%q) = %v, %v; want nil, nil", raw, u, err)
		}
	}
	for _, ok := range []string{
		"http://127.0.0.1:19852",
		"https://proxy.example:8443",
		"socks5://127.0.0.1:7890",
		"socks5h://user:pass@127.0.0.1:7891",
		"http://[::1]:19852",
	} {
		u, err := ParseProxyURL(ok, "127.0.0.1:18121")
		if err != nil || u == nil {
			t.Errorf("ParseProxyURL(%q) failed: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"ftp://127.0.0.1:21",
		"http://127.0.0.1",
		"http://127.0.0.1:0",
		"http://127.0.0.1:018121",
		"http://127.0.0.1:19852/path",
		"http://127.0.0.1:19852?",
		"http://127.0.0.1:18121",
		"http://localhost:18121",
		"http://localhost.:18121",
		"http://a.localhost:18121",
		"http://[::1]:18121",
		"http://[::ffff:127.0.0.1]:18121",
		"http://[::1%25lo0]:18121",
		"http://127.1:18121",
		"http://2130706433:18121",
		"http://0x7f000001:18121",
		"http://0177.0.0.1:18121",
		"http://127.0.0.1.:18121",
		"http://127.0.0.1:19852\n",
		"socks5h://:pass@127.0.0.1:7890",
		"socks5h://user:@127.0.0.1:7890",
		"socks5h://@" + "127.0.0.1:7890",
		"socks5h://" + strings.Repeat("a", 256) + ":pass@127.0.0.1:7890",
		"socks5h://user:" + strings.Repeat("b", 256) + "@127.0.0.1:7890",
	} {
		if _, err := ParseProxyURL(bad, "127.0.0.1:18121"); err == nil {
			t.Errorf("ParseProxyURL(%q) should fail", bad)
		}
	}
	if _, err := ParseProxyURL("http://127.0.0.1:18121", ":18121"); err == nil {
		t.Error("ParseProxyURL should reject wildcard self-listen loop :18121")
	}
	if _, err := ParseProxyURL("http://192.0.2.10:18121", "192.0.2.10:18121"); err == nil {
		t.Error("ParseProxyURL should reject exact non-loopback self-listen match")
	}
	// 通配符监听（:18121 / 0.0.0.0:18121 / [::]:18121）必须拒绝本机非回环网卡 IP 自回环，
	// 但允许同端口的其他主机 IP，且仅监听 127.0.0.1 时不误拒本机 LAN IP。
	origIfAddrs := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.0.2.55"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::55"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	t.Cleanup(func() { interfaceAddrs = origIfAddrs })
	for _, selfBind := range []string{":18121", "0.0.0.0:18121", "[::]:18121"} {
		if _, err := ParseProxyURL("http://192.0.2.55:18121", selfBind); err == nil {
			t.Errorf("ParseProxyURL should reject local LAN IP against wildcard bind %s", selfBind)
		}
		if _, err := ParseProxyURL("http://[2001:db8::55]:18121", selfBind); err == nil {
			t.Errorf("ParseProxyURL should reject local IPv6 against wildcard bind %s", selfBind)
		}
	}
	if _, err := ParseProxyURL("http://192.0.2.99:18121", ":18121"); err != nil {
		t.Errorf("ParseProxyURL should allow distinct remote IP on same port: %v", err)
	}
	if _, err := ParseProxyURL("http://192.0.2.55:18121", "127.0.0.1:18121"); err != nil {
		t.Errorf("ParseProxyURL should allow LAN IP when self only binds 127.0.0.1: %v", err)
	}
	// 错误信息与 Redact 在任意含未编码 / ? # % 凭据时都绝不得泄露密码
	for _, secretRaw := range []string{
		"http://alice:supersecret@127.0.0.1:7890/badpath",
		"http://alice:supersecret@127.0.0.1",
		"http://alice:supersecret@bad host:7890",
		"http://alice:supersecret?x@bad host:7890",
		"http://alice:supersecret/foo@127.0.0.1:7890",
		"http://alice:supersecret?x@127.0.0.1:7890",
		"http://alice:supersecret#frag@127.0.0.1:7890",
		"http://alice:12345/supersecret@127.0.0.1:7890",
		"http://alice:supersecret%ZZ@127.0.0.1:7890",
		"alice:supersecret@127.0.0.1:7890",
	} {
		_, err := ParseProxyURL(secretRaw)
		if err == nil {
			t.Fatalf("expected error for %q", secretRaw)
		}
		if strings.Contains(err.Error(), "supersecret") {
			t.Fatalf("error leaked password for %q: %v", secretRaw, err)
		}
		if strings.Contains(Redact(secretRaw), "supersecret") {
			t.Fatalf("Redact leaked password for %q: %s", secretRaw, Redact(secretRaw))
		}
	}
}

func TestDialHTTPConnectAndFallback(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { targetLn.Close() })
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "hello-from-target")
			}(c)
		}
	}()

	var connectHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		connectHits.Add(1)
		up, err := net.Dial("tcp", targetLn.Addr().String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			up.Close()
			return
		}
		// 同时验证 RFC 9110 1xx 临时响应（103 Early Hints）后再返回 200
		_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(up, conn); up.Close() }()
		_, _ = io.Copy(conn, up)
		conn.Close()
	}))
	t.Cleanup(proxySrv.Close)

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	deadLn.Close()

	dial, err := NewDialer(Config{Primary: "http://" + deadAddr, Fallback: proxySrv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dial via fallback failed: %v", err)
	}
	defer c.Close()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "hello-from-target" {
		t.Fatalf("got %q (%v), want hello-from-target", got, err)
	}
	if connectHits.Load() != 1 {
		t.Fatalf("expected 1 CONNECT hit, got %d", connectHits.Load())
	}

	// 仅有死代理时绝不静默直连
	dialNoFallback, err := NewDialer(Config{Primary: "http://" + deadAddr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialNoFallback(ctx, "tcp", targetLn.Addr().String()); err == nil {
		t.Fatal("expected error when primary proxy is unreachable, must not fall back to direct")
	}
	// 拒绝包含 CRLF / 空白 / 控制符 / 定界符的目标地址
	for _, badTarget := range []string{
		"example.com:443\r\nX-Injected: 1",
		"example.com 443:443",
		"example.com/path:443",
		"example.com\x00:443",
	} {
		if _, err := dial(ctx, "tcp", badTarget); err == nil {
			t.Fatalf("expected target rejection for %q", badTarget)
		}
	}
}

func TestDialHTTPConnectBufferedHalfCloseAndOversizedHeader(t *testing.T) {
	// 1. 代理将 200 响应头与隧道首包拼在一起发出 -> 返回 bufferedConn，
	// 必须保留 CloseWrite() 能力且支持并发 Read 不触发竞态。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	clientEOF := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_, _ = http.ReadRequest(br)
		// 同一次写入 200 响应与隧道首批数据
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\npipelined-head-")
		// 等客户端半关闭（CloseWrite）后再回写尾包
		_, _ = io.Copy(io.Discard, c)
		close(clientEOF)
		_, _ = io.WriteString(c, "tail-after-halfclose")
	}()

	dial, err := NewDialer(Config{Primary: "http://" + ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("buffered CONNECT failed: %v", err)
	}
	defer c.Close()
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("buffered CONNECT conn (%T) lost CloseWrite capability", c)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}
	select {
	case <-clientEOF:
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not observe EOF after CloseWrite")
	}
	// 并发调用 Read 验证 bufferedConn 读锁无数据竞争
	var (
		mu   sync.Mutex
		data []byte
		wg   sync.WaitGroup
	)
	for range 2 {
		wg.Go(func() {
			buf := make([]byte, 8)
			for {
				n, rerr := c.Read(buf)
				if n > 0 {
					mu.Lock()
					data = append(data, buf[:n]...)
					mu.Unlock()
				}
				if rerr != nil {
					return
				}
			}
		})
	}
	wg.Wait()
	if len(data) != len("pipelined-head-tail-after-halfclose") {
		t.Fatalf("got %q (%d bytes), want %d bytes", data, len(data), len("pipelined-head-tail-after-halfclose"))
	}

	// 2. 超大 CONNECT 响应头（超过 maxConnectResponseBytes）必须报错拒绝
	hugeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hugeLn.Close() })
	go func() {
		c, err := hugeLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Pad: ")
		pad := strings.Repeat("A", 64<<10)
		for range 20 {
			if _, err := io.WriteString(c, pad); err != nil {
				return
			}
		}
		_, _ = io.WriteString(c, "\r\n\r\n")
	}()
	dialHuge, err := NewDialer(Config{Primary: "http://" + hugeLn.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialHuge(ctx, "tcp", "example.com:443"); err == nil {
		t.Fatal("expected error for oversized CONNECT response headers")
	}
}

func TestHTTPSUpstreamProxy(t *testing.T) {
	// 同时覆盖 https:// 上游代理代理 HTTPS 目标（外层 TLS + CONNECT + 内层 TLS）
	// 以及代理明文 HTTP 目标（外层 TLS + absolute-URI）。
	httpsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "https-via-https-proxy")
	}))
	t.Cleanup(httpsTarget.Close)

	var connectHits, plainHits atomic.Int32
	httpsProxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectHits.Add(1)
			up, err := net.Dial("tcp", r.Host)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				up.Close()
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() { _, _ = io.Copy(up, conn); up.Close() }()
			_, _ = io.Copy(conn, up)
			conn.Close()
			return
		}
		plainHits.Add(1)
		_, _ = io.WriteString(w, "http-via-https-proxy")
	}))
	t.Cleanup(httpsProxy.Close)

	proxyURL, err := url.Parse(httpsProxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyTLS := httpsProxy.Client().Transport.(*http.Transport).TLSClientConfig
	rt := buildHTTPTransport(proxyURL, 5*time.Second, proxyTLS)
	setTestTLSConfig(rt, httpsTarget.Client().Transport.(*http.Transport).TLSClientConfig)
	hc := &http.Client{Timeout: 5 * time.Second, Transport: rt}

	resp1, err := hc.Get(httpsTarget.URL + "/tls")
	if err != nil {
		t.Fatalf("HTTPS over HTTPS proxy failed: %v", err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if string(b1) != "https-via-https-proxy" || connectHits.Load() != 1 {
		t.Fatalf("got %q connectHits=%d", b1, connectHits.Load())
	}

	resp2, err := hc.Get("http://example.invalid/plain")
	if err != nil {
		t.Fatalf("HTTP over HTTPS proxy failed: %v", err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(b2) != "http-via-https-proxy" || plainHits.Load() != 1 {
		t.Fatalf("got %q plainHits=%d", b2, plainHits.Load())
	}
}

func TestDialSOCKS5AuthAndProtocolValidation(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { targetLn.Close() })
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "socks5-ok")
			}(c)
		}
	}()

	var hits atomic.Int32
	socksAddr := startSOCKS5Proxy(t, socks5Opts{wantUser: "alice", wantPass: "s3cr3t", hits: &hits})
	dial, err := NewDialer(Config{Primary: "socks5h://alice:s3cr3t@" + socksAddr})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", targetLn.Addr().String())
	if err != nil {
		t.Fatalf("socks5 auth dial failed: %v", err)
	}
	got, err := io.ReadAll(c)
	c.Close()
	if err != nil || string(got) != "socks5-ok" || hits.Load() != 1 {
		t.Fatalf("got %q err=%v hits=%d", got, err, hits.Load())
	}

	// 未提供凭据但服务端要求 0x02 认证必须拒绝
	dialNoAuth, err := NewDialer(Config{Primary: "socks5h://" + socksAddr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialNoAuth(ctx, "tcp", targetLn.Addr().String()); err == nil {
		t.Fatal("expected error when SOCKS5 proxy requires auth without credentials")
	}

	// 错误凭据必须拒绝
	dialBadAuth, err := NewDialer(Config{Primary: "socks5h://alice:wrong@" + socksAddr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialBadAuth(ctx, "tcp", targetLn.Addr().String()); err == nil {
		t.Fatal("expected error on wrong SOCKS5 credentials")
	}

	// FQDN (ATYP=0x03) 请求 + ATYP=0x03 响应
	var gotATYP atomic.Int32
	var gotHost atomic.Value
	fqdnProxy := startSOCKS5Proxy(t, socks5Opts{
		replyATYP:    0x03,
		overrideHost: targetLn.Addr().String(),
		gotATYP:      &gotATYP,
		gotHost:      &gotHost,
	})
	dialFQDN, err := NewDialer(Config{Primary: "socks5h://" + fqdnProxy})
	if err != nil {
		t.Fatal(err)
	}
	c, err = dialFQDN(ctx, "tcp", "cloudcode.example.test:443")
	if err != nil {
		t.Fatalf("FQDN socks5 failed: %v", err)
	}
	b, _ := io.ReadAll(c)
	c.Close()
	if string(b) != "socks5-ok" || gotATYP.Load() != 0x03 || gotHost.Load() != "cloudcode.example.test" {
		t.Fatalf("FQDN got=%q atyp=%d host=%v", b, gotATYP.Load(), gotHost.Load())
	}

	// IPv6 (ATYP=0x04) 请求 + ATYP=0x04 响应
	ipv6Proxy := startSOCKS5Proxy(t, socks5Opts{
		replyATYP:    0x04,
		overrideHost: targetLn.Addr().String(),
		gotATYP:      &gotATYP,
	})
	dialIPv6, err := NewDialer(Config{Primary: "socks5h://" + ipv6Proxy})
	if err != nil {
		t.Fatal(err)
	}
	c, err = dialIPv6(ctx, "tcp", "[::1]:443")
	if err != nil {
		t.Fatalf("IPv6 socks5 failed: %v", err)
	}
	b, _ = io.ReadAll(c)
	c.Close()
	if string(b) != "socks5-ok" || gotATYP.Load() != 0x04 {
		t.Fatalf("IPv6 got=%q atyp=%d", b, gotATYP.Load())
	}

	// 非零 RSV 或非零 REP 必须拒绝
	badRSVProxy := startSOCKS5Proxy(t, socks5Opts{overrideRSV: 0x01})
	dialBadRSV, _ := NewDialer(Config{Primary: "socks5h://" + badRSVProxy})
	if _, err := dialBadRSV(ctx, "tcp", targetLn.Addr().String()); err == nil {
		t.Fatal("expected error for non-zero SOCKS5 RSV")
	}
	badREPProxy := startSOCKS5Proxy(t, socks5Opts{overrideRep: 0x05})
	dialBadREP, _ := NewDialer(Config{Primary: "socks5h://" + badREPProxy})
	if _, err := dialBadREP(ctx, "tcp", targetLn.Addr().String()); err == nil {
		t.Fatal("expected error for non-zero SOCKS5 REP")
	}

	// 握手期间取消 context 必须返回 context.Canceled（不得被掩盖为 i/o timeout）
	blackhole := startBlackholeTCP(t)
	dialCancel, _ := NewDialer(Config{Primary: "socks5h://" + blackhole})
	cctx, ccancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		ccancel()
	}()
	_, err = dialCancel(cctx, "tcp", "example.com:443")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled SOCKS5 dial returned %v, want context.Canceled", err)
	}
}

func TestFallbackRoundTripperDoesNotReplayAfterWrite(t *testing.T) {
	t.Run("明文 HTTP 写出请求后断连不重放", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				br := bufio.NewReader(c)
				_, _ = http.ReadRequest(br)
				c.Close()
			}
		}()

		var fallbackHits atomic.Int32
		fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fallbackHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(fallbackSrv.Close)

		rt, err := NewTransport(Config{Primary: "http://" + ln.Addr().String(), Fallback: fallbackSrv.URL}, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, "http://example.invalid/test", strings.NewReader(`{"x":1}`))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(`{"x":1}`)), nil }
		if _, rerr := rt.RoundTrip(req); rerr == nil {
			t.Fatal("expected error from primary closing after request read")
		}
		if fallbackHits.Load() != 0 {
			t.Fatalf("fallback must NOT be called after request bytes were written; hits=%d", fallbackHits.Load())
		}
	})

	t.Run("HTTPS 写出请求后服务端断连不重放", func(t *testing.T) {
		var targetHits atomic.Int32
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = io.ReadAll(r.Body)
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				conn.Close()
			}
		}))
		t.Cleanup(target.Close)

		var primaryHits, fallbackHits atomic.Int32
		primaryProxy := startConnectProxy(t, "", "", &primaryHits)
		fallbackProxy := startConnectProxy(t, "", "", &fallbackHits)

		rt, err := NewTransport(Config{Primary: primaryProxy.URL, Fallback: fallbackProxy.URL}, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		setTestTLSConfig(rt, target.Client().Transport.(*http.Transport).TLSClientConfig)

		req, _ := http.NewRequest(http.MethodPost, target.URL+"/post", strings.NewReader(`{"msg":"once"}`))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(`{"msg":"once"}`)), nil }
		if _, rerr := rt.RoundTrip(req); rerr == nil {
			t.Fatal("expected error when HTTPS target drops connection after receiving POST")
		}
		if primaryHits.Load() != 1 || fallbackHits.Load() != 0 || targetHits.Load() != 1 {
			t.Fatalf("HTTPS post-write must NOT replay: primary=%d fallback=%d target=%d", primaryHits.Load(), fallbackHits.Load(), targetHits.Load())
		}
	})
}

func TestFallbackRoundTripperPrimaryHealthyWithDeadlineStreamsFullBody(t *testing.T) {
	// 回归测试：当调用方有上下文截止时间（1200ms，rem/2 = 600ms）且主代理健康时，
	// 750ms（严格大于 rem/2）的正常流式响应不得被误截断或误取消。
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_, _ = io.WriteString(w, "chunk1-")
		_ = rc.Flush()
		time.Sleep(750 * time.Millisecond)
		_, _ = io.WriteString(w, "chunk2")
		_ = rc.Flush()
	}))
	t.Cleanup(target.Close)

	var primaryHits, fallbackHits atomic.Int32
	primaryProxy := startConnectProxy(t, "", "", &primaryHits)
	fallbackProxy := startConnectProxy(t, "", "", &fallbackHits)

	client, err := NewHTTPClient(Config{Primary: primaryProxy.URL, Fallback: fallbackProxy.URL}, 1200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	setTestTLSConfig(client.Transport, target.Client().Transport.(*http.Transport).TLSClientConfig)

	resp, err := client.Get(target.URL + "/stream")
	if err != nil {
		t.Fatalf("healthy primary with deadline failed: %v", err)
	}
	body, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if rerr != nil {
		t.Fatalf("reading primary response body failed: %v", rerr)
	}
	if string(body) != "chunk1-chunk2" {
		t.Fatalf("got body %q, want chunk1-chunk2", body)
	}
	if primaryHits.Load() != 1 || fallbackHits.Load() != 0 {
		t.Fatalf("primaryHits=%d fallbackHits=%d, want 1 and 0", primaryHits.Load(), fallbackHits.Load())
	}
}

func TestFallbackRoundTripperWarmPoolFailover(t *testing.T) {
	for _, enableH2 := range []bool{false, true} {
		name := "HTTP1.1连接池预热后主代理宕机回退"
		if enableH2 {
			name = "HTTP2连接池预热后主代理宕机回退"
		}
		t.Run(name, func(t *testing.T) {
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				_, _ = io.WriteString(w, "echo:"+string(b))
			}))
			target.EnableHTTP2 = enableH2
			target.StartTLS()
			t.Cleanup(target.Close)

			var primaryHits, fallbackHits atomic.Int32
			primaryProxy := startConnectProxy(t, "", "", &primaryHits)
			fallbackProxy := startConnectProxy(t, "", "", &fallbackHits)

			client, err := NewHTTPClient(Config{Primary: primaryProxy.URL, Fallback: fallbackProxy.URL}, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			setTestTLSConfig(client.Transport, target.Client().Transport.(*http.Transport).TLSClientConfig)

			// 第 1 次请求预热主代理连接池（HTTP/1.1 keep-alive 或 HTTP/2 多路复用连接）
			resp1, err := client.Post(target.URL+"/warm", "application/json", strings.NewReader("warm"))
			if err != nil {
				t.Fatalf("warmup request failed: %v", err)
			}
			b1, _ := io.ReadAll(resp1.Body)
			resp1.Body.Close()
			if string(b1) != "echo:warm" || primaryHits.Load() != 1 || fallbackHits.Load() != 0 {
				t.Fatalf("warmup got=%q primary=%d fallback=%d", b1, primaryHits.Load(), fallbackHits.Load())
			}

			// 立即杀掉主代理及全部已建连接，模拟主代理突发崩溃
			primaryProxy.killAll()
			time.Sleep(30 * time.Millisecond)

			// 第 2 次 POST 必须摆脱陈旧连接池并在新拨号失败后回退到备用代理
			resp2, err := client.Post(target.URL+"/after-kill", "application/json", strings.NewReader("failover"))
			if err != nil {
				t.Fatalf("warm-pool failover failed (h2=%v): %v", enableH2, err)
			}
			b2, _ := io.ReadAll(resp2.Body)
			resp2.Body.Close()
			if string(b2) != "echo:failover" || fallbackHits.Load() != 1 {
				t.Fatalf("failover got=%q fallbackHits=%d", b2, fallbackHits.Load())
			}
		})
	}
}

func TestFallbackRoundTripperPreWriteDialFailure(t *testing.T) {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	deadLn.Close()

	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok-fallback")
	}))
	t.Cleanup(fallbackSrv.Close)

	rt, err := NewTransport(Config{Primary: "http://" + deadAddr, Fallback: fallbackSrv.URL}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "http://example.invalid/test", strings.NewReader(`{"x":1}`))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(`{"x":1}`)), nil }
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("expected fallback to succeed on pre-write dial error, got %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "ok-fallback" {
		t.Fatalf("got %d %q", resp.StatusCode, b)
	}
}

func TestFallbackOnlyRejected(t *testing.T) {
	if _, err := NewTransport(Config{Fallback: "http://127.0.0.1:7890"}, 5*time.Second); err == nil {
		t.Fatal("NewTransport should reject fallback without primary")
	}
	if _, err := NewDialer(Config{Fallback: "http://127.0.0.1:7890"}); err == nil {
		t.Fatal("NewDialer should reject fallback without primary")
	}
}

func TestFallbackRoundTripperHTTPSConnectPipeAndCancel(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "https-ok:"+string(b))
	}))
	t.Cleanup(target.Close)

	badProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(badProxy.Close)

	var fallbackHits atomic.Int32
	goodProxy := startConnectProxy(t, "", "", &fallbackHits)

	rt, err := NewTransport(Config{Primary: badProxy.URL, Fallback: goodProxy.URL}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	setTestTLSConfig(rt, target.Client().Transport.(*http.Transport).TLSClientConfig)

	// 1. HTTPS CONNECT 预写失败（主代理返回 502）-> 可重建 Body 回退成功
	req, _ := http.NewRequest(http.MethodPost, target.URL+"/v1", strings.NewReader(`{"a":1}`))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(`{"a":1}`)), nil }
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("HTTPS CONNECT pre-write fallback failed: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != `https-ok:{"a":1}` || fallbackHits.Load() != 1 || targetHits.Load() != 1 {
		t.Fatalf("got %q fallbackHits=%d targetHits=%d", b, fallbackHits.Load(), targetHits.Load())
	}

	// 2. 不可重建的未读 io.PipeReader（模拟 /gateway/v1/tunnel）：预写建连失败时零字节被读取，
	// 必须无损转交备用代理并完整转发流内容。
	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, "pipe-tunnel-payload")
		_ = pw.Close()
	}()
	reqPipe, _ := http.NewRequest(http.MethodPost, target.URL+"/tunnel", pr)
	reqPipe.GetBody = nil
	respPipe, err := rt.RoundTrip(reqPipe)
	if err != nil {
		t.Fatalf("unread pipe pre-write fallback failed: %v", err)
	}
	pb, _ := io.ReadAll(respPipe.Body)
	respPipe.Body.Close()
	if string(pb) != "https-ok:pipe-tunnel-payload" || targetHits.Load() != 2 {
		t.Fatalf("pipe got %q targetHits=%d", pb, targetHits.Load())
	}

	// 3. Context 已取消时不得回退
	beforeProxy := fallbackHits.Load()
	beforeTarget := targetHits.Load()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reqCancel, _ := http.NewRequestWithContext(ctx, http.MethodGet, target.URL+"/v1", nil)
	if _, err := rt.RoundTrip(reqCancel); err == nil {
		t.Fatal("expected canceled error")
	}
	if fallbackHits.Load() != beforeProxy || targetHits.Load() != beforeTarget {
		t.Fatalf("fallback must not be called when context is canceled: proxy=%d->%d target=%d->%d", beforeProxy, fallbackHits.Load(), beforeTarget, targetHits.Load())
	}
}

func TestBlackholeHTTPAndSOCKS5FallbackWithinBudget(t *testing.T) {
	setProxyHandshakeTimeoutForTest(t, 400*time.Millisecond)

	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "recovered-ok")
	}))
	t.Cleanup(target.Close)

	blackholeAddr := startBlackholeTCP(t)
	var connectHits, socksHits atomic.Int32
	goodHTTPProxy := startConnectProxy(t, "", "", &connectHits)
	goodSOCKSProxy := startSOCKS5Proxy(t, socks5Opts{hits: &socksHits})

	t.Run("静默黑洞 HTTP CONNECT 主代理在预算内回退到备用 SOCKS5", func(t *testing.T) {
		client, err := NewHTTPClient(Config{
			Primary:  "http://" + blackholeAddr,
			Fallback: "socks5h://" + goodSOCKSProxy,
		}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		setTestTLSConfig(client.Transport, target.Client().Transport.(*http.Transport).TLSClientConfig)
		start := time.Now()
		resp, err := client.Get(target.URL + "/ok")
		if err != nil {
			t.Fatalf("HTTP blackhole -> SOCKS5 fallback failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "recovered-ok" || socksHits.Load() != 1 {
			t.Fatalf("got %q socksHits=%d", b, socksHits.Load())
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("fallback took too long: %v", elapsed)
		}
	})

	t.Run("静默黑洞 SOCKS5 主代理在预算内回退到备用 HTTP CONNECT", func(t *testing.T) {
		client, err := NewHTTPClient(Config{
			Primary:  "socks5h://" + blackholeAddr,
			Fallback: goodHTTPProxy.URL,
		}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		setTestTLSConfig(client.Transport, target.Client().Transport.(*http.Transport).TLSClientConfig)
		start := time.Now()
		resp, err := client.Get(target.URL + "/ok")
		if err != nil {
			t.Fatalf("SOCKS5 blackhole -> HTTP fallback failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "recovered-ok" || connectHits.Load() != 1 {
			t.Fatalf("got %q connectHits=%d", b, connectHits.Load())
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("fallback took too long: %v", elapsed)
		}
	})

	t.Run("CONNECT 200 后内层 TLS 握手卡死也在预算内回退", func(t *testing.T) {
		// 代理回复 200 后对接静默黑洞，模拟内层 TLS 握手永久挂起
		tlsHangProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			time.Sleep(2 * time.Second)
			conn.Close()
		}))
		t.Cleanup(tlsHangProxy.Close)

		client, err := NewHTTPClient(Config{
			Primary:  tlsHangProxy.URL,
			Fallback: goodHTTPProxy.URL,
		}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		setTestTLSConfig(client.Transport, target.Client().Transport.(*http.Transport).TLSClientConfig)
		start := time.Now()
		resp, err := client.Get(target.URL + "/tls-hang")
		if err != nil {
			t.Fatalf("TLS hang -> fallback failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "recovered-ok" {
			t.Fatalf("got %q, want recovered-ok", b)
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("TLS hang fallback took too long: %v", elapsed)
		}
	})

	t.Run("Dialer 静默黑洞主代理拆分预算回退成功", func(t *testing.T) {
		targetLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { targetLn.Close() })
		go func() {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "dial-ok")
		}()

		dial, err := NewDialer(Config{
			Primary:  "http://" + blackholeAddr,
			Fallback: "socks5h://" + goodSOCKSProxy,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		c, err := dial(ctx, "tcp", targetLn.Addr().String())
		if err != nil {
			t.Fatalf("dialer blackhole fallback failed: %v", err)
		}
		b, _ := io.ReadAll(c)
		c.Close()
		if string(b) != "dial-ok" {
			t.Fatalf("got %q, want dial-ok", b)
		}
	})
}

func TestHTTP2NegotiatedOverHTTPConnectProxyAndFallback(t *testing.T) {
	var proto atomic.Value
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto.Store(r.Proto)
		_, _ = io.WriteString(w, "h2-ok")
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	t.Cleanup(target.Close)

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	deadLn.Close()

	var connectHits atomic.Int32
	proxySrv := startConnectProxy(t, "u1", "p1", &connectHits)
	authProxyURL := strings.Replace(proxySrv.URL, "http://", "http://u1:p1@", 1)

	client, err := NewHTTPClient(Config{
		Primary:  "http://" + deadAddr,
		Fallback: authProxyURL,
	}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	setTestTLSConfig(client.Transport, target.Client().Transport.(*http.Transport).TLSClientConfig)

	resp, err := client.Get(target.URL + "/h2")
	if err != nil {
		t.Fatalf("HTTP/2 over CONNECT fallback failed: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "h2-ok" || connectHits.Load() != 1 {
		t.Fatalf("got %q connectHits=%d", b, connectHits.Load())
	}
	wantProto := "HTTP/2.0"
	if strings.Contains(os.Getenv("GODEBUG"), "http2client=0") {
		wantProto = "HTTP/1.1"
	}
	if got, _ := proto.Load().(string); got != wantProto {
		t.Fatalf("proto = %q, want %s", got, wantProto)
	}

	// 显式禁用 HTTP/2（模拟 GODEBUG=http2client=0 或空 TLSNextProto）时不得强行协商 h2
	rtH1, err := NewTransport(Config{Primary: authProxyURL}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	setTestTLSConfig(rtH1, target.Client().Transport.(*http.Transport).TLSClientConfig)
	rtH1.(*httpProxyTransport).httpsTr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	h1Client := &http.Client{Timeout: 5 * time.Second, Transport: rtH1}
	respH1, err := h1Client.Get(target.URL + "/h1")
	if err != nil {
		t.Fatalf("HTTP/1.1-only over CONNECT failed: %v", err)
	}
	_, _ = io.ReadAll(respH1.Body)
	respH1.Body.Close()
	if got, _ := proto.Load().(string); got != "HTTP/1.1" {
		t.Fatalf("HTTP/2-disabled transport negotiated %q, want HTTP/1.1", got)
	}
}

func TestFallbackRoundTripperDoesNotReplayIdempotencyKeyPostAfterWrite(t *testing.T) {
	// 回归测试：复用的连接上已实际写出携带 Idempotency-Key 的 POST 后，服务端读到请求再断连，
	// Go stdlib 会因 Idempotency-Key 内部触发 GetConn 重试；若此时主代理宕机导致重连失败，
	// fallbackRoundTripper 仍必须保留已写证据，绝不向备用代理重放该 POST。
	var targetHits atomic.Int32
	var primaryProxy *trackableConnectProxy
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := targetHits.Add(1)
		_, _ = io.ReadAll(r.Body)
		if n == 1 {
			_, _ = io.WriteString(w, "warm")
			return
		}
		// 第 2 次已收到 POST 后先同步关闭主代理监听端口，再断开当前连接，
		// 确保 stdlib 内部重试必然拨号失败，无主代理关停竞态。
		_ = primaryProxy.Listener.Close()
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			conn.Close()
		}
	}))
	t.Cleanup(target.Close)

	var primaryHits, fallbackHits atomic.Int32
	primaryProxy = startConnectProxy(t, "", "", &primaryHits)
	fallbackProxy := startConnectProxy(t, "", "", &fallbackHits)

	client, err := NewHTTPClient(Config{Primary: primaryProxy.URL, Fallback: fallbackProxy.URL}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	setTestTLSConfig(client.Transport, target.Client().Transport.(*http.Transport).TLSClientConfig)

	// 1. 预热 keep-alive 连接
	resp1, err := client.Get(target.URL + "/warm")
	if err != nil {
		t.Fatalf("warmup failed: %v", err)
	}
	_, _ = io.ReadAll(resp1.Body)
	resp1.Body.Close()

	// 2. 在复用连接上发携带 Idempotency-Key 的 POST；服务端收到后断连并关闭主代理
	req, _ := http.NewRequest(http.MethodPost, target.URL+"/once", strings.NewReader(`{"id":"1"}`))
	req.Header.Set("Idempotency-Key", "idem-1")
	if _, err := client.Do(req); err == nil {
		t.Fatal("expected error after server dropped connection post-write")
	}
	if fallbackHits.Load() != 0 {
		t.Fatalf("fallback must NOT replay already-written Idempotency-Key POST: fallbackHits=%d", fallbackHits.Load())
	}
	if targetHits.Load() != 2 {
		t.Fatalf("targetHits=%d, want 2 (warm + single post)", targetHits.Load())
	}
}

func TestUnreadBodyGuardCloseBeforeReadDoesNotDeadlock(t *testing.T) {
	// 模拟 HTTP/2 早期 RST_STREAM 在首次 Read 前调用 Close，后续 Read 必须立即返回错误并关闭底层 pipe，不得阻塞死锁。
	pr, pw := io.Pipe()
	defer pw.Close()
	g := &unreadBodyGuard{rc: pr}
	if err := g.Close(); err != nil {
		t.Fatalf("deferred Close returned err: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		var buf [8]byte
		_, err := g.Read(buf[:])
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error from Read after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Read deadlocked after Close on unread pipe")
	}
	// 底层 PipeReader 应已关闭，因此写端写入必须返回 io.ErrClosedPipe
	if _, err := pw.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on writer after guarded close+read, got %v", err)
	}
}
