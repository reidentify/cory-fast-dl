// Package simnet provides a zero-dependency local loopback protocol simulation sandbox
// (Origin HTTP/Range server, Poisoned Mirror, RFC 1928/1929 SOCKS5 / WARP server, and HTTP/CONNECT proxy)
// shared across unit tests, CLI selftest, and adversarial QA verification.
package simnet

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS5Config configures a local RFC 1928 / RFC 1929 SOCKS5 simulation server.
type SOCKS5Config struct {
	ListenAddr           string        // Default "127.0.0.1:0"
	Username             string        // Optional RFC 1929 username (empty = RFC 1928 No-Auth 0x00, e.g. WARP)
	Password             string        // Optional RFC 1929 password
	Latency              time.Duration // Artificial per-connection handshake/connect delay
	RateLimitBytesPerSec int64         // Optional bandwidth cap in bytes/sec (0 = unlimited)
}

// SOCKS5ProxyServer implements an in-process RFC 1928 SOCKS5 proxy supporting No-Auth (0x00)
// and RFC 1929 Username/Password authentication (0x02), IPv4/IPv6/Domain CONNECT targets,
// artificial latency injection, and bandwidth throttling.
type SOCKS5ProxyServer struct {
	cfg      SOCKS5Config
	ln       net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	conns    atomic.Int64
	relayed  atomic.Int64
	authFail atomic.Int64
}

// NewSOCKS5ProxyServer starts a local SOCKS5 proxy server on a loopback port.
func NewSOCKS5ProxyServer(cfg SOCKS5Config) (*SOCKS5ProxyServer, error) {
	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("simnet: listen socks5 on %q: %w", addr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &SOCKS5ProxyServer{
		cfg:    cfg,
		ln:     ln,
		ctx:    ctx,
		cancel: cancel,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the bound "host:port" address of the SOCKS5 listener.
func (s *SOCKS5ProxyServer) Addr() string {
	return s.ln.Addr().String()
}

// ProxyURL returns the full "socks5://[user:pass@]host:port" URL for client dialing.
func (s *SOCKS5ProxyServer) ProxyURL() string {
	return s.formatURL("socks5")
}

// SOCKS5HURL returns the full "socks5h://[user:pass@]host:port" URL for remote-DNS SOCKS5 dialing.
func (s *SOCKS5ProxyServer) SOCKS5HURL() string {
	return s.formatURL("socks5h")
}

func (s *SOCKS5ProxyServer) formatURL(scheme string) string {
	u := &url.URL{
		Scheme: scheme,
		Host:   s.Addr(),
	}
	if s.cfg.Username != "" || s.cfg.Password != "" {
		u.User = url.UserPassword(s.cfg.Username, s.cfg.Password)
	}
	return u.String()
}

// Connections returns the total number of accepted TCP client connections (including WARP probes).
func (s *SOCKS5ProxyServer) Connections() int64 {
	return s.conns.Load()
}

// BytesRelayed returns the total payload bytes relayed across established SOCKS5 tunnels.
func (s *SOCKS5ProxyServer) BytesRelayed() int64 {
	return s.relayed.Load()
}

// AuthFailures returns the number of rejected authentication attempts.
func (s *SOCKS5ProxyServer) AuthFailures() int64 {
	return s.authFail.Load()
}

// Close stops accepting new connections and terminates active tunnels.
func (s *SOCKS5ProxyServer) Close() error {
	s.cancel()
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *SOCKS5ProxyServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.conns.Add(1)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *SOCKS5ProxyServer) handleConn(client net.Conn) {
	defer func() { _ = client.Close() }()

	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	// 1. RFC 1928 Greeting: [VER(0x05), NMETHODS, METHODS...]
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if nMethods > 0 {
		if _, err := io.ReadFull(client, methods); err != nil {
			return
		}
	}

	requireAuth := s.cfg.Username != "" || s.cfg.Password != ""
	if !requireAuth {
		if !hasByte(methods, 0x00) {
			_, _ = client.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	} else {
		if !hasByte(methods, 0x02) {
			s.authFail.Add(1)
			_, _ = client.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := client.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if !s.performUserPassAuth(client) {
			s.authFail.Add(1)
			return
		}
	}

	// 2. RFC 1928 Request: [VER(0x05), CMD, RSV(0x00), ATYP, DST.ADDR, DST.PORT]
	// Note: DetectWARP closes immediately after greeting, so EOF here is completely normal.
	var reqHdr [4]byte
	if _, err := io.ReadFull(client, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]
	if cmd != 0x01 { // Only CONNECT (0x01) supported
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch atyp {
	case 0x01: // IPv4
		var ip4 [4]byte
		if _, err := io.ReadFull(client, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03: // Domain name
		var dLen [1]byte
		if _, err := io.ReadFull(client, dLen[:]); err != nil {
			return
		}
		domain := make([]byte, int(dLen[0]))
		if _, err := io.ReadFull(client, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x04: // IPv6
		var ip6 [16]byte
		if _, err := io.ReadFull(client, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	// Clear handshake deadline before artificial latency and streaming tunnel.
	_ = client.SetDeadline(time.Time{})

	if s.cfg.Latency > 0 {
		if !sleepWithContext(s.ctx, s.cfg.Latency) {
			return
		}
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	upstream, err := dialer.DialContext(s.ctx, "tcp", targetAddr)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = upstream.Close() }()

	// Success reply: VER=0x05, REP=0x00, RSV=0x00, ATYP=0x01, BND.ADDR=127.0.0.1, BND.PORT=0
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}

	// Ensure server shutdown promptly closes active connections.
	stopDone := make(chan struct{})
	go func() {
		select {
		case <-s.ctx.Done():
			_ = client.Close()
			_ = upstream.Close()
		case <-stopDone:
		}
	}()
	defer close(stopDone)

	var relayWG sync.WaitGroup
	relayWG.Add(2)
	go func() {
		defer relayWG.Done()
		throttledCopy(s.ctx, upstream, client, s.cfg.RateLimitBytesPerSec, &s.relayed)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer relayWG.Done()
		throttledCopy(s.ctx, client, upstream, s.cfg.RateLimitBytesPerSec, &s.relayed)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	relayWG.Wait()
}

func (s *SOCKS5ProxyServer) performUserPassAuth(client net.Conn) bool {
	// RFC 1929: [VER(0x01), ULEN, UNAME, PLEN, PASSWD]
	var verAndULen [2]byte
	if _, err := io.ReadFull(client, verAndULen[:]); err != nil {
		return false
	}
	if verAndULen[0] != 0x01 {
		_, _ = client.Write([]byte{0x01, 0x01})
		return false
	}
	uLen := int(verAndULen[1])
	uBuf := make([]byte, uLen)
	if uLen > 0 {
		if _, err := io.ReadFull(client, uBuf); err != nil {
			return false
		}
	}
	var pLenBuf [1]byte
	if _, err := io.ReadFull(client, pLenBuf[:]); err != nil {
		return false
	}
	pLen := int(pLenBuf[0])
	pBuf := make([]byte, pLen)
	if pLen > 0 {
		if _, err := io.ReadFull(client, pBuf); err != nil {
			return false
		}
	}

	uOK := subtle.ConstantTimeCompare(uBuf, []byte(s.cfg.Username)) == 1
	pOK := subtle.ConstantTimeCompare(pBuf, []byte(s.cfg.Password)) == 1
	if !uOK || !pOK {
		_, _ = client.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := client.Write([]byte{0x01, 0x00})
	return err == nil
}

func hasByte(haystack []byte, needle byte) bool {
	for _, b := range haystack {
		if b == needle {
			return true
		}
	}
	return false
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func throttledCopy(ctx context.Context, dst io.Writer, src io.Reader, rateBytesPerSec int64, counter *atomic.Int64) int64 {
	chunkBytes := int64(32 * 1024)
	if rateBytesPerSec > 0 {
		// Smooth 20ms pacing window for accurate rate limiting in benchmarks and resume tests.
		chunkBytes = rateBytesPerSec / 50
		if chunkBytes < 1024 {
			chunkBytes = 1024
		}
		if chunkBytes > 64*1024 {
			chunkBytes = 64 * 1024
		}
	}

	buf := make([]byte, chunkBytes)
	var total int64
	start := time.Now()

	for {
		if ctx.Err() != nil {
			return total
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
				if counter != nil {
					counter.Add(int64(nw))
				}
			}
			if wErr != nil || nw != nr {
				return total
			}
			if rateBytesPerSec > 0 {
				expectedElapsed := time.Duration(float64(total) / float64(rateBytesPerSec) * float64(time.Second))
				actualElapsed := time.Since(start)
				if expectedElapsed > actualElapsed {
					if !sleepWithContext(ctx, expectedElapsed-actualElapsed) {
						return total
					}
				}
			}
		}
		if rErr != nil {
			return total
		}
	}
}
