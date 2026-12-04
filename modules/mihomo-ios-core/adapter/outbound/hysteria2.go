package outbound

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	tlsC "github.com/Dreamacro/clash/component/tls"
	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/log"
	hyCongestion "github.com/Dreamacro/clash/transport/hysteria/congestion"
	"github.com/Dreamacro/clash/transport/hysteria/pmtud_fix"
)

const (
	hy2StatusAuthOK          = 233
	hy2FrameTypeTCPRequest   = 0x401
	hy2MaxAddressLength      = 2048
	hy2MaxMessageLength      = 2048
	hy2MaxPaddingLength      = 4096
	hy2MaxDatagramFrameSize  = 1200
	hy2UDPHeaderFixedSize    = 8 // 4 (SessionID) + 2 (PacketID) + 1 (FragID) + 1 (FragCount)
	hy2UDPSessionChannelSize = 64

	hy2DefaultInitialStreamWindow = 2 * 1024 * 1024  // 2 MiB (iOS memory-friendly)
	hy2DefaultMaxStreamWindow     = 8 * 1024 * 1024  // 8 MiB
	hy2DefaultInitialConnWindow   = 4 * 1024 * 1024  // 4 MiB
	hy2DefaultMaxConnWindow       = 16 * 1024 * 1024 // 16 MiB
	hy2DefaultIdleTimeout         = 30 * time.Second
	hy2DefaultKeepAlive           = 10 * time.Second
)

var hy2RateRegexp = regexp.MustCompile(`(?i)^(\d+)\s*([kmgt]?)([b])ps$`)

type Hysteria2Option struct {
	BasicOption
	Name                string   `proxy:"name"`
	Server              string   `proxy:"server"`
	Port                int      `proxy:"port"`
	Ports               string   `proxy:"ports,omitempty"`
	Up                  string   `proxy:"up,omitempty"`
	Down                string   `proxy:"down,omitempty"`
	Password            string   `proxy:"password,omitempty"`
	Obfs                string   `proxy:"obfs,omitempty"`
	ObfsPassword        string   `proxy:"obfs-password,omitempty"`
	SNI                 string   `proxy:"sni,omitempty"`
	SkipCertVerify      bool     `proxy:"skip-cert-verify,omitempty"`
	Fingerprint         string   `proxy:"fingerprint,omitempty"`
	ALPN                []string `proxy:"alpn,omitempty"`
	CustomCA            string   `proxy:"ca,omitempty"`
	CustomCAString      string   `proxy:"ca-str,omitempty"`
	CWND                int      `proxy:"cwnd,omitempty"`
	UDP                 *bool    `proxy:"udp,omitempty"`
	ReceiveWindowConn   int      `proxy:"recv-window-conn,omitempty"`
	ReceiveWindow       int      `proxy:"recv-window,omitempty"`
	DisableMTUDiscovery bool     `proxy:"disable-mtu-discovery,omitempty"`
	FastOpen            bool     `proxy:"fast-open,omitempty"`
	IdleTimeout         int      `proxy:"idle-timeout,omitempty"`
}

type Hysteria2 struct {
	*Base

	addr       string
	password   string
	upBps      uint64
	downBps    uint64
	tlsConfig  *tls.Config
	quicConfig *quic.Config
	fastOpen   bool

	mu      sync.Mutex
	session *hy2Session
}

func NewHysteria2(option Hysteria2Option) (*Hysteria2, error) {
	if option.Server == "" || option.Port <= 0 {
		return nil, fmt.Errorf("hysteria2: invalid server or port")
	}
	if option.Obfs != "" {
		return nil, fmt.Errorf("hysteria2: obfs %q is not supported in mobile core", option.Obfs)
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	serverName := option.Server
	if option.SNI != "" {
		serverName = option.SNI
	}

	tlsConfig := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: option.SkipCertVerify,
		MinVersion:         tls.VersionTLS13,
	}

	var caBytes []byte
	var err error
	if option.CustomCA != "" {
		caBytes, err = os.ReadFile(option.CustomCA)
		if err != nil {
			return nil, fmt.Errorf("hysteria2 %s load ca error: %w", addr, err)
		}
	} else if option.CustomCAString != "" {
		caBytes = []byte(option.CustomCAString)
	}

	if len(caBytes) > 0 {
		block, _ := pem.Decode(caBytes)
		if block == nil {
			return nil, fmt.Errorf("hysteria2 %s: CA cert is not PEM", addr)
		}
		fpBytes := sha256.Sum256(block.Bytes)
		if option.Fingerprint == "" {
			option.Fingerprint = hex.EncodeToString(fpBytes[:])
		}
	}

	if option.Fingerprint != "" {
		tlsConfig, err = tlsC.GetSpecifiedFingerprintTLSConfig(tlsConfig, option.Fingerprint)
		if err != nil {
			return nil, err
		}
	} else {
		tlsConfig = tlsC.GetGlobalTLSConfig(tlsConfig)
	}

	if len(option.ALPN) > 0 {
		tlsConfig.NextProtos = option.ALPN
	} else {
		tlsConfig.NextProtos = []string{http3.NextProtoH3}
	}

	idleTimeout := hy2DefaultIdleTimeout
	if option.IdleTimeout > 0 {
		idleTimeout = time.Duration(option.IdleTimeout) * time.Second
	}

	initStreamWin := uint64(hy2DefaultInitialStreamWindow)
	maxStreamWin := uint64(hy2DefaultMaxStreamWindow)
	if option.ReceiveWindowConn > 0 {
		initStreamWin = uint64(option.ReceiveWindowConn)
		maxStreamWin = uint64(option.ReceiveWindowConn)
	}

	initConnWin := uint64(hy2DefaultInitialConnWindow)
	maxConnWin := uint64(hy2DefaultMaxConnWindow)
	if option.ReceiveWindow > 0 {
		initConnWin = uint64(option.ReceiveWindow)
		maxConnWin = uint64(option.ReceiveWindow)
	}

	quicConfig := &quic.Config{
		InitialStreamReceiveWindow:     initStreamWin,
		MaxStreamReceiveWindow:         maxStreamWin,
		InitialConnectionReceiveWindow: initConnWin,
		MaxConnectionReceiveWindow:     maxConnWin,
		MaxIdleTimeout:                 idleTimeout,
		KeepAlivePeriod:                hy2DefaultKeepAlive,
		DisablePathMTUDiscovery:        option.DisableMTUDiscovery || pmtud_fix.DisablePathMTUDiscovery,
		EnableDatagrams:                true,
	}

	upBps, err := hy2StringToBps(option.Up)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 %s: %w", addr, err)
	}
	downBps, err := hy2StringToBps(option.Down)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 %s: %w", addr, err)
	}

	udpEnabled := true
	if option.UDP != nil {
		udpEnabled = *option.UDP
	}

	return &Hysteria2{
		Base: &Base{
			name:   option.Name,
			addr:   addr,
			tp:     C.Hysteria2,
			udp:    udpEnabled,
			tfo:    option.FastOpen,
			iface:  option.Interface,
			rmark:  option.RoutingMark,
			prefer: C.NewDNSPrefer(option.IPVersion),
		},
		addr:       addr,
		password:   option.Password,
		upBps:      upBps,
		downBps:    downBps,
		tlsConfig:  tlsConfig,
		quicConfig: quicConfig,
		fastOpen:   option.FastOpen,
	}, nil
}

func hy2StringToBps(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if v, err := strconv.ParseUint(s, 10, 64); err == nil {
		// Bare number defaults to Mbps (consistent with mihomo)
		return v * 1000 * 1000 / 8, nil
	}
	m := hy2RateRegexp.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("invalid bandwidth string: %q", s)
	}
	v, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid bandwidth value: %q", s)
	}
	var mult uint64 = 1
	switch strings.ToLower(m[2]) {
	case "k":
		mult = 1000
	case "m":
		mult = 1000 * 1000
	case "g":
		mult = 1000 * 1000 * 1000
	case "t":
		mult = 1000 * 1000 * 1000 * 1000
	}
	total := v * mult
	if m[3] == "b" {
		total /= 8
	}
	return total, nil
}

func (h *Hysteria2) getOrDialSession(ctx context.Context, opts ...dialer.Option) (*hy2Session, error) {
	h.mu.Lock()
	if h.session != nil && !h.session.isClosed() {
		sess := h.session
		h.mu.Unlock()
		return sess, nil
	}
	h.mu.Unlock()

	sess, err := h.dialSession(ctx, opts...)
	if err != nil {
		return nil, err
	}

	h.mu.Lock()
	if h.session != nil && !h.session.isClosed() {
		// Another goroutine raced and established a live session; keep it and close ours.
		existing := h.session
		h.mu.Unlock()
		sess.close()
		return existing, nil
	}
	h.session = sess
	h.mu.Unlock()
	return sess, nil
}

func (h *Hysteria2) invalidateSession(sess *hy2Session) {
	h.mu.Lock()
	if h.session == sess {
		h.session = nil
	}
	h.mu.Unlock()
	sess.close()
}

func (h *Hysteria2) dialSession(ctx context.Context, opts ...dialer.Option) (*hy2Session, error) {
	remoteAddr, err := resolveUDPAddrWithPrefer(ctx, "udp", h.addr, h.prefer)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 resolve %s: %w", h.addr, err)
	}

	network := "udp"
	if addrPort, err := netip.ParseAddrPort(remoteAddr.String()); err == nil {
		network = dialer.ParseNetwork(network, addrPort.Addr())
	}

	pconn, err := dialer.ListenPacket(ctx, network, "", h.Base.DialOptions(opts...)...)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 listen udp: %w", err)
	}

	var (
		qConnMu sync.Mutex
		qConn   quic.EarlyConnection
	)

	tlsCfg := h.tlsConfig.Clone()
	quicCfg := h.quicConfig.Clone()

	rt := &http3.RoundTripper{
		TLSClientConfig: tlsCfg,
		QuicConfig:      quicCfg,
		EnableDatagrams: true,
		Dial: func(dialCtx context.Context, _ string, tCfg *tls.Config, qCfg *quic.Config) (quic.EarlyConnection, error) {
			c, err := quic.DialEarlyContext(dialCtx, pconn, remoteAddr, tlsCfg.ServerName, tCfg, qCfg)
			if err != nil {
				return nil, err
			}
			qConnMu.Lock()
			qConn = c
			qConnMu.Unlock()
			return c, nil
		},
	}

	req := &http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   "hysteria",
			Path:   "/auth",
		},
		Header: make(http.Header),
	}
	req.Header.Set("Hysteria-Auth", h.password)
	req.Header.Set("Hysteria-CC-RX", strconv.FormatUint(h.downBps, 10))
	req.Header.Set("Hysteria-Padding", hy2RandomPaddingString(64, 512))
	req = req.WithContext(ctx)

	resp, err := rt.RoundTrip(req)
	if err != nil {
		_ = rt.Close()
		_ = pconn.Close()
		return nil, fmt.Errorf("hysteria2 auth roundtrip: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	qConnMu.Lock()
	conn := qConn
	qConnMu.Unlock()

	if resp.StatusCode != hy2StatusAuthOK || conn == nil {
		_ = rt.Close()
		_ = pconn.Close()
		return nil, fmt.Errorf("hysteria2 auth failed: status %d", resp.StatusCode)
	}

	udpSupported := strings.EqualFold(resp.Header.Get("Hysteria-UDP"), "true")
	ccRxStr := strings.TrimSpace(resp.Header.Get("Hysteria-CC-RX"))
	if h.upBps > 0 && ccRxStr != "" && !strings.EqualFold(ccRxStr, "auto") {
		if serverRx, parseErr := strconv.ParseUint(ccRxStr, 10, 64); parseErr == nil && serverRx > 0 {
			tx := h.upBps
			if serverRx < tx {
				tx = serverRx
			}
			conn.SetCongestionControl(hyCongestion.NewBrutalSender(congestion.ByteCount(tx)))
		}
	}

	sess := newHy2Session(conn, pconn, udpSupported)
	if udpSupported {
		go sess.udpReceiveLoop()
	}
	log.Debugln("hysteria2 connected to %s (udp=%v, cc-rx=%s)", h.addr, udpSupported, ccRxStr)
	return sess, nil
}

func isHy2RemoteIPv6UnreachableError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "remote tcp dial error") &&
		strings.Contains(msg, "tcp6") &&
		(strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route to host"))
}

func (h *Hysteria2) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	sess, err := h.getOrDialSession(ctx, opts...)
	if err != nil {
		return nil, err
	}

	conn, err := sess.dialTCP(ctx, metadata.RemoteAddress(), h.fastOpen)
	if err != nil && sess.isClosed() {
		h.invalidateSession(sess)
		sess, err = h.getOrDialSession(ctx, opts...)
		if err != nil {
			return nil, err
		}
		conn, err = sess.dialTCP(ctx, metadata.RemoteAddress(), h.fastOpen)
	}
	if err != nil && metadata != nil && metadata.Host != "" && isHy2RemoteIPv6UnreachableError(err) {
		var fallbackIP netip.Addr
		if metadata.DstIP.IsValid() && metadata.DstIP.Is4() && !resolver.IsFakeIP(metadata.DstIP) {
			fallbackIP = metadata.DstIP
		} else if r := resolver.DefaultResolver; r != nil {
			// Only use Clash's configured resolver (never fall back to net.DefaultResolver)
			// so IPv4 retry remains strictly fail-closed against local/ISP DNS leaks.
			resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ip, resolveErr := resolver.ResolveIPv4WithResolver(resolveCtx, metadata.Host, r)
			cancel()
			if resolveErr == nil && ip.IsValid() && ip.Is4() {
				fallbackIP = ip
			}
		}
		if fallbackIP.IsValid() {
			retryConn, retryErr := sess.dialTCP(ctx, net.JoinHostPort(fallbackIP.String(), metadata.DstPort), h.fastOpen)
			if retryErr == nil {
				return NewConn(retryConn, h), nil
			}
			err = retryErr
		}
	}
	if err != nil {
		return nil, err
	}
	return NewConn(conn, h), nil
}

func (h *Hysteria2) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	sess, err := h.getOrDialSession(ctx, opts...)
	if err != nil {
		return nil, err
	}
	if !sess.udpSupported {
		return nil, errors.New("hysteria2: server does not support UDP")
	}
	pc, err := sess.newUDPPacketConn()
	if err != nil {
		if sess.isClosed() {
			h.invalidateSession(sess)
			sess, err = h.getOrDialSession(ctx, opts...)
			if err != nil {
				return nil, err
			}
			pc, err = sess.newUDPPacketConn()
		}
		if err != nil {
			return nil, err
		}
	}
	return newPacketConn(pc, h), nil
}

// hy2Session wraps an authenticated QUIC connection and multiplexes TCP streams and UDP sessions.
type hy2Session struct {
	conn         quic.Connection
	pconn        net.PacketConn
	udpSupported bool

	closed atomic.Bool

	udpMu       sync.RWMutex
	udpSessions map[uint32]*hy2UDPPacketConn
	nextUDPSID  atomic.Uint32
}

func newHy2Session(conn quic.Connection, pconn net.PacketConn, udpSupported bool) *hy2Session {
	return &hy2Session{
		conn:         conn,
		pconn:        pconn,
		udpSupported: udpSupported,
		udpSessions:  make(map[uint32]*hy2UDPPacketConn),
	}
}

func (s *hy2Session) isClosed() bool {
	return s.closed.Load() || s.conn.Context().Err() != nil
}

func (s *hy2Session) close() {
	if s.closed.Swap(true) {
		return
	}
	_ = s.conn.CloseWithError(0, "")
	_ = s.pconn.Close()

	s.udpMu.Lock()
	for id, pc := range s.udpSessions {
		pc.closeInternal()
		delete(s.udpSessions, id)
	}
	s.udpMu.Unlock()
}

func (s *hy2Session) dialTCP(ctx context.Context, addr string, fastOpen bool) (net.Conn, error) {
	stream, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}

	reqBytes := hy2EncodeTCPRequest(addr, hy2RandomPaddingBytes(64, 512))
	if _, err := stream.Write(reqBytes); err != nil {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return nil, err
	}

	c := &hy2TCPConn{
		stream:     stream,
		localAddr:  s.conn.LocalAddr(),
		remoteAddr: s.conn.RemoteAddr(),
		respRead:   false,
	}

	if !fastOpen {
		if err := c.readResponse(); err != nil {
			stream.CancelRead(0)
			stream.CancelWrite(0)
			return nil, err
		}
	}
	return c, nil
}

func (s *hy2Session) newUDPPacketConn() (*hy2UDPPacketConn, error) {
	if s.isClosed() {
		return nil, net.ErrClosed
	}
	sid := s.nextUDPSID.Add(1)
	if sid == 0 {
		sid = s.nextUDPSID.Add(1)
	}
	pc := &hy2UDPPacketConn{
		session:   s,
		sessionID: sid,
		recvCh:    make(chan hy2UDPMessage, hy2UDPSessionChannelSize),
		closeCh:   make(chan struct{}),
		defragger: newHy2Defragger(),
	}
	s.udpMu.Lock()
	if s.closed.Load() {
		s.udpMu.Unlock()
		return nil, net.ErrClosed
	}
	s.udpSessions[sid] = pc
	s.udpMu.Unlock()
	return pc, nil
}

func (s *hy2Session) removeUDPSession(sid uint32) {
	s.udpMu.Lock()
	delete(s.udpSessions, sid)
	s.udpMu.Unlock()
}

func (s *hy2Session) udpReceiveLoop() {
	defer s.close()
	for {
		raw, err := s.conn.ReceiveMessage()
		if err != nil {
			return
		}
		msg, err := hy2ParseUDPMessage(raw)
		if err != nil {
			continue
		}
		s.udpMu.RLock()
		pc := s.udpSessions[msg.SessionID]
		s.udpMu.RUnlock()
		if pc == nil {
			continue
		}
		pc.feed(msg)
	}
}

// hy2TCPConn wraps a QUIC stream as a net.Conn after Hysteria2 TCP framing.
type hy2TCPConn struct {
	stream     quic.Stream
	localAddr  net.Addr
	remoteAddr net.Addr

	respMu   sync.Mutex
	respRead bool
	reader   *bufio.Reader
}

func (c *hy2TCPConn) readResponse() error {
	c.respMu.Lock()
	defer c.respMu.Unlock()
	if c.respRead {
		return nil
	}
	br := bufio.NewReader(c.stream)
	if err := hy2ReadTCPResponse(br); err != nil {
		return err
	}
	c.reader = br
	c.respRead = true
	return nil
}

func (c *hy2TCPConn) Read(b []byte) (int, error) {
	if !c.respRead {
		if err := c.readResponse(); err != nil {
			return 0, err
		}
	}
	if c.reader != nil && c.reader.Buffered() > 0 {
		return c.reader.Read(b)
	}
	return c.stream.Read(b)
}

func (c *hy2TCPConn) Write(b []byte) (int, error) {
	return c.stream.Write(b)
}

func (c *hy2TCPConn) Close() error {
	c.stream.CancelRead(0)
	return c.stream.Close()
}

func (c *hy2TCPConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *hy2TCPConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *hy2TCPConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *hy2TCPConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *hy2TCPConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// hy2EncodeTCPRequest builds a Hysteria2 TCP request wire frame.
func hy2EncodeTCPRequest(addr string, padding []byte) []byte {
	addrBytes := []byte(addr)
	buf := make([]byte, 0, 8+len(addrBytes)+len(padding))
	buf = quicvarint.Append(buf, hy2FrameTypeTCPRequest)
	buf = quicvarint.Append(buf, uint64(len(addrBytes)))
	buf = append(buf, addrBytes...)
	buf = quicvarint.Append(buf, uint64(len(padding)))
	buf = append(buf, padding...)
	return buf
}

// hy2ReadTCPResponse reads and validates a Hysteria2 TCP response wire frame.
func hy2ReadTCPResponse(r *bufio.Reader) error {
	status, err := r.ReadByte()
	if err != nil {
		return err
	}
	msgLen, err := quicvarint.Read(r)
	if err != nil {
		return err
	}
	if msgLen > hy2MaxMessageLength {
		return fmt.Errorf("hysteria2: tcp response message too long: %d", msgLen)
	}
	var msg string
	if msgLen > 0 {
		msgBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(r, msgBuf); err != nil {
			return err
		}
		msg = string(msgBuf)
	}
	padLen, err := quicvarint.Read(r)
	if err != nil {
		return err
	}
	if padLen > hy2MaxPaddingLength {
		return fmt.Errorf("hysteria2: tcp response padding too long: %d", padLen)
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
			return err
		}
	}
	if status != 0 {
		if msg == "" {
			msg = fmt.Sprintf("status %d", status)
		}
		return fmt.Errorf("hysteria2: remote tcp dial error: %s", msg)
	}
	return nil
}

// hy2UDPMessage represents a single Hysteria2 QUIC datagram.
type hy2UDPMessage struct {
	SessionID uint32
	PacketID  uint16
	FragID    uint8
	FragCount uint8
	Addr      string
	Data      []byte
}

func hy2SerializeUDPMessage(m hy2UDPMessage) []byte {
	addrBytes := []byte(m.Addr)
	header := make([]byte, hy2UDPHeaderFixedSize, hy2UDPHeaderFixedSize+8+len(addrBytes)+len(m.Data))
	binary.BigEndian.PutUint32(header[0:4], m.SessionID)
	binary.BigEndian.PutUint16(header[4:6], m.PacketID)
	header[6] = m.FragID
	header[7] = m.FragCount
	header = quicvarint.Append(header, uint64(len(addrBytes)))
	header = append(header, addrBytes...)
	header = append(header, m.Data...)
	return header
}

func hy2ParseUDPMessage(raw []byte) (hy2UDPMessage, error) {
	if len(raw) < hy2UDPHeaderFixedSize+1 {
		return hy2UDPMessage{}, errors.New("hysteria2: udp message too short")
	}
	m := hy2UDPMessage{
		SessionID: binary.BigEndian.Uint32(raw[0:4]),
		PacketID:  binary.BigEndian.Uint16(raw[4:6]),
		FragID:    raw[6],
		FragCount: raw[7],
	}
	br := &sliceByteReader{b: raw[hy2UDPHeaderFixedSize:]}
	addrLen, err := quicvarint.Read(br)
	if err != nil {
		return hy2UDPMessage{}, err
	}
	if addrLen > hy2MaxAddressLength || int(addrLen) > len(br.b) {
		return hy2UDPMessage{}, errors.New("hysteria2: invalid udp address length")
	}
	m.Addr = string(br.b[:addrLen])
	payload := br.b[addrLen:]
	m.Data = make([]byte, len(payload))
	copy(m.Data, payload)
	return m, nil
}

func hy2FragmentUDPMessage(m hy2UDPMessage, maxSize int) []hy2UDPMessage {
	full := hy2SerializeUDPMessage(m)
	if len(full) <= maxSize {
		m.PacketID = 0
		m.FragID = 0
		m.FragCount = 1
		return []hy2UDPMessage{m}
	}
	headerOverhead := len(full) - len(m.Data)
	maxPayload := maxSize - headerOverhead
	if maxPayload <= 0 {
		return nil
	}
	total := (len(m.Data) + maxPayload - 1) / maxPayload
	if total > 255 {
		return nil
	}
	frags := make([]hy2UDPMessage, 0, total)
	for i := 0; i < total; i++ {
		start := i * maxPayload
		end := start + maxPayload
		if end > len(m.Data) {
			end = len(m.Data)
		}
		frags = append(frags, hy2UDPMessage{
			SessionID: m.SessionID,
			PacketID:  m.PacketID,
			FragID:    uint8(i),
			FragCount: uint8(total),
			Addr:      m.Addr,
			Data:      m.Data[start:end],
		})
	}
	return frags
}

type hy2Defragger struct {
	mu    sync.Mutex
	pktID uint16
	frags [][]byte
	count uint8
	size  int
}

func newHy2Defragger() *hy2Defragger {
	return &hy2Defragger{}
}

func (d *hy2Defragger) feed(m hy2UDPMessage) (hy2UDPMessage, bool) {
	if m.FragCount <= 1 {
		return m, true
	}
	if m.FragID >= m.FragCount {
		return hy2UDPMessage{}, false
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if m.PacketID != d.pktID || len(d.frags) != int(m.FragCount) {
		d.pktID = m.PacketID
		d.frags = make([][]byte, m.FragCount)
		d.count = 1
		d.size = len(m.Data)
		d.frags[m.FragID] = m.Data
		return hy2UDPMessage{}, false
	}

	if d.frags[m.FragID] == nil {
		d.frags[m.FragID] = m.Data
		d.count++
		d.size += len(m.Data)
	}
	if d.count == m.FragCount {
		assembled := make([]byte, 0, d.size)
		for _, f := range d.frags {
			assembled = append(assembled, f...)
		}
		d.frags = nil
		d.count = 0
		d.size = 0
		m.Data = assembled
		m.FragID = 0
		m.FragCount = 1
		return m, true
	}
	return hy2UDPMessage{}, false
}

// hy2UDPPacketConn implements net.PacketConn over a Hysteria2 UDP session.
type hy2UDPPacketConn struct {
	session   *hy2Session
	sessionID uint32
	recvCh    chan hy2UDPMessage
	closeCh   chan struct{}
	closeOnce sync.Once
	defragger *hy2Defragger

	nextPktID atomic.Uint32

	deadlineMu   sync.Mutex
	readDeadline time.Time
}

func (c *hy2UDPPacketConn) feed(m hy2UDPMessage) {
	assembled, ok := c.defragger.feed(m)
	if !ok {
		return
	}
	select {
	case c.recvCh <- assembled:
	case <-c.closeCh:
	default:
		// Drop oldest/newest if consumer is slower than UDP arrival rate
	}
}

func (c *hy2UDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timer *time.Timer
	var deadlineCh <-chan time.Time

	c.deadlineMu.Lock()
	dl := c.readDeadline
	c.deadlineMu.Unlock()

	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		deadlineCh = timer.C
	}

	select {
	case msg := <-c.recvCh:
		n := copy(p, msg.Data)
		addr := M.ParseSocksaddr(msg.Addr).UDPAddr()
		return n, addr, nil
	case <-deadlineCh:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closeCh:
		return 0, nil, net.ErrClosed
	}
}

func (c *hy2UDPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.session.isClosed() {
		return 0, net.ErrClosed
	}
	pktID := uint16(c.nextPktID.Add(1))
	if pktID == 0 {
		pktID = uint16(c.nextPktID.Add(1))
	}
	msg := hy2UDPMessage{
		SessionID: c.sessionID,
		PacketID:  pktID,
		FragID:    0,
		FragCount: 1,
		Addr:      M.SocksaddrFromNet(addr).String(),
		Data:      p,
	}
	frags := hy2FragmentUDPMessage(msg, hy2MaxDatagramFrameSize)
	if len(frags) == 0 {
		return 0, errors.New("hysteria2: udp packet too large to fragment")
	}
	for _, f := range frags {
		if err := c.session.conn.SendMessage(hy2SerializeUDPMessage(f)); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *hy2UDPPacketConn) closeInternal() {
	c.closeOnce.Do(func() {
		close(c.closeCh)
	})
}

func (c *hy2UDPPacketConn) Close() error {
	c.closeInternal()
	c.session.removeUDPSession(c.sessionID)
	return nil
}

func (c *hy2UDPPacketConn) LocalAddr() net.Addr {
	return c.session.conn.LocalAddr()
}

func (c *hy2UDPPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *hy2UDPPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func (c *hy2UDPPacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// sliceByteReader implements io.ByteReader for quicvarint.Read without heap allocation.
type sliceByteReader struct {
	b []byte
}

func (s *sliceByteReader) ReadByte() (byte, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	v := s.b[0]
	s.b = s.b[1:]
	return v, nil
}

func hy2RandomPaddingBytes(minLen, maxLen int) []byte {
	n := minLen
	if maxLen > minLen {
		if diff, err := rand.Int(rand.Reader, big.NewInt(int64(maxLen-minLen+1))); err == nil {
			n += int(diff.Int64())
		}
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func hy2RandomPaddingString(minLen, maxLen int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	raw := hy2RandomPaddingBytes(minLen, maxLen)
	for i := range raw {
		raw[i] = chars[int(raw[i])%len(chars)]
	}
	return string(raw)
}
