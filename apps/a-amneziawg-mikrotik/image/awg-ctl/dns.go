package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	dnsMaxUDPWorkers  = 128
	dnsMaxTCPWorkers  = 64
	dnsQueryBudget    = 4 * time.Second
	dnsUpstreamBudget = 3 * time.Second
	dnsAttemptBudget  = 1400 * time.Millisecond
)

type DNSForwarder struct {
	listenAddr   string
	fallback     []string
	mu           sync.RWMutex
	upstreams    []string
	proxyUps     []string
	directUps    []string
	policy       *PolicyEngine
	settings     *SettingsStore
	ros          *ROSClient
	logger       *RingLogger
	udpSem       chan struct{}
	tcpSem       chan struct{}
	lastErrorLog map[string]time.Time
}

func isDoHUpstream(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")
}

func normalizeDoHURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.TrimSpace(raw)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/dns-query"
	}
	return u.String()
}

func parseUpstreamList(raw string) []string {
	var list []string
	for _, s := range strings.Split(raw, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if isDoHUpstream(s) {
			list = append(list, normalizeDoHURL(s))
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		list = append(list, s)
	}
	return list
}

func NewDNSForwarder(listenAddr string, fallbackRaw string, logger *RingLogger) *DNSForwarder {
	fb := parseUpstreamList(fallbackRaw)
	if len(fb) == 0 {
		fb = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return &DNSForwarder{
		listenAddr: listenAddr,
		fallback:   fb,
		upstreams:  append([]string(nil), fb...),
		directUps:  []string{"77.88.8.8:53", "1.1.1.1:53"},
		logger:     logger,
		udpSem:     make(chan struct{}, dnsMaxUDPWorkers),
		tcpSem:     make(chan struct{}, dnsMaxTCPWorkers),
	}
}

func (d *DNSForwarder) SetPolicy(policy *PolicyEngine, settings *SettingsStore) {
	d.mu.Lock()
	d.policy = policy
	d.settings = settings
	d.mu.Unlock()
}

func (d *DNSForwarder) SetROS(ros *ROSClient) {
	d.mu.Lock()
	d.ros = ros
	d.mu.Unlock()
}

func (d *DNSForwarder) ConfigureFromSettings(s AppSettings) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := parseUpstreamList(s.ProxyDNS); len(p) > 0 {
		d.proxyUps = p
	} else {
		d.proxyUps = nil
	}
	if dir := parseUpstreamList(s.DirectDNS); len(dir) > 0 {
		d.directUps = dir
	}
}

func (d *DNSForwarder) SetUpstreams(list []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(list) > 0 {
		d.upstreams = append([]string(nil), list...)
	} else {
		d.upstreams = append([]string(nil), d.fallback...)
	}
}

func (d *DNSForwarder) Upstreams() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.upstreams) > 0 {
		out := make([]string, len(d.upstreams))
		copy(out, d.upstreams)
		return out
	}
	out := make([]string, len(d.fallback))
	copy(out, d.fallback)
	return out
}

func (d *DNSForwarder) getProxyUpstreams() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.proxyUps) > 0 {
		return append([]string(nil), d.proxyUps...)
	}
	if len(d.upstreams) > 0 {
		return append([]string(nil), d.upstreams...)
	}
	return append([]string(nil), d.fallback...)
}

func (d *DNSForwarder) getDirectUpstreams() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.directUps) > 0 {
		return append([]string(nil), d.directUps...)
	}
	return append([]string(nil), d.fallback...)
}

func (d *DNSForwarder) Start() error {
	pc, err := net.ListenPacket("udp", d.listenAddr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", d.listenAddr)
	if err != nil {
		_ = pc.Close()
		return err
	}
	d.logger.Logf("DNS forwarder listening on %s (udp+tcp)", d.listenAddr)

	go d.serveUDP(pc)
	go d.serveTCP(ln)
	return nil
}

func (d *DNSForwarder) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if d.udpSem == nil {
			go func() {
				resp, err := d.handleDNSQuery(pkt, "udp")
				if err != nil || len(resp) == 0 {
					return
				}
				_, _ = pc.WriteTo(resp, addr)
			}()
			continue
		}
		select {
		case d.udpSem <- struct{}{}:
			go func() {
				defer func() { <-d.udpSem }()
				resp, err := d.handleDNSQuery(pkt, "udp")
				if err != nil || len(resp) == 0 {
					return
				}
				_, _ = pc.WriteTo(resp, addr)
			}()
		default:
			// Drop under flood instead of spawning unbounded goroutines
		}
	}
}

func (d *DNSForwarder) serveTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if d.tcpSem == nil {
			go d.handleTCP(conn)
			continue
		}
		select {
		case d.tcpSem <- struct{}{}:
			go func() {
				defer func() { <-d.tcpSem }()
				d.handleTCP(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (d *DNSForwarder) handleTCP(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(client, lenBuf[:]); err != nil {
		return
	}
	qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qLen <= 0 || qLen > 65535 {
		return
	}
	query := make([]byte, qLen)
	if _, err := io.ReadFull(client, query); err != nil {
		return
	}
	resp, err := d.handleDNSQuery(query, "tcp")
	if err != nil || len(resp) == 0 {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = client.Write(lenBuf[:])
	_, _ = client.Write(resp)
}

func (d *DNSForwarder) handleDNSQuery(query []byte, proto string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsQueryBudget)
	defer cancel()

	d.mu.RLock()
	policy := d.policy
	settings := d.settings
	ros := d.ros
	d.mu.RUnlock()

	qname, qtype, qEnd, ok := parseDNSQuestion(query)
	ups := d.Upstreams()
	action := PolicyAction("")
	matchedBy := ""
	targetTun := ""
	fwmark := 0

	if ok && policy != nil && qname != "" {
		action, matchedBy, targetTun = policy.MatchDomainTarget(qname)
		policy.NoteDNSStats(action)

		switch action {
		case ActionDrop:
			return buildDNSReplyError(query, qEnd, 3), nil // NXDOMAIN
		case ActionDirect:
			ups = d.getDirectUpstreams()
			fwmark = 0
		case ActionProxy:
			if qtype == 28 && !proxyAAAAAvailable(policy, ros, matchedBy) {
				return buildDNSReplyError(query, qEnd, 0), nil // NODATA: this path cannot enforce IPv6 PROXY
			}
			ups = d.getProxyUpstreams()
			bindTun := true
			killSwitch := false
			if settings != nil {
				st := settings.Get()
				bindTun = st.DNSBindTunnel
				killSwitch = st.KillSwitch
			}
			tun := policy.activeTunnelIface()
			if targetTun != "" && policy.activeIfaceSet()[targetTun] {
				tun = targetTun
			}
			if tun != "" && bindTun {
				fwmark = ProxyDNSFwmark
				if targetTun != "" && policy.mgr != nil {
					if m := policy.mgr.ProbeMarkForInterface(tun); m != 0 {
						fwmark = m
					}
				}
			} else if tun == "" && (bindTun || killSwitch) {
				return buildDNSReplyError(query, qEnd, 2), nil
			}
		}
	}

	upCtx, stopUpstream := context.WithTimeout(ctx, dnsUpstreamBudget)
	defer stopUpstream()
	resp, err := exchangeUpstreamContext(upCtx, query, ups, fwmark, proto)
	if err != nil {
		d.logQueryFailure("upstream exchange")
		if ok {
			return buildDNSReplyError(query, qEnd, 2), nil
		}
		return nil, err
	}

	if policy != nil && qname != "" && (qtype == 1 || qtype == 28) && (action == ActionDirect || action == ActionProxy) {
		observations, alias, aliasExpiry := dnsAddressChain(parseDNSRouteRecords(resp, time.Now()), qname, qtype)
		if alias != "" && matchedBy != "default" {
			observations = resolveDNSAddressChain(upCtx, alias, qtype, ups, fwmark)
			for i := range observations {
				observations[i].ExpiresAt = earlierDNSExpiry(aliasExpiry, observations[i].ExpiresAt)
			}
		}
		if len(observations) > 0 {
			policy.recordRecentDNSObservations(qname, observations)
			if err := policy.recordDNSRoutes(ctx, qname, action, matchedBy, targetTun, observations); err != nil {
				d.logQueryFailure("container policy apply")
				return buildDNSReplyError(query, qEnd, 2), nil
			}
			if ros != nil && action == ActionProxy && matchedBy != "default" {
				if err := ros.pushDNSObservations(ctx, qname, observations); err != nil {
					d.logQueryFailure("RouterOS policy apply")
					return buildDNSReplyError(query, qEnd, 2), nil
				}
			}
		}
	}
	return resp, nil
}

func proxyAAAAAvailable(policy *PolicyEngine, ros *ROSClient, matchedBy string) bool {
	if policy.ipv6PolicyFn == nil || !policy.ipv6PolicyFn() {
		return false
	}
	if matchedBy == "default" {
		return true
	}
	if ros == nil {
		if policy.settings == nil {
			return true
		}
		mode := policy.settings.Get().ROSMode
		return mode != ROSModeAddressList && mode != ROSModeBGP
	}
	ros.mu.Lock()
	defer ros.mu.Unlock()
	return ros.rosMode != ROSModeAddressList && ros.rosMode != ROSModeBGP
}

func (d *DNSForwarder) logQueryFailure(stage string) {
	if d.logger == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if time.Since(d.lastErrorLog[stage]) >= 5*time.Second {
		if d.lastErrorLog == nil {
			d.lastErrorLog = make(map[string]time.Time)
		}
		d.lastErrorLog[stage] = time.Now()
		d.logger.Logf("WARN DNS %s failed", stage)
	}
}

func exchangeUpstream(query []byte, ups []string, fwmark int, proto string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsUpstreamBudget)
	defer cancel()
	return exchangeUpstreamContext(ctx, query, ups, fwmark, proto)
}

func exchangeUpstreamContext(ctx context.Context, query []byte, ups []string, fwmark int, proto string) ([]byte, error) {
	var lastErr error
	for _, up := range ups {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithTimeout(ctx, dnsAttemptBudget)
		var resp []byte
		var err error
		if isDoHUpstream(up) {
			resp, err = exchangeSingleDoH(attempt, query, up, ups, fwmark)
		} else if proto == "tcp" {
			resp, err = exchangeSingleTCP(attempt, query, up, fwmark)
		} else {
			resp, err = exchangeSingleUDP(attempt, query, up, fwmark)
		}
		cancel()
		if err == nil {
			err = validateDNSResponse(query, resp)
			if err == nil {
				return resp, nil
			}
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DNS upstreams succeeded")
	}
	return nil, lastErr
}

func validateDNSResponse(query, response []byte) error {
	if len(query) < 12 || len(response) < 12 || response[2]&0x80 == 0 || !bytes.Equal(query[:2], response[:2]) {
		return fmt.Errorf("upstream returned an invalid DNS response")
	}
	qname, qtype, qEnd, queryOK := parseDNSQuestion(query)
	name, rrType, respEnd, responseOK := parseDNSQuestion(response)
	if !queryOK || !responseOK || qname != name || qtype != rrType || !bytes.Equal(query[qEnd-2:qEnd], response[respEnd-2:respEnd]) {
		return fmt.Errorf("upstream returned a different DNS question")
	}
	if code := response[3] & 15; code != 0 && code != 3 {
		return fmt.Errorf("upstream returned DNS response code %d", code)
	}
	return nil
}

func dialDNS(ctx context.Context, network, up string, fwmark int) (net.Conn, error) {
	if fwmark != 0 {
		host, _, err := net.SplitHostPort(up)
		if err != nil || net.ParseIP(host) == nil {
			return nil, fmt.Errorf("marked DNS upstream requires a numeric IP address")
		}
	}
	dialer := sockMarkDialer(fwmark)
	return dialer.DialContext(ctx, network, up)
}

func exchangeSingleUDP(ctx context.Context, query []byte, up string, fwmark int) ([]byte, error) {
	conn, err := dialDNS(ctx, "udp", up, fwmark)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return resp[:n], nil
}

func exchangeSingleTCP(ctx context.Context, query []byte, up string, fwmark int) ([]byte, error) {
	conn, err := dialDNS(ctx, "tcp", up, fwmark)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rLen <= 0 || rLen > 65535 {
		return nil, fmt.Errorf("invalid TCP DNS frame length %d", rLen)
	}
	resp := make([]byte, rLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

type dohCacheItem struct {
	ip  string
	exp time.Time
}

type dohClientKey struct {
	mark      int
	upstreams string
}

type dohBootstrapKey struct {
	dohClientKey
	host string
}

var (
	dohClientMu sync.Mutex
	dohClients  = map[dohClientKey]*http.Client{}
	dohBootMu   sync.Mutex
	dohBootIPs  = map[dohBootstrapKey]dohCacheItem{}
	// Overridable TLS root/skip verify only for self-signed unit test servers
	dohTestTLSConfig *tls.Config
)

func getDoHClient(bootstrapUps []string, fwmark int) *http.Client {
	key := dohClientKey{mark: fwmark, upstreams: strings.Join(bootstrapUps, ",")}
	dohClientMu.Lock()
	defer dohClientMu.Unlock()
	if cli, ok := dohClients[key]; ok {
		return cli
	}
	baseDialer := sockBindDialer("", fwmark, 4*time.Second)
	var tlsCfg *tls.Config
	if dohTestTLSConfig != nil {
		tlsCfg = dohTestTLSConfig.Clone()
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        16,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 4 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err == nil && net.ParseIP(host) == nil {
				if resolved := bootstrapResolveDoHHost(ctx, host, bootstrapUps, key); resolved != "" {
					addr = net.JoinHostPort(resolved, port)
				} else if fwmark != 0 {
					return nil, fmt.Errorf("marked DoH bootstrap failed")
				}
			}
			return baseDialer.DialContext(ctx, network, addr)
		},
	}
	cli := &http.Client{Transport: tr, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if len(dohClients) >= 32 {
		for _, old := range dohClients {
			old.CloseIdleConnections()
		}
		clear(dohClients)
	}
	dohClients[key] = cli
	return cli
}

func bootstrapResolveDoHHost(ctx context.Context, host string, ups []string, clientKey dohClientKey) string {
	key := dohBootstrapKey{dohClientKey: clientKey, host: normalizeDomain(host)}
	now := time.Now()
	dohBootMu.Lock()
	if it, ok := dohBootIPs[key]; ok && now.Before(it.exp) {
		dohBootMu.Unlock()
		return it.ip
	}
	dohBootMu.Unlock()

	var boot []string
	for _, u := range ups {
		if h, _, err := net.SplitHostPort(u); err == nil && net.ParseIP(h) != nil {
			boot = append(boot, u)
		}
	}
	boot = append(boot, "1.1.1.1:53", "8.8.8.8:53", "77.88.8.8:53")
	for _, b := range boot {
		if ctx.Err() != nil {
			return ""
		}
		bootCtx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
		observations := resolveDNSAddressChain(bootCtx, host, 1, []string{b}, clientKey.mark)
		cancel()
		if len(observations) > 0 {
			item := observations[0]
			ip := item.Addr.String()
			dohBootMu.Lock()
			if len(dohBootIPs) >= 256 {
				clear(dohBootIPs)
			}
			dohBootIPs[key] = dohCacheItem{ip: ip, exp: item.ExpiresAt}
			dohBootMu.Unlock()
			return ip
		}
	}
	return ""
}

func buildBootstrapAQuery(host string) []byte {
	return buildDNSQuery(host, 1)
}

func buildDNSQuery(host string, qtype uint16) []byte {
	host = strings.Trim(strings.ToLower(host), ". ")
	if host == "" {
		return nil
	}
	var buf bytes.Buffer
	var id [2]byte
	_, _ = rand.Read(id[:])
	buf.Write(id[:])
	buf.Write([]byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, lbl := range strings.Split(host, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil
		}
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0)
	buf.Write([]byte{byte(qtype >> 8), byte(qtype), 0x00, 0x01})
	return buf.Bytes()
}

func exchangeSingleDoH(ctx context.Context, query []byte, endpoint string, allUps []string, fwmark int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	cli := getDoHClient(allUps, fwmark)
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH upstream returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 || len(body) > 65535 {
		return nil, fmt.Errorf("DoH upstream returned an invalid message size")
	}
	return body, nil
}

// --- Zero-dependency RFC1035 helpers ---

func parseDNSQuestion(pkt []byte) (qname string, qtype uint16, qEnd int, ok bool) {
	if len(pkt) < 12 {
		return "", 0, 0, false
	}
	qd := binary.BigEndian.Uint16(pkt[4:6])
	if qd == 0 {
		return "", 0, 0, false
	}
	off := 12
	var labels []string
	steps := 0
	for off < len(pkt) && steps < 128 {
		steps++
		l := int(pkt[off])
		if l == 0 {
			off++
			if off+4 > len(pkt) {
				return "", 0, 0, false
			}
			qt := binary.BigEndian.Uint16(pkt[off : off+2])
			return strings.ToLower(strings.Join(labels, ".")), qt, off + 4, true
		}
		if l&0xC0 != 0 {
			// Unusual pointer in question; bail cleanly
			return "", 0, 0, false
		}
		if l > 63 || off+1+l > len(pkt) {
			return "", 0, 0, false
		}
		labels = append(labels, string(pkt[off+1:off+1+l]))
		off += 1 + l
	}
	return "", 0, 0, false
}

func buildDNSReplyError(query []byte, qEnd int, rcode byte) []byte {
	if len(query) < 12 || qEnd < 12 || qEnd > len(query) {
		return nil
	}
	resp := make([]byte, qEnd)
	copy(resp, query[:qEnd])
	// Preserve ID (bytes 0..1)
	// Flags: QR=1, preserve Opcode(bits 3..6) and RD(bit 0) -> byte 2 = 0x80 | (query[2] & 0x79)
	resp[2] = 0x80 | (query[2] & 0x79)
	// RA=1, Z=0, RCODE=rcode -> byte 3 = 0x80 | (rcode & 0x0f)
	resp[3] = 0x80 | (rcode & 0x0f)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT = 1
	binary.BigEndian.PutUint16(resp[6:8], 0) // ANCOUNT = 0
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func readDNSName(pkt []byte, off int) (string, int, bool) {
	var labels []string
	endOff := -1
	visited := make(map[int]bool)
	steps := 0
	for off < len(pkt) && steps < 128 {
		steps++
		if visited[off] {
			return "", 0, false
		}
		visited[off] = true
		l := int(pkt[off])
		if l == 0 {
			if endOff < 0 {
				endOff = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), endOff, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(pkt) {
				return "", 0, false
			}
			if endOff < 0 {
				endOff = off + 2
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return "", 0, false
			}
			off = ptr
			continue
		}
		if l&0xC0 != 0 || l > 63 || off+1+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off+1:off+1+l]))
		off += 1 + l
	}
	return "", 0, false
}

type DNSAddress struct {
	Addr      netip.Addr
	ExpiresAt time.Time
}

type dnsRouteRecord struct {
	address   netip.Addr
	alias     string
	expiresAt time.Time
}

func parseDNSRouteRecords(resp []byte, now time.Time) map[string][]dnsRouteRecord {
	if len(resp) < 12 || resp[2]&0x82 != 0x80 || resp[3]&15 != 0 {
		return nil
	}
	_, _, off, ok := parseDNSQuestion(resp)
	if !ok || binary.BigEndian.Uint16(resp[4:6]) != 1 {
		return nil
	}
	records := make(map[string][]dnsRouteRecord)
	for i, count := 0, int(binary.BigEndian.Uint16(resp[6:8])); i < count; i++ {
		owner, next, ok := readDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			return nil
		}
		rrType := binary.BigEndian.Uint16(resp[next : next+2])
		rrClass := binary.BigEndian.Uint16(resp[next+2 : next+4])
		ttl := time.Duration(binary.BigEndian.Uint32(resp[next+4:next+8])) * time.Second
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		start := next + 10
		off = start + rdLen
		if off > len(resp) {
			return nil
		}
		if rrClass != 1 {
			continue
		}
		// TTL zero can accompany the response for a fresh connection, but isn't cacheable.
		record := dnsRouteRecord{expiresAt: now.Add(max(time.Second, ttl))}
		switch {
		case rrType == 1 && rdLen == 4, rrType == 28 && rdLen == 16:
			record.address, _ = netip.AddrFromSlice(resp[start:off])
		case rrType == 5:
			if alias, aliasEnd, aliasOK := readDNSName(resp, start); aliasOK && aliasEnd == off {
				record.alias = alias
			}
		}
		if record.address.IsValid() || record.alias != "" {
			records[owner] = append(records[owner], record)
		}
	}
	return records
}

func dnsAddressChain(records map[string][]dnsRouteRecord, host string, qtype uint16) ([]DNSAddress, string, time.Time) {
	expiry := time.Time{}
	visited := make(map[string]bool)
	for len(visited) < 12 && host != "" && !visited[host] {
		visited[host] = true
		var out []DNSAddress
		var alias string
		var aliasExpiry time.Time
		for _, rr := range records[host] {
			if rr.alias != "" {
				if alias != "" && alias != rr.alias {
					return nil, "", time.Time{}
				}
				alias = rr.alias
				aliasExpiry = earlierDNSExpiry(aliasExpiry, rr.expiresAt)
				continue
			}
			a := rr.address
			if (qtype == 1 && a.Is4()) || (qtype == 28 && a.Is6() && !a.Is4In6()) {
				out = append(out, DNSAddress{Addr: a, ExpiresAt: earlierDNSExpiry(expiry, rr.expiresAt)})
			}
		}
		if len(out) > 0 {
			return out, "", time.Time{}
		}
		if alias == "" {
			if len(visited) > 1 {
				return nil, host, expiry
			}
			break
		}
		expiry = earlierDNSExpiry(expiry, aliasExpiry)
		host = alias
	}
	return nil, "", time.Time{}
}

func earlierDNSExpiry(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func dnsAnswerAddresses(resp []byte, host string, qtype uint16, now time.Time) []DNSAddress {
	observations, _, _ := dnsAddressChain(parseDNSRouteRecords(resp, now), host, qtype)
	return observations
}

func extractDNSAnswerIPv4s(resp []byte) []netip.Addr {
	host, _, _, _ := parseDNSQuestion(resp)
	var ips []netip.Addr
	for _, observation := range dnsAnswerAddresses(resp, host, 1, time.Now()) {
		ips = append(ips, observation.Addr)
	}
	return ips
}

func resolveDNSAddressChain(ctx context.Context, domain string, rrType uint16, upstreams []string, mark int) []DNSAddress {
	host := normalizeDomain(domain)
	expiry := time.Time{}
	seen := make(map[string]bool)
	for len(seen) < 6 && host != "" && !seen[host] && ctx.Err() == nil {
		seen[host] = true
		q := buildDNSQuery(host, rrType)
		if len(q) == 0 {
			return nil
		}
		resp, err := exchangeUpstreamContext(ctx, q, upstreams, mark, "udp")
		if err != nil {
			return nil
		}
		if resp[2]&0x02 != 0 {
			resp, err = exchangeUpstreamContext(ctx, q, upstreams, mark, "tcp")
			if err != nil {
				return nil
			}
		}
		addresses, alias, aliasExpiry := dnsAddressChain(parseDNSRouteRecords(resp, time.Now()), host, rrType)
		if len(addresses) > 0 {
			for i := range addresses {
				addresses[i].ExpiresAt = earlierDNSExpiry(expiry, addresses[i].ExpiresAt)
			}
			return addresses
		}
		expiry = earlierDNSExpiry(expiry, aliasExpiry)
		host = alias
	}
	return nil
}

func (d *DNSForwarder) resolveSeedDNS(ctx context.Context, domain string) []DNSAddress {
	d.mu.RLock()
	policy := d.policy
	d.mu.RUnlock()
	host := normalizeDomain(domain)
	if !strings.Contains(host, ".") || net.ParseIP(host) != nil || policy == nil || policy.activeTunnelIface() == "" {
		return nil
	}
	upstreams := d.getProxyUpstreams()
	results := make(chan []DNSAddress, 2)
	for _, rrType := range []uint16{1, 28} {
		go func() {
			results <- resolveDNSAddressChain(ctx, host, rrType, upstreams, ProxyDNSFwmark)
		}()
	}
	var addresses []DNSAddress
	for range 2 {
		select {
		case result := <-results:
			addresses = append(addresses, result...)
		case <-ctx.Done():
			return addresses
		}
	}
	return addresses
}

// NewMarkedHTTPClient builds an HTTP client bound to fwmark (0 = direct, ProxyDNSFwmark = tunnel)
// using DNSForwarder when available to avoid broken /etc/resolv.conf lookups inside minimal containers.
func NewMarkedHTTPClient(mark int, timeout time.Duration, dnsFwd *DNSForwarder) *http.Client {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	dialer := sockBindDialer("", mark, 3500*time.Millisecond)
	tr := &http.Transport{
		TLSHandshakeTimeout: 4 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConnsPerHost: 4,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err == nil && net.ParseIP(host) == nil && dnsFwd != nil {
				ups := dnsFwd.getDirectUpstreams()
				if mark != 0 {
					ups = dnsFwd.getProxyUpstreams()
				}
				rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				observations := resolveDNSAddressChain(rCtx, host, 1, ups, mark)
				cancel()
				if len(observations) > 0 {
					addr = net.JoinHostPort(observations[0].Addr.String(), port)
				} else if mark != 0 {
					return nil, fmt.Errorf("marked HTTP DNS resolution failed")
				}
			}
			if err == nil && mark != 0 {
				h, _, _ := net.SplitHostPort(addr)
				if net.ParseIP(h) == nil {
					return nil, fmt.Errorf("marked HTTP requires a resolved address")
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}
