// Package discovery announces this peer on the LAN and collects other peers'
// announcements over UDP multicast, complementing statically configured
// addresses. Announcements carry only the PeerID, a friendly name and the
// listen port; every discovery hit must still pass mTLS before it is trusted.
package discovery

import (
	"encoding/json"
	"net"
	"strconv"
	"sync"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/identity"
)

const (
	multicastAddr = "239.42.42.42:42001"
	announceEvery = 5 * time.Second
	entryTTL      = 20 * time.Second
)

// Entry is one discovered peer.
type Entry struct {
	PeerID identity.PeerID `json:"peer_id"`
	Name   string          `json:"name"`
	Port   int             `json:"port"`
	Seen   time.Time       `json:"seen"`
	Addr   string          `json:"addr"` // source IP of the announcement
}

type packet struct {
	PeerID string `json:"peer_id"`
	Name   string `json:"name"`
	Port   int    `json:"port"`
}

// Service runs the announcer and the collector.
type Service struct {
	mu      sync.Mutex
	entries map[identity.PeerID]Entry
	conn    *net.UDPConn
	stop    chan struct{}
}

// Start binds the multicast socket and begins announcing/collecting.
func Start(id *identity.Identity, name string, port int) (*Service, error) {
	addr, err := net.ResolveUDPAddr("udp4", multicastAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenMulticastUDP("udp4", nil, addr)
	if err != nil {
		return nil, err
	}
	s := &Service{entries: map[identity.PeerID]Entry{}, conn: conn, stop: make(chan struct{})}
	go s.announceLoop(id, name, port)
	go s.collectLoop()
	return s, nil
}

func (s *Service) announceLoop(id *identity.Identity, name string, port int) {
	pkt, _ := json.Marshal(packet{PeerID: string(id.ID), Name: name, Port: port})
	dest, _ := net.ResolveUDPAddr("udp4", multicastAddr)
	t := time.NewTicker(announceEvery)
	defer t.Stop()
	announce := func() {
		ifaceAddrs, _ := net.InterfaceAddrs()
		for _, ia := range ifaceAddrs {
			if ipn, ok := ia.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
				src := &net.UDPAddr{IP: ipn.IP}
				s.conn.WriteToUDP(pkt, dest)
				_ = src
				break
			}
		}
	}
	announce()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			announce()
		}
	}
}

func (s *Service) collectLoop() {
	buf := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.stop:
				return
			default:
				continue
			}
		}
		var p packet
		if json.Unmarshal(buf[:n], &p) != nil || p.PeerID == "" {
			continue
		}
		s.mu.Lock()
		s.entries[identity.PeerID(p.PeerID)] = Entry{
			PeerID: identity.PeerID(p.PeerID), Name: p.Name, Port: p.Port,
			Seen: time.Now(), Addr: from.IP.String(),
		}
		s.mu.Unlock()
	}
}

// Snapshot returns live entries (TTL-filtered), oldest-seen last.
func (s *Service) Snapshot() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]Entry, 0, len(s.entries))
	for k, e := range s.entries {
		if now.Sub(e.Seen) > entryTTL {
			delete(s.entries, k)
			continue
		}
		out = append(out, e)
	}
	return out
}

// Lookup returns the address "ip:port" for a peer if recently seen.
func (s *Service) Lookup(peer identity.PeerID) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[peer]
	if !ok || time.Since(e.Seen) > entryTTL {
		return "", false
	}
	return net.JoinHostPort(e.Addr, strconv.Itoa(e.Port)), true
}

// Stop shuts the service down.
func (s *Service) Stop() {
	close(s.stop)
	s.conn.Close()
}
