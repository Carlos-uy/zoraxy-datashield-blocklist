package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
)

const (
	// Safety guard: refuse prefixes so broad that a bad list line could block (or allow,
	// or trust) a huge part of the Internet, e.g. 0.0.0.0/0.
	minV4Bits = 8
	minV6Bits = 16
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPrivate reports addresses that must never be blocked: private, loopback,
// link-local, unspecified and carrier-grade NAT ranges (IPv4 and IPv6).
func isPrivate(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnat.Contains(a)
}

// parseEntry parses a single IP address or CIDR prefix. Single addresses become /32 or /128 prefixes.
func parseEntry(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("empty entry")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() {
			return netip.Prefix{}, errors.New("IPv4-mapped IPv6 prefixes are not supported")
		}
		p = p.Masked()
		min := minV4Bits
		if p.Addr().Is6() {
			min = minV6Bits
		}
		if p.Bits() < min {
			return netip.Prefix{}, fmt.Errorf("prefix /%d is too broad (minimum /%d)", p.Bits(), min)
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" {
		return netip.Prefix{}, errors.New("IPv6 zones are not supported")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// canonical returns the display form of an entry: plain address for single IPs, CIDR otherwise.
func canonical(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// ipSet is an immutable (after finalize) set of addresses and prefixes with O(1) lookups:
// one map for exact addresses and one map per distinct prefix length.
type ipSet struct {
	exact map[netip.Addr]struct{}
	byLen map[int]map[netip.Addr]struct{}
	lens  []int
}

func newIPSet(capacity int) *ipSet {
	return &ipSet{
		exact: make(map[netip.Addr]struct{}, capacity),
		byLen: map[int]map[netip.Addr]struct{}{},
	}
}

func (s *ipSet) add(p netip.Prefix) {
	if p.IsSingleIP() {
		s.exact[p.Addr()] = struct{}{}
		return
	}
	m := s.byLen[p.Bits()]
	if m == nil {
		m = map[netip.Addr]struct{}{}
		s.byLen[p.Bits()] = m
	}
	m[p.Addr()] = struct{}{}
}

func (s *ipSet) finalize() {
	s.lens = s.lens[:0]
	for bits := range s.byLen {
		s.lens = append(s.lens, bits)
	}
	sort.Ints(s.lens)
}

func (s *ipSet) contains(a netip.Addr) bool {
	if s == nil || !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if _, ok := s.exact[a]; ok {
		return true
	}
	for _, bits := range s.lens {
		if bits > a.BitLen() {
			continue
		}
		pf, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		if _, ok := s.byLen[bits][pf.Addr()]; ok {
			return true
		}
	}
	return false
}

func (s *ipSet) size() int {
	if s == nil {
		return 0
	}
	n := len(s.exact)
	for _, m := range s.byLen {
		n += len(m)
	}
	return n
}

// setFromEntries builds a set from already-validated entry strings, skipping invalid ones.
func setFromEntries(entries []string) *ipSet {
	s := newIPSet(len(entries))
	for _, e := range entries {
		if p, err := parseEntry(e); err == nil {
			s.add(p)
		}
	}
	s.finalize()
	return s
}

// parseList reads one IP or CIDR per line, ignoring blanks, '#' comments (full-line or trailing)
// and invalid lines. Callers decide whether the resulting size is acceptable.
func parseList(r io.Reader) (*ipSet, error) {
	set := newIPSet(110000)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		p, err := parseEntry(f[0])
		if err != nil {
			continue
		}
		set.add(p)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	set.finalize()
	return set, nil
}
