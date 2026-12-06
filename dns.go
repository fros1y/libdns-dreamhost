package dreamhost

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// nsTxtLooker answers a TXT query from the zone's own nameservers, keyed by
// nameserver. Replaced in tests.
type nsTxtLooker interface {
	TXTByNS(ctx context.Context, zone, name string) (map[string][]string, error)
}

// publicTxtLooker answers from recursive resolvers, keyed by resolver. This is
// the view an ACME validator has, cached records included.
type publicTxtLooker interface {
	TXTViaResolvers(ctx context.Context, name string) (map[string][]string, error)
}

// defaultPublicResolvers are queried directly over :53 rather than through the
// host's resolver, so an internal DNS box (or a split-horizon view of the zone)
// cannot stand in for what the public internet sees.
var defaultPublicResolvers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}

// dnsResolver performs both kinds of lookup.
type dnsResolver struct {
	nsLookup   func(ctx context.Context, zone string) ([]string, error)
	txtQuery   func(ctx context.Context, server, name string) ([]string, error)
	publicAddr []string
}

func newDNSResolver() *dnsResolver {
	return &dnsResolver{
		nsLookup:   defaultNSLookup,
		txtQuery:   defaultTXTQuery,
		publicAddr: defaultPublicResolvers,
	}
}

func defaultNSLookup(ctx context.Context, zone string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	servers, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(servers))
	for _, server := range servers {
		names = append(names, strings.TrimSuffix(server.Host, "."))
	}
	return names, nil
}

// defaultTXTQuery asks one server (nameserver or resolver) for TXT values.
func defaultTXTQuery(ctx context.Context, server, name string) ([]string, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, server)
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return resolver.LookupTXT(ctx, name)
}

// TXTByNS asks every nameserver of the zone. Nameservers that fail to answer
// are simply absent from the result; the caller decides whether that matters.
func (r *dnsResolver) TXTByNS(ctx context.Context, zone, name string) (map[string][]string, error) {
	nameservers, err := r.nsLookup(ctx, zone)
	if err != nil {
		return nil, fmt.Errorf("dreamhost: looking up nameservers for %q: %w", zone, err)
	}
	if len(nameservers) == 0 {
		return nil, fmt.Errorf("dreamhost: no nameservers found for %q", zone)
	}
	answers := make(map[string][]string, len(nameservers))
	var lastErr error
	for _, server := range nameservers {
		values, err := r.txtQuery(ctx, server+":53", name)
		if err != nil {
			lastErr = err
			continue
		}
		answers[server] = values
	}
	if len(answers) == 0 {
		return nil, fmt.Errorf("dreamhost: no authoritative answer for %q from %v (last error: %v)", name, nameservers, lastErr)
	}
	return answers, nil
}

// TXTViaResolvers asks public recursive resolvers.
func (r *dnsResolver) TXTViaResolvers(ctx context.Context, name string) (map[string][]string, error) {
	answers := make(map[string][]string, len(r.publicAddr))
	var lastErr error
	for _, server := range r.publicAddr {
		values, err := r.txtQuery(ctx, server, name)
		if err != nil {
			lastErr = err
			continue
		}
		answers[server] = values
	}
	if len(answers) == 0 {
		return nil, fmt.Errorf("dreamhost: no public resolver answered %q (last error: %v)", name, lastErr)
	}
	return answers, nil
}
