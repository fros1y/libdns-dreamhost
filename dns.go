package dreamhost

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// txtLooker resolves TXT records against the zone's authoritative
// nameservers. Replaced in tests.
type txtLooker interface {
	AuthoritativeTXT(ctx context.Context, zone, name string) ([]string, error)
}

// authoritativeResolver queries the zone's own nameservers directly instead of
// a caching recursive resolver: what ns1-3.dreamhost.com answers is what an
// ACME validator will eventually see.
type authoritativeResolver struct {
	// nsLookup resolves the zone's NS set; overridable for tests.
	nsLookup func(ctx context.Context, zone string) ([]string, error)
	// txtLookup queries one nameserver; overridable for tests.
	txtLookup func(ctx context.Context, nsHost, name string) ([]string, error)
}

func newAuthoritativeResolver() *authoritativeResolver {
	return &authoritativeResolver{
		nsLookup:  defaultNSLookup,
		txtLookup: defaultTXTLookup,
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

// defaultTXTLookup asks one nameserver for TXT records of name.
func defaultTXTLookup(ctx context.Context, nsHost, name string) ([]string, error) {
	dialer := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, nsHost+":53")
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return dialer.LookupTXT(ctx, name)
}

// AuthoritativeTXT returns the TXT values the zone's nameservers currently
// serve for name, aggregated across every nameserver that answers.
func (r *authoritativeResolver) AuthoritativeTXT(ctx context.Context, zone, name string) ([]string, error) {
	nameservers, err := r.nsLookup(ctx, zone)
	if err != nil {
		return nil, fmt.Errorf("dreamhost: looking up nameservers for %q: %w", zone, err)
	}
	if len(nameservers) == 0 {
		return nil, fmt.Errorf("dreamhost: no nameservers found for %q", zone)
	}

	var (
		values   []string
		queried  int
		lastErr  error
		accepted int
	)
	for _, server := range nameservers {
		got, err := r.txtLookup(ctx, server, name)
		if err != nil {
			lastErr = err
			continue
		}
		queried++
		accepted++
		values = append(values, got...)
	}
	if accepted == 0 {
		return nil, fmt.Errorf("dreamhost: no authoritative answer for %q from %v (last error: %v)", name, nameservers, lastErr)
	}
	return values, nil
}

// waitForTXT polls the authoritative answer for name until want appears (or
// disappears, when want == "") or the window closes.
func (c *client) waitForTXT(ctx context.Context, zone, name, want string, window time.Duration) error {
	if c.lookupTXT == nil {
		return fmt.Errorf("dreamhost: no DNS verifier configured")
	}
	deadline := time.Now().Add(window)
	for {
		values, err := c.lookupTXT.AuthoritativeTXT(ctx, zone, name)
		if err == nil {
			if want == "" {
				// Nothing to wait for beyond an answer being available.
				return nil
			}
			for _, value := range values {
				if strings.TrimSpace(strings.Trim(value, `"`)) == strings.TrimSpace(want) {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("dreamhost: %q not confirmed in DNS: %w", name, err)
			}
			return fmt.Errorf("dreamhost: %q not served by %s yet (authoritative TXT: %v)", name, zone, values)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.verifyInterval):
		}
	}
}
