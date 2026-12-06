package dreamhost

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// uuidRe is the shape DreamHost API v1 requires for Idempotency-Key.
var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// mockAPI stands in for the DreamHost API v1: writes are async (202 + task),
// reads reflect the stored zone, and the auth header must be a bearer token.
type mockAPI struct {
	mu   sync.Mutex
	zone string
	// records is DreamHost's configuration listing, which shows a queued write
	// right away; served is what the zone's nameservers actually answer, which
	// only changes when the task runs. The real API differs between the two by
	// tens of seconds to minutes, and ACME validates against served DNS.
	records  []apiRecord
	served   []apiRecord
	tasks    map[string]func() (string, []apiRecord)
	nextTask int
	seenKeys []string
	calls    []string
	failAuth bool

	// per-test knobs
	firstWriteStatus int // e.g. 429 on the first write only
	writeAttempts    int
	taskStatus       string // override for task outcome ("" = success)
	// applyWhilePending reproduces the live API: the change lands in the zone
	// while the task keeps reporting "scheduled".
	applyWhilePending bool
	// serveWrites=false models a write the task reports as successful but that
	// never reaches the nameservers.
	serveWrites bool
	// laggingNS / publicBlind name servers that keep answering the old set;
	// staleValues is what they answer.
	laggingNS   map[string]bool
	publicBlind map[string]bool
	staleValues []string
	// pendingPolls keeps a task "scheduled" for that many status polls, the
	// way the live API did for ~3 minutes before applying a write.
	pendingPolls     int
	deleteSingleOnly bool
	t                *testing.T
}

func newMockAPI(t *testing.T, zone string, seed ...apiRecord) *mockAPI {
	return &mockAPI{
		zone:        zone,
		records:     append([]apiRecord{}, seed...),
		served:      append([]apiRecord{}, seed...),
		tasks:       map[string]func() (string, []apiRecord){},
		taskStatus:  "success",
		serveWrites: true,
		t:           t,
	}
}

func (m *mockAPI) server() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/dns/", m.handleDNS)
	mux.HandleFunc("/v1/tasks/", m.handleTask)
	return httptest.NewServer(mux)
}

func (m *mockAPI) base() string { return m.server().URL + "/v1" }

// testProvider wires a Provider to a mock server with fast task polling.
func testProvider(m *mockAPI) (*Provider, *httptest.Server) {
	srv := m.server()
	client, err := newClient("test-key", srv.URL+"/v1")
	if err != nil {
		m.t.Fatalf("newClient: %v", err)
	}
	client.taskInterval = time.Millisecond
	client.taskTimeout = time.Second
	client.verifyTimeout = 4 * time.Second
	client.verifyInterval = 5 * time.Millisecond
	client.presentTimeout = 6 * time.Second
	client.presentInterval = 5 * time.Millisecond
	client.retryBackoff = time.Millisecond
	client.lookupAuth = fakeAuth{m: m}
	client.lookupPublic = fakePublic{m: m}
	client.settleDelay = 0
	return &Provider{APIKey: "test-key", client: client}, srv
}

func (m *mockAPI) handleDNS(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer test-key" {
		http.Error(w, `{"code":"unauthorized","message":"Authentication is required."}`, http.StatusUnauthorized)
		return
	}
	if m.failAuth {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"unauthorized","message":"Authentication is required."}`))
		return
	}
	zone := strings.TrimPrefix(r.URL.Path, "/v1/dns/")
	if zone != m.zone {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found","message":"Domain not found."}`))
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, r.Method+" "+r.URL.Path)

	// v1 insists on an RFC 4122 UUID for writes:
	// {"code":"invalid_format","field":"Idempotency-Key","message":"Must be a valid UUID."}
	if r.Method == http.MethodPost || r.Method == http.MethodDelete {
		if key := r.Header.Get("Idempotency-Key"); key != "" && !uuidRe.MatchString(key) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"invalid_format","message":"Invalid request parameters.","details":[{"code":"invalid_format","field":"Idempotency-Key","message":"Must be a valid UUID."}]}`))
			return
		}
	}

	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"data": m.records})
	case http.MethodPost, http.MethodDelete:
		m.writeAttempts++
		m.seenKeys = append(m.seenKeys, r.Header.Get("Idempotency-Key"))
		if m.firstWriteStatus != 0 && m.writeAttempts == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(m.firstWriteStatus)
			_, _ = w.Write([]byte(`{"code":"rate_limited","message":"Too many requests."}`))
			return
		}

		var taskID string
		switch r.Method {
		case http.MethodPost:
			var body struct {
				Records []apiRecordInput `json:"records"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"code":"invalid_parameter","message":"bad json"}`))
				return
			}
			added := make([]apiRecord, 0, len(body.Records))
			for _, in := range body.Records {
				added = append(added, apiRecord{
					Name:   in.Name,
					Type:   in.Type,
					Value:  valueFromFields(in.Type, in.Fields),
					Fields: in.Fields,
				})
			}
			// The configuration listing reflects the queued write immediately.
			for _, rec := range added {
				if !holds(m.records, m.zone, rec.Name, rec.Type, rec.Value) {
					m.records = append(m.records, rec)
				}
			}
			taskID = m.queueTask(func() (string, []apiRecord) {
				terminal := m.taskStatus == "" || m.taskStatus == "success"
				if (terminal || m.applyWhilePending) && m.serveWrites {
					// The task endpoint may be polled repeatedly; applying must
					// be idempotent, as it is on the real API.
					for _, rec := range added {
						if !holds(m.served, m.zone, rec.Name, rec.Type, rec.Value) {
							m.served = append(m.served, rec)
						}
					}
				}
				if terminal {
					return "success", added
				}
				return m.taskStatus, added
			})
		case http.MethodDelete:
			var body struct {
				Record apiRecordDelete `json:"record"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"code":"invalid_parameter","message":"bad json"}`))
				return
			}
			target := body.Record
			m.records = dropRecord(m.records, target)
			taskID = m.queueTask(func() (string, []apiRecord) {
				terminal := m.taskStatus == "" || m.taskStatus == "success"
				if terminal || m.applyWhilePending {
					kept := m.served[:0]
					for _, rec := range m.served {
						if strings.EqualFold(rec.Name, target.Name) && strings.EqualFold(rec.Type, target.Type) &&
							strings.TrimSpace(rec.Value) == strings.TrimSpace(target.Value) {
							continue
						}
						kept = append(kept, rec)
					}
					m.served = kept
				}
				if terminal {
					return "success", nil
				}
				return m.taskStatus, nil
			})
		}
		w.Header().Set("Location", "/v1/tasks/"+taskID)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(apiTask{TaskID: taskID, Status: "scheduled"})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (m *mockAPI) handleTask(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer test-key" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/tasks/")
	m.mu.Lock()
	defer m.mu.Unlock()
	run, ok := m.tasks[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found","message":"Task not found."}`))
		return
	}
	status, _ := run()
	_ = json.NewEncoder(w).Encode(apiTask{TaskID: id, Status: status})
}

func (m *mockAPI) queueTask(run func() (string, []apiRecord)) string {
	m.nextTask++
	id := fmt.Sprintf("%d", m.nextTask)
	polls := 0
	m.tasks[id] = func() (string, []apiRecord) {
		polls++
		if m.pendingPolls > 0 && polls <= m.pendingPolls {
			return "scheduled", nil
		}
		return run()
	}
	return id
}

func valueFromFields(typ string, fields map[string]any) string {
	switch strings.ToUpper(typ) {
	case "MX":
		return fmt.Sprintf("%v %v", fields["priority"], fields["content"])
	case "SRV":
		return fmt.Sprintf("%v %v %v %v", fields["priority"], fields["weight"], fields["port"], fields["content"])
	case "CAA":
		return fmt.Sprintf("%v %v %q", fields["flag"], fields["tag"], fields["value"])
	default:
		if v, ok := fields["content"].(string); ok {
			return v
		}
		if v, ok := fields["ip"].(string); ok {
			return v
		}
	}
	return ""
}

// snapshot is what the zone's nameservers serve.
func (m *mockAPI) snapshot() []apiRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]apiRecord{}, m.served...)
}

// config is DreamHost's configuration listing, which leads the served DNS.
func (m *mockAPI) config() []apiRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]apiRecord{}, m.records...)
}

func dropRecord(records []apiRecord, target apiRecordDelete) []apiRecord {
	kept := records[:0]
	for _, rec := range records {
		if strings.EqualFold(rec.Name, target.Name) && strings.EqualFold(rec.Type, target.Type) &&
			strings.TrimSpace(rec.Value) == strings.TrimSpace(target.Value) {
			continue
		}
		kept = append(kept, rec)
	}
	return kept
}

// servedValues is what the mock's applied set says for name.
func (m *mockAPI) servedValues(_, name string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var values []string
	for _, rec := range m.served {
		fq := strings.TrimSuffix(rec.Name, ".")
		if fq == "@" || fq == "" {
			fq = m.zone
		} else {
			fq = fq + "." + m.zone
		}
		if strings.EqualFold(fq, strings.TrimSuffix(name, ".")) {
			values = append(values, rec.Value)
		}
	}
	return values
}

// fakeAuth answers per nameserver. laggingNS models a secondary that has not
// received the zone change yet, which is why one agreeing nameserver is not
// enough proof.
type fakeAuth struct{ m *mockAPI }

func (f fakeAuth) TXTByNS(_ context.Context, zone, name string) (map[string][]string, error) {
	answers := map[string][]string{}
	for _, ns := range []string{"ns1.dreamhost.com", "ns2.dreamhost.com", "ns3.dreamhost.com"} {
		if f.m.laggingNS[ns] {
			answers[ns] = f.m.staleValues
			continue
		}
		answers[ns] = f.m.servedValues(zone, name)
	}
	return answers, nil
}

// fakePublic models public recursive resolvers, caches included.
type fakePublic struct{ m *mockAPI }

func (f fakePublic) TXTViaResolvers(_ context.Context, name string) (map[string][]string, error) {
	answers := map[string][]string{}
	for _, resolver := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		if f.m.publicBlind[resolver] {
			answers[resolver] = f.m.staleValues
			continue
		}
		answers[resolver] = f.m.servedValues(f.m.zone, name)
	}
	return answers, nil
}

func (m *mockAPI) methodCalls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string{}, m.calls...)
}

func txt(name, text string) libdns.TXT { return libdns.TXT{Name: name, Text: text} }

func TestGetRecordsTyped(t *testing.T) {
	m := newMockAPI(t, "galese.net",
		apiRecord{Name: "@", Domain: "galese.net", Type: "A", Value: "100.118.211.125", Fields: map[string]any{"ip": "100.118.211.125"}},
		apiRecord{Name: "inbox", Domain: "inbox.galese.net", Type: "A", Value: "100.118.211.125", Fields: map[string]any{"ip": "100.118.211.125"}},
		apiRecord{Name: "@", Domain: "galese.net", Type: "TXT", Value: `"v=spf1 mx ~all"`, Fields: map[string]any{"content": "v=spf1 mx ~all"}},
		apiRecord{Name: "@", Domain: "galese.net", Type: "MX", Value: "10 mail.galese.net", Fields: map[string]any{"priority": float64(10), "content": "mail.galese.net"}},
	)
	p, srv := testProvider(m)
	defer srv.Close()

	records, err := p.GetRecords(context.Background(), "galese.net")
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("got %d records, want 4", len(records))
	}

	addr, ok := records[1].(libdns.Address)
	if !ok {
		t.Fatalf("record[1] is %T, want libdns.Address", records[1])
	}
	if addr.Name != "inbox" || addr.IP.String() != "100.118.211.125" {
		t.Errorf("address = %+v", addr)
	}
	spff, ok := records[2].(libdns.TXT)
	if !ok {
		t.Fatalf("record[2] is %T, want libdns.TXT", records[2])
	}
	if spff.Text != "v=spf1 mx ~all" {
		t.Errorf("txt text = %q, want unquoted content", spff.Text)
	}
	mx, ok := records[3].(libdns.MX)
	if !ok {
		t.Fatalf("record[3] is %T, want libdns.MX", records[3])
	}
	if mx.Preference != 10 || mx.Target != "mail.galese.net" {
		t.Errorf("mx = %+v", mx)
	}
	if _, ok := records[0].(libdns.Address); !ok {
		t.Errorf("apex record is %T, want libdns.Address", records[0])
	}
}

// TestACMEChallengeLifecycle mirrors what Caddy's DNS-01 solver does: present
// a TXT, confirm it is really there (writes are async), then clean up.
func TestACMEChallengeLifecycle(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	p, srv := testProvider(m)
	defer srv.Close()
	ctx := context.Background()

	created, err := p.AppendRecords(ctx, "galese.net", []libdns.Record{
		txt("_acme-challenge", "LG_EVK7qqwX55Ep5McGL3ML9RrBoEtteN0Vm0W1Rgj8"),
	})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(created) != 1 {
		t.Fatalf("created %d records, want 1", len(created))
	}

	stored := m.snapshot()
	if len(stored) != 1 {
		t.Fatalf("zone holds %d records after AppendRecords, want 1 (async task must settle first)", len(stored))
	}
	if stored[0].Name != "_acme-challenge" || stored[0].Type != "TXT" ||
		stored[0].Value != "LG_EVK7qqwX55Ep5McGL3ML9RrBoEtteN0Vm0W1Rgj8" {
		t.Errorf("stored = %+v", stored[0])
	}
	if strings.Contains(fmt.Sprint(stored[0].Fields), `"`) {
		t.Errorf("TXT content must not be wrapped in quotes: %+v", stored[0].Fields)
	}

	records, err := p.GetRecords(ctx, "galese.net")
	if err != nil || len(records) != 1 {
		t.Fatalf("GetRecords after append: %v (%d records)", err, len(records))
	}

	deleted, err := p.DeleteRecords(ctx, "galese.net", []libdns.Record{
		txt("_acme-challenge", "LG_EVK7qqwX55Ep5McGL3ML9RrBoEtteN0Vm0W1Rgj8"),
	})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(deleted) != 1 {
		t.Fatalf("deleted %d records, want 1", len(deleted))
	}
	if left := m.snapshot(); len(left) != 0 {
		t.Errorf("zone still holds %d records", len(left))
	}
}

func TestDeleteRecordsIgnoresNonMatchingValue(t *testing.T) {
	m := newMockAPI(t, "galese.net",
		apiRecord{Name: "_acme-challenge", Type: "TXT", Value: "aaa", Fields: map[string]any{"content": "aaa"}},
	)
	p, srv := testProvider(m)
	defer srv.Close()

	deleted, err := p.DeleteRecords(context.Background(), "galese.net", []libdns.Record{txt("_acme-challenge", "bbb")})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(deleted) != 0 {
		t.Errorf("deleted %+v, want none", deleted)
	}
	for _, call := range m.methodCalls() {
		if strings.HasPrefix(call, "DELETE") {
			t.Errorf("no DELETE should have been issued, saw %s", call)
		}
	}
	if len(m.snapshot()) != 1 {
		t.Errorf("zone record should be untouched")
	}
}

func TestSetRecordsReplacesStaleTXT(t *testing.T) {
	m := newMockAPI(t, "galese.net",
		apiRecord{Name: "_acme-challenge", Type: "TXT", Value: "old-token", Fields: map[string]any{"content": "old-token"}},
	)
	p, srv := testProvider(m)
	defer srv.Close()

	if _, err := p.SetRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "new-token"),
	}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}

	got := m.snapshot()
	if len(got) != 1 || got[0].Value != "new-token" {
		t.Fatalf("zone = %+v, want exactly one TXT with new-token", got)
	}
}

func TestWriteRetriesRateLimitWithStableIdempotencyKey(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.firstWriteStatus = http.StatusTooManyRequests
	p, srv := testProvider(m)
	defer srv.Close()

	if _, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("AppendRecords after 429: %v", err)
	}
	if m.writeAttempts != 2 {
		t.Fatalf("write attempts = %d, want 2 (429 then success)", m.writeAttempts)
	}
	if len(m.seenKeys) != 2 || m.seenKeys[0] == "" || m.seenKeys[0] != m.seenKeys[1] {
		t.Errorf("idempotency keys = %q, want the same non-empty key on retry", m.seenKeys)
	}
	if got := m.snapshot(); len(got) != 1 {
		t.Errorf("zone = %+v, want the record created exactly once", got)
	}
}

func TestFailedTaskIsAnError(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.taskStatus = "failure"
	p, srv := testProvider(m)
	defer srv.Close()

	_, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{txt("_acme-challenge", "token")})
	if err == nil || !strings.Contains(err.Error(), "ended as failure") {
		t.Fatalf("err = %v, want the task failure surfaced", err)
	}
}

func TestAuthErrorExplainsTheKey(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.failAuth = true
	p, srv := testProvider(m)
	defer srv.Close()

	_, err := p.GetRecords(context.Background(), "galese.net")
	if err == nil || !strings.Contains(err.Error(), "Full Access") {
		t.Fatalf("err = %v, want guidance about the API key scope", err)
	}
}

func TestMissingKeyFailsFast(t *testing.T) {
	p := &Provider{}
	if _, err := p.GetRecords(context.Background(), "galese.net"); err == nil ||
		!strings.Contains(err.Error(), "API key is required") {
		t.Fatalf("err = %v, want a clear missing-key error", err)
	}
}

func TestApexNameMapping(t *testing.T) {
	if got := dhName("@", "galese.net"); got != "@" {
		t.Errorf("dhName(@) = %q", got)
	}
	if got := dhName("galese.net.", "galese.net"); got != "@" {
		t.Errorf("dhName(fqdn apex) = %q", got)
	}
	if got := dhName("_acme-challenge", "galese.net"); got != "_acme-challenge" {
		t.Errorf("dhName(_acme-challenge) = %q", got)
	}
	if got := dhName("_acme-challenge.galese.net.", "galese.net"); got != "_acme-challenge" {
		t.Errorf("dhName(fqdn) = %q", got)
	}
	if got := libdnsName("_acme-challenge.galese.net", "galese.net"); got != "_acme-challenge" {
		t.Errorf("libdnsName(fqdn) = %q", got)
	}
	if got := libdnsName("", "galese.net"); got != "@" {
		t.Errorf("libdnsName(empty) = %q", got)
	}
}

func TestTypedRecordRoundTrip(t *testing.T) {
	recs := []libdns.Record{
		libdns.Address{Name: "www", IP: parseAddr(t, "203.0.113.7")},
		libdns.TXT{Name: "@", Text: "v=spf1 mx ~all"},
		libdns.MX{Name: "@", Preference: 10, Target: "mail.example.com"},
		libdns.CNAME{Name: "shop", Target: "www.example.com"},
		libdns.SRV{Name: "_xmpp-client", Service: "xmpp-client", Transport: "tcp", Priority: 10, Weight: 5, Port: 5222, Target: "xmpp.example.com"},
		libdns.CAA{Name: "@", Flags: 0, Tag: "issue", Value: "letsencrypt.org"},
	}
	for _, rec := range recs {
		fields, value, err := fieldsFromRecord(rec)
		if err != nil {
			t.Fatalf("%T: %v", rec, err)
		}
		if value == "" || len(fields) == 0 {
			t.Fatalf("%T: empty fields/value (%v / %q)", rec, fields, value)
		}
	}
	// A type DreamHost has no fields object for must be refused, not silently sent.
	if _, _, err := fieldsFromRecord(libdns.RR{Name: "x", Type: "SSHFP", Data: "1 1 aa"}); err == nil {
		t.Errorf("want an unsupported-type error for SSHFP")
	}
}

func parseAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", s, err)
	}
	return addr
}

func TestIdempotencyKeysAreUUIDs(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	p, srv := testProvider(m)
	defer srv.Close()

	if _, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("AppendRecords: %v (the mock rejects a non-UUID Idempotency-Key)", err)
	}
	if _, err := p.DeleteRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	keys := m.seenKeys
	if len(keys) != 2 {
		t.Fatalf("saw %d idempotency keys, want 2", len(keys))
	}
	for i, key := range keys {
		if !uuidRe.MatchString(key) {
			t.Errorf("key %d = %q, want an RFC 4122 UUID", i, key)
		}
	}
	if keys[0] == keys[1] {
		t.Errorf("distinct writes reused the same idempotency key: %q", keys[0])
	}
}

// Caddy hands over the zone fully-qualified ("galese.net."); the mock only
// serves the registered domain, so this fails if the dot is not normalised.
func TestZoneAcceptedWithTrailingDot(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	p, srv := testProvider(m)
	defer srv.Close()

	if _, err := p.AppendRecords(context.Background(), "galese.net.", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("AppendRecords(zone=\"galese.net.\"): %v", err)
	}
	if got := m.snapshot(); len(got) != 1 || got[0].Name != "_acme-challenge" {
		t.Errorf("zone = %+v", got)
	}
	if _, err := p.GetRecords(context.Background(), "galese.net."); err != nil {
		t.Errorf("GetRecords(zone=\"galese.net.\"): %v", err)
	}
}

// Live behaviour observed 2026-12-06: DreamHost applied the TXT record (it
// showed up in GET /v1/dns/{zone}) while the task kept reporting "scheduled"
// well past any reasonable wait. A pending task must not fail the write when
// the zone already reflects it.
func TestPendingTaskWithAppliedRecordSucceeds(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.taskStatus = "scheduled"
	m.applyWhilePending = true
	p, srv := testProvider(m)
	defer srv.Close()
	ctx := context.Background()

	if _, err := p.AppendRecords(ctx, "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("AppendRecords with a pending-but-applied task: %v", err)
	}
	if got := m.snapshot(); len(got) != 1 {
		t.Fatalf("zone = %+v", got)
	}

	if _, err := p.DeleteRecords(ctx, "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("DeleteRecords with a pending-but-applied task: %v", err)
	}
	if left := m.snapshot(); len(left) != 0 {
		t.Errorf("zone = %+v, want the record gone", left)
	}
}

// A pending task with no state change is still an error — we must not pretend
// the record is there.
func TestPendingTaskWithNoChangeErrors(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.taskStatus = "scheduled"
	p, srv := testProvider(m)
	defer srv.Close()

	_, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	})
	if err == nil || !strings.Contains(err.Error(), "not visible in DNS") {
		t.Fatalf("err = %v, want a DNS-visibility error", err)
	}
}

// The live API kept a write task "scheduled" for ~3 minutes (created
// 19:50:21, completed 19:53:29 on 2026-12-06) and only put the record in DNS
// when the task ran, so a slow task must be waited out, not abandoned.
func TestSlowTaskIsWaitedOut(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.pendingPolls = 3
	p, srv := testProvider(m)
	defer srv.Close()
	p.client.taskInterval = 50 * time.Millisecond
	p.client.taskTimeout = 3 * time.Second
	p.client.presentTimeout = 5 * time.Second
	p.client.presentInterval = 10 * time.Millisecond

	if _, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("AppendRecords with a slow task: %v", err)
	}
	if got := m.snapshot(); len(got) != 1 {
		t.Errorf("zone = %+v, want the record applied", got)
	}
}

func TestDefaultPresentWindowCoversQueueLag(t *testing.T) {
	client, err := newClient("key", "http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	if client.presentTimeout < 3*time.Minute {
		t.Errorf("presentTimeout = %s, want minutes to cover DreamHost's variable queue", client.presentTimeout)
	}
	if client.settleDelay < time.Minute {
		t.Errorf("settleDelay = %s, must cover the zone record TTL (60 s at DreamHost)", client.settleDelay)
	}
	if client.presentTimeout > 6*time.Minute {
		t.Errorf("presentTimeout = %s, must stay inside Caddy's solve budget", client.presentTimeout)
	}
}

// A task that reports success without the record ever reaching the
// nameservers must not be reported as a successful present: LE validates
// against served DNS, and an early return makes it fail the challenge.
func TestCreateFailsWhenTaskSucceedsButDNSNeverServes(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.serveWrites = false
	p, srv := testProvider(m)
	defer srv.Close()

	_, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	})
	if err == nil || !strings.Contains(err.Error(), "not visible in DNS") {
		t.Fatalf("err = %v, want a DNS-visibility error even though the task succeeded", err)
	}
	if len(m.config()) == 0 {
		t.Errorf("the write should still be queued in DreamHost's configuration")
	}
}

// DreamHost lists a queued write in its configuration long before the
// nameservers answer for it, so AppendRecords must wait for the DNS answer,
// not the listing.
func TestAppendWaitsForServedDNSNotConfigListing(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.pendingPolls = 2 // config listing shows it at once; DNS only after the task runs
	p, srv := testProvider(m)
	defer srv.Close()
	p.client.taskInterval = 20 * time.Millisecond
	p.client.verifyInterval = 20 * time.Millisecond

	if _, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "token"),
	}); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if got := m.config(); len(got) != 1 {
		t.Errorf("config = %+v", got)
	}
	if got := m.snapshot(); len(got) != 1 || got[0].Value != "token" {
		t.Errorf("served DNS = %+v, want the record served", got)
	}
}

func TestFQDNRendering(t *testing.T) {
	cases := []struct{ name, zone, want string }{
		{"_acme-challenge", "galese.net", "_acme-challenge.galese.net"},
		{"@", "galese.net", "galese.net"},
		{"", "galese.net.", "galese.net"},
		{"_acme-challenge", "galese.net.", "_acme-challenge.galese.net"},
		{"_acme-challenge.galese.net.", "galese.net", "_acme-challenge.galese.net"},
	}
	for _, tc := range cases {
		if got := fqdn(tc.name, tc.zone); got != tc.want {
			t.Errorf("fqdn(%q, %q) = %q, want %q", tc.name, tc.zone, got, tc.want)
		}
	}
}

// One nameserver serving the new value is not enough: Let's Encrypt resolves
// through its own resolvers, which may land on a secondary that has not taken
// the change, and validation then fails with the old value.
func TestAppendRequiresEveryNameserver(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.laggingNS = map[string]bool{"ns3.dreamhost.com": true}
	m.staleValues = []string{"old-value"}
	p, srv := testProvider(m)
	defer srv.Close()
	p.client.presentTimeout = 2 * time.Second

	_, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "new-value"),
	})
	if err == nil || !strings.Contains(err.Error(), "ns3.dreamhost.com") {
		t.Fatalf("err = %v, want it to name the nameserver that never served the record", err)
	}
}

// A record visible on the authoritative servers but not yet through public
// resolvers (cache TTL) must not be presented as ready either.
func TestAppendRequiresPublicResolverView(t *testing.T) {
	m := newMockAPI(t, "galese.net")
	m.publicBlind = map[string]bool{"1.1.1.1:53": true, "8.8.8.8:53": true}
	m.staleValues = []string{"old-value"}
	p, srv := testProvider(m)
	defer srv.Close()
	p.client.presentTimeout = 2 * time.Second

	_, err := p.AppendRecords(context.Background(), "galese.net", []libdns.Record{
		txt("_acme-challenge", "new-value"),
	})
	if err == nil || !strings.Contains(err.Error(), "no public resolver serving it") {
		t.Fatalf("err = %v, want a public-resolver error", err)
	}
}
