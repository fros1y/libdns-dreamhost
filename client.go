package dreamhost

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// defaultBaseURL is the DreamHost API v1 base. The legacy API
// (api.dreamhost.com/<cmd>.cmd/<command>) was retired on 2026-11-22 and now
// answers {"code":"unsupported_api_version"}; keys created for it are dead
// too. See https://developers.dreamhost.com/
const defaultBaseURL = "https://api.dreamhost.com/v1"

const (
	defaultAttempts     = 3
	defaultRetryBackoff = 500 * time.Millisecond
	// defaultTaskTimeout is generous on purpose: measured 2026-12-06 against
	// the live API, a DNS write task stayed "scheduled" for ~3 minutes
	// (created 19:50:21, completed 19:53:29) and the record only appeared in
	// the zone's DNS once the task ran. Returning early makes an ACME solver
	// give up on propagation, so wait for the task.
	defaultTaskTimeout  = 5 * time.Minute
	defaultTaskInterval = 2 * time.Second
	// defaultVerifyWindow is how long a delete may take to clear DreamHost's
	// configuration listing.
	defaultVerifyWindow   = 60 * time.Second
	defaultVerifyInterval = 2 * time.Second
	// defaultPresentTimeout bounds how long a present waits for the zone's
	// nameservers to serve the new record. DreamHost's apply latency is
	// wildly variable (task success measured at t+34 s and at t+3m08 s;
	// served DNS follows the task by ~20 s), and ACME validators query DNS,
	// so this is the only wait that matters. Kept under Caddy's ~7-minute
	// solve budget.
	defaultPresentTimeout  = 4 * time.Minute
	defaultPresentInterval = 3 * time.Second
	// defaultSettleDelay is waited after the record is confirmed visible, so a
	// validator's resolver has to re-fetch it: DreamHost answers these TXT
	// records with a 60 s TTL, and a resolver that cached the RRset before the
	// write can keep answering the old one for that long.
	defaultSettleDelay = 65 * time.Second
)

// taskPendingError means DreamHost's task had not left the scheduled state
// within the poll window. The observed zone state decides whether that is
// harmless (in practice the change is already queued/visible) or a real
// failure, so callers inspect the zone before giving up.
type taskPendingError struct {
	taskID string
	after  time.Duration
}

func (e taskPendingError) Error() string {
	return fmt.Sprintf("dreamhost: task %s still scheduled after %s", e.taskID, e.after)
}

// client is a minimal JSON client for the DreamHost API v1 DNS endpoints.
type client struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client

	attempts       int
	retryBackoff   time.Duration
	taskTimeout    time.Duration
	taskInterval   time.Duration
	verifyTimeout  time.Duration
	verifyInterval time.Duration

	presentTimeout  time.Duration
	presentInterval time.Duration

	// lookupAuth and lookupPublic confirm a presented record is actually
	// served: DreamHost's task record and its config listing both lag, and
	// validators query cached DNS, not the API.
	lookupAuth   nsTxtLooker
	lookupPublic publicTxtLooker
	settleDelay  time.Duration
}

func newClient(apiKey, baseURL string) (*client, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, errors.New("dreamhost: API key is required (panel → API Keys, DNS scope: Full Access)")
	}
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	if _, err := url.Parse(baseURL); err != nil {
		return nil, fmt.Errorf("dreamhost: bad API base URL %q: %w", baseURL, err)
	}
	resolver := newDNSResolver()
	return &client{
		apiKey:         strings.TrimSpace(apiKey),
		baseURL:        strings.TrimRight(baseURL, "/"),
		httpClient:     &http.Client{Timeout: 30 * time.Second},
		attempts:       defaultAttempts,
		retryBackoff:   defaultRetryBackoff,
		taskTimeout:    defaultTaskTimeout,
		taskInterval:   defaultTaskInterval,
		verifyTimeout:  defaultVerifyWindow,
		verifyInterval: defaultVerifyInterval,

		presentTimeout:  defaultPresentTimeout,
		presentInterval: defaultPresentInterval,
		settleDelay:     defaultSettleDelay,
		lookupAuth:      resolver,
		lookupPublic:    resolver,
	}, nil
}

// apiRecord is one DNS record as the v1 API returns it.
type apiRecord struct {
	Name      string         `json:"name"`
	Domain    string         `json:"domain"`
	Type      string         `json:"type"`
	Value     string         `json:"value"`
	Fields    map[string]any `json:"fields"`
	Protected bool           `json:"isProtected"`
	ManagedBy *string        `json:"managedBy"`
}

// apiRecordInput is one record in a create/update request body.
type apiRecordInput struct {
	Name   string         `json:"name"`
	Type   string         `json:"type"`
	Fields map[string]any `json:"fields"`
}

// apiRecordDelete is the body shape the DELETE endpoint expects, which keys
// the record by its rendered value rather than by typed fields.
type apiRecordDelete struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type apiTask struct {
	TaskID      any     `json:"taskId"`
	Status      string  `json:"status"`
	CreatedAt   string  `json:"createdAt"`
	CompletedAt *string `json:"completedAt"`
}

type apiError struct {
	Code          string           `json:"code"`
	Message       string           `json:"message"`
	CorrelationID string           `json:"correlationId"`
	Details       []map[string]any `json:"details"`
}

func (e apiError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = "no message"
	}
	s := fmt.Sprintf("dreamhost: %s: %s", e.Code, msg)
	if e.CorrelationID != "" {
		s += fmt.Sprintf(" (correlationId %s)", e.CorrelationID)
	}
	for _, d := range e.Details {
		s += fmt.Sprintf(" %v", d)
	}
	return s
}

// dnsURL builds /v1/dns/{domain}. Caddy hands the zone over fully-qualified
// ("galese.net."), while DreamHost keys records by the registered domain
// without the trailing dot, so normalise before escaping.
func (c *client) dnsURL(zone string) string {
	return c.baseURL + "/dns/" + url.PathEscape(strings.TrimSuffix(strings.TrimSpace(zone), "."))
}

// listRecords returns the records of one zone, optionally filtered.
func (c *client) listRecords(ctx context.Context, zone string) ([]apiRecord, error) {
	var out struct {
		Data []apiRecord `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, c.dnsURL(zone), nil, "", &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// createRecords submits records and waits until the zone's nameservers
// actually serve them.
//
// Three candidate completion signals, all measured live on 2026-12-06:
//   - the write task: 34 s to success once, "scheduled" for 3m08s another time;
//   - GET /v1/dns/{domain}: lists a queued write immediately, long before DNS;
//   - the zone's own nameservers: answered the value at t+56 s.
//
// Only the third is what an ACME validator queries, so it is what this waits
// for; the task is polled only to notice an explicit failure early.
func (c *client) createRecords(ctx context.Context, zone string, recs []apiRecordInput) error {
	body := map[string]any{"records": recs}
	var task apiTask
	if err := c.doJSON(ctx, http.MethodPost, c.dnsURL(zone), body, idempotencyKey(), &task); err != nil {
		return err
	}
	return c.waitForServed(ctx, zone, recs, task)
}

// waitForServed polls DNS until every written record is visible where an ACME
// validator would look: on every nameserver of the zone, and through at least
// one public recursive resolver. Then it waits out the record TTL.
func (c *client) waitForServed(ctx context.Context, zone string, recs []apiRecordInput, task apiTask) error {
	want := make(map[string]string, len(recs))
	for _, rec := range recs {
		value := renderedValue(rec.Type, rec.Fields)
		if value == "" {
			continue
		}
		want[fqdn(rec.Name, zone)] = value
	}
	if len(want) == 0 {
		return nil
	}

	trimmedZone := strings.TrimSuffix(strings.TrimSpace(zone), ".")
	taskID := ""
	if task.TaskID != nil {
		taskID = fmt.Sprint(task.TaskID)
	}
	taskStatus := task.Status
	deadline := time.Now().Add(c.presentTimeout)

	for {
		missing, detail := c.checkServed(ctx, trimmedZone, want)
		if len(missing) == 0 {
			if c.settleDelay > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(c.settleDelay):
				}
			}
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("dreamhost: %v not visible in DNS for zone %q within %s (%s; task %s last %s)",
				missing, trimmedZone, c.presentTimeout, detail, taskID, taskStatus)
		}

		// The task is only useful as an early failure signal.
		if taskID != "" {
			var current apiTask
			if err := c.doJSON(ctx, http.MethodGet, c.baseURL+"/tasks/"+url.PathEscape(taskID), nil, "", &current); err == nil {
				taskStatus = current.Status
				switch current.Status {
				case "failure", "died", "killed", "canceled":
					return fmt.Errorf("dreamhost: task %s ended as %s; %v were never visible in DNS for zone %q",
						taskID, current.Status, missing, trimmedZone)
				}
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.presentInterval):
		}
	}
}

// checkServed reports which records are not yet visible everywhere they need
// to be, with a description of what each server actually answered.
func (c *client) checkServed(ctx context.Context, zone string, want map[string]string) ([]string, string) {
	var (
		missing []string
		detail  strings.Builder
	)
	for name, value := range want {
		byNS, err := c.lookupAuth.TXTByNS(ctx, zone, name)
		if err != nil {
			missing = append(missing, name)
			fmt.Fprintf(&detail, "%s: authoritative lookup failed (%v); ", name, err)
			continue
		}
		var lagging []string
		for server, values := range byNS {
			if !servesValue(values, value) {
				lagging = append(lagging, fmt.Sprintf("%s=%v", server, values))
			}
		}
		if len(lagging) > 0 {
			missing = append(missing, name)
			fmt.Fprintf(&detail, "%s: nameservers not serving it: %s; ", name, strings.Join(lagging, " "))
			continue
		}

		byResolver, err := c.lookupPublic.TXTViaResolvers(ctx, name)
		if err != nil {
			missing = append(missing, name)
			fmt.Fprintf(&detail, "%s: public lookup failed (%v); ", name, err)
			continue
		}
		var (
			seen  bool
			blind []string
		)
		for resolver, values := range byResolver {
			if servesValue(values, value) {
				seen = true
			} else {
				blind = append(blind, fmt.Sprintf("%s=%v", resolver, values))
			}
		}
		if !seen {
			missing = append(missing, name)
			fmt.Fprintf(&detail, "%s: no public resolver serving it: %s; ", name, strings.Join(blind, " "))
		}
	}
	return missing, detail.String()
}

func servesValue(values []string, want string) bool {
	want = strings.TrimSpace(want)
	for _, value := range values {
		if strings.TrimSpace(strings.Trim(value, `"`)) == want {
			return true
		}
	}
	return false
}

// fqdn turns a libdns-style relative name back into a queryable name.
func fqdn(name, zone string) string {
	zone = strings.TrimSuffix(strings.TrimSpace(zone), ".")
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || name == "@" {
		return zone
	}
	if strings.HasSuffix(strings.ToLower(name), "."+strings.ToLower(zone)) {
		return name
	}
	return name + "." + zone
}

// deleteRecords removes records and waits for the change to take effect.
func (c *client) deleteRecords(ctx context.Context, zone string, recs []apiRecordDelete) error {
	endpoint := c.dnsURL(zone)
	if len(recs) == 1 {
		var task apiTask
		if err := c.doJSON(ctx, http.MethodDelete, endpoint, map[string]any{"record": recs[0]}, idempotencyKey(), &task); err != nil {
			return err
		}
		err := c.awaitTask(ctx, task)
		if err == nil {
			return nil
		}
		return c.settlePendingTask(ctx, zone, err, checksFromDeletes(recs), false)
	}
	// The v1 delete endpoint takes one record per request; issue them in order.
	for _, rec := range recs {
		var task apiTask
		if err := c.doJSON(ctx, http.MethodDelete, endpoint, map[string]any{"record": rec}, idempotencyKey(), &task); err != nil {
			return err
		}
		err := c.awaitTask(ctx, task)
		if err == nil {
			continue
		}
		if serr := c.settlePendingTask(ctx, zone, err, []recordCheck{checkFromDelete(rec)}, false); serr != nil {
			return serr
		}
	}
	return nil
}

// settlePendingTask decides what to do when DreamHost's task never left the
// scheduled state: if the zone already shows the requested state, the write
// landed and the task record is simply lagging (observed in production), so
// the caller can proceed; otherwise surface the original task error.
func (c *client) settlePendingTask(ctx context.Context, zone string, taskErr error, checks []recordCheck, present bool) error {
	pending := taskPendingError{}
	if !errors.As(taskErr, &pending) {
		return taskErr
	}
	if err := c.verifyZoneState(ctx, zone, checks, present); err != nil {
		return fmt.Errorf("%w; and %v", taskErr, err)
	}
	return nil
}

// recordCheck is one (name, type, value) state expected in the zone.
type recordCheck struct {
	name  string
	typ   string
	value string
}

func checkFromDelete(rec apiRecordDelete) recordCheck {
	return recordCheck{name: rec.Name, typ: rec.Type, value: rec.Value}
}

func checksFromDeletes(recs []apiRecordDelete) []recordCheck {
	checks := make([]recordCheck, 0, len(recs))
	for _, rec := range recs {
		checks = append(checks, checkFromDelete(rec))
	}
	return checks
}

func checksFromInputs(recs []apiRecordInput) []recordCheck {
	checks := make([]recordCheck, 0, len(recs))
	for _, rec := range recs {
		checks = append(checks, recordCheck{
			name:  rec.Name,
			typ:   rec.Type,
			value: renderedValue(rec.Type, rec.Fields),
		})
	}
	return checks
}

// verifyZoneState gives the zone a short grace period to show the requested
// state, then reports which records are still not in that state.
func (c *client) verifyZoneState(ctx context.Context, zone string, checks []recordCheck, present bool) error {
	if len(checks) == 0 {
		return nil
	}
	deadline := time.Now().Add(c.verifyTimeout)
	for {
		existing, err := c.listRecords(ctx, zone)
		if err != nil {
			return fmt.Errorf("checking zone state: %w", err)
		}
		missing := make([]recordCheck, 0, len(checks))
		for _, check := range checks {
			if holds(existing, zone, check.name, check.typ, check.value) == present {
				continue
			}
			missing = append(missing, check)
		}
		if len(missing) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			want := "present"
			if !present {
				want = "absent"
			}
			return fmt.Errorf("records %v are not %s in zone %q", missing, want, zone)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// awaitTask polls GET /v1/tasks/{id} until the task leaves the scheduled state.
// DNS writes are asynchronous, so a 202 alone does not mean the record exists.
func (c *client) awaitTask(ctx context.Context, task apiTask) error {
	if task.TaskID == nil || fmt.Sprint(task.TaskID) == "" {
		if task.Status == "success" || task.Status == "" {
			return nil
		}
		return fmt.Errorf("dreamhost: task %q with no id", task.Status)
	}
	id := fmt.Sprint(task.TaskID)
	deadline := time.Now().Add(c.taskTimeout)
	for {
		var current apiTask
		if err := c.doJSON(ctx, http.MethodGet, c.baseURL+"/tasks/"+url.PathEscape(id), nil, "", &current); err != nil {
			return err
		}
		switch current.Status {
		case "success":
			return nil
		case "scheduled", "":
			// keep polling
		default: // failure, died, killed, canceled
			return fmt.Errorf("dreamhost: task %s ended as %s", id, current.Status)
		}
		if time.Now().After(deadline) {
			return taskPendingError{taskID: id, after: c.taskTimeout}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.taskInterval):
		}
	}
}

// doJSON performs a request with bearer auth, idempotency key for writes, and
// bounded retries on 429/5xx and transport errors.
func (c *client) doJSON(ctx context.Context, method, endpoint string, body any, idem string, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("dreamhost: encoding request: %w", err)
		}
	}

	var lastErr error
	for attempt := range c.attempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(c.backoff(ctx, attempt, lastErr)):
			}
		}

		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
		if err != nil {
			return fmt.Errorf("dreamhost: building request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("dreamhost: %s %s: %w", method, endpoint, err)
			continue // transport error: safe to retry, the idempotency key guards writes
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if readErr != nil {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("dreamhost: reading %s %s response: %w", method, endpoint, readErr)
			continue
		}
		_ = resp.Body.Close()

		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			if out == nil || len(raw) == 0 {
				return nil
			}
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("dreamhost: decoding %s %s response: %w", method, endpoint, err)
			}
			return nil
		case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
			return describeAPIError(method, endpoint, resp.StatusCode, raw,
				"the API key was rejected; old DreamHost keys no longer work and the key needs the DNS scope set to Full Access")
		case resp.StatusCode == http.StatusNotFound:
			return describeAPIError(method, endpoint, resp.StatusCode, raw,
				"zone not found; the domain must have DreamHost-hosted DNS")
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			lastErr = describeAPIError(method, endpoint, resp.StatusCode, raw, "")
			if wait := retryAfter(resp.Header.Get("Retry-After")); wait > 0 && wait <= 10*time.Second {
				lastErr = retryAfterError{err: lastErr, after: wait}
			}
			continue
		default:
			return describeAPIError(method, endpoint, resp.StatusCode, raw, "")
		}
	}
	return lastErr
}

func (c *client) backoff(ctx context.Context, attempt int, last error) time.Duration {
	if rage, ok := last.(retryAfterError); ok && rage.after > 0 {
		return rage.after
	}
	base := c.retryBackoff * time.Duration(1<<uint(attempt-1))
	// jitter so a retried ACME challenge does not land on the same second twice
	return base + time.Duration(rand.Int64N(int64(base)/2+1))
}

type retryAfterError struct {
	err   error
	after time.Duration
}

func (e retryAfterError) Error() string { return e.err.Error() }
func (e retryAfterError) Unwrap() error { return e.err }

// idempotencyKey gives a write operation a stable key across retries, which
// the DreamHost API uses to avoid applying the same change twice. v1 requires
// an RFC 4122 UUID here: a hex string is rejected with
// {"code":"invalid_format","field":"Idempotency-Key","message":"Must be a valid UUID."}
func idempotencyKey() string {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		return "" // the API treats a missing key as "no idempotency requested"
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 1
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func retryAfter(value string) time.Duration {
	if value == "" {
		return 0
	}
	if secs, err := strconv.Atoi(value); err == nil {
		return time.Duration(secs) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil {
		if d := time.Until(when); d > 0 {
			return d
		}
	}
	return 0
}

func describeAPIError(method, endpoint string, status int, raw []byte, hint string) error {
	var apiErr apiError
	if err := json.Unmarshal(raw, &apiErr); err == nil && apiErr.Code != "" {
		if status == http.StatusTooManyRequests && apiErr.Code == "" {
			apiErr.Code = "rate_limited"
		}
		if hint != "" {
			return fmt.Errorf("%w — %s", apiErr, hint)
		}
		return apiErr
	}
	msg := strings.TrimSpace(string(raw))
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	err := fmt.Errorf("dreamhost: %s %s: HTTP %d: %s", method, endpoint, status, msg)
	if hint != "" {
		return fmt.Errorf("%w — %s", err, hint)
	}
	return err
}
