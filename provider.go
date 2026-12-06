// Package dreamhost facilitates DNS record manipulation with DreamHost.
//
// It speaks the DreamHost API v1 (https://developers.dreamhost.com), which
// replaced the legacy api.dreamhost.com/<cmd>.cmd API that DreamHost retired
// on 2026-11-22. Authentication is a bearer token: a key created on the
// panel's API Keys page with the DNS scope set to Full Access. Keys minted for
// the old API are rejected.
//
// DNS writes are asynchronous on DreamHost: the API answers 202 with a task
// id, and the record only exists once that task reports success. Every write
// here polls the task before returning, so callers such as an ACME DNS-01
// solver can start validation as soon as the call returns. Global TTLs are
// managed by the DreamHost panel, so [libdns.Record] TTLs are sent as-is where
// the API accepts them and otherwise ignored; GetRecords returns TTL 0.
package dreamhost

import (
	"context"
	"os"
	"strings"
	"sync"

	"go.uber.org/zap"

	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with DreamHost.
type Provider struct {
	// APIKey is a DreamHost panel API key with the DNS scope set to
	// Full Access (panel → API Keys). Required.
	APIKey string `json:"api_key,omitempty"`

	// Logger is optional; without one, nothing is logged.
	Logger *zap.Logger

	client  *client
	initErr error
	once    sync.Once
	mutex   sync.Mutex // DreamHost applies writes asynchronously; serialize them
}

// init builds the API client once so a Caddy module can be provisioned before
// the first DNS call.
func (p *Provider) init() error {
	p.once.Do(func() {
		if p.client != nil {
			// A client was supplied directly (tests); use it as-is.
			return
		}
		// Test hook: point the client at a mock API.
		base := strings.TrimSpace(os.Getenv("DREAMHOST_API_BASE"))
		client, err := newClient(p.APIKey, base)
		p.client, p.initErr = client, err
	})
	return p.initErr
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	if err := p.init(); err != nil {
		return nil, err
	}

	apiRecords, err := p.client.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}

	records := make([]libdns.Record, 0, len(apiRecords))
	for _, apiRecord := range apiRecords {
		record, err := recordFromAPI(apiRecord, zone)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// AppendRecords adds records to the zone and returns the records that were
// added. It never changes existing records.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}
	if err := p.init(); err != nil {
		return nil, err
	}

	p.mutex.Lock()
	defer p.mutex.Unlock()

	inputs, created, err := p.inputsFor(ctx, zone, records, false)
	if err != nil {
		return nil, err
	}
	if len(inputs) == 0 {
		return created, nil
	}

	p.getLogger().Info("[dreamhost] Creating DNS records", zap.String("zone", zone), zap.Any("records", inputs))
	if err := p.client.createRecords(ctx, zone, inputs); err != nil {
		return nil, err
	}
	return created, nil
}

// SetRecords sets the records in the zone, creating or updating them so that
// each (name, type) pair in the input holds exactly the records given.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}
	if err := p.init(); err != nil {
		return nil, err
	}

	p.mutex.Lock()
	defer p.mutex.Unlock()

	// Delete every existing record that shares a (name, type) with the input
	// but is not identical to it, then create what is still missing. DreamHost
	// has no atomic replace, and ACME care about the end state, not the path.
	existing, err := p.client.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}

	var toDelete []apiRecordDelete
	var toCreate []apiRecordInput
	var settled []libdns.Record
	for _, record := range records {
		fields, value, err := fieldsFromRecord(record)
		if err != nil {
			return nil, err
		}
		name := dhName(rrOf(record).Name, zone)
		typ := strings.ToUpper(rrOf(record).Type)

		seen := false
		for _, apiRecord := range existing {
			if !strings.EqualFold(libdnsName(apiRecord.Name, zone), name) || !strings.EqualFold(apiRecord.Type, typ) {
				continue
			}
			if strings.TrimSpace(apiRecord.Value) == strings.TrimSpace(value) {
				seen = true
				continue
			}
			toDelete = append(toDelete, apiRecordDelete{
				Name: dhName(apiRecord.Name, zone), Type: apiRecord.Type, Value: apiRecord.Value,
			})
		}
		if !seen {
			toCreate = append(toCreate, apiRecordInput{Name: name, Type: typ, Fields: fields})
		}
		settled = append(settled, record)
	}

	if len(toDelete) > 0 {
		p.getLogger().Info("[dreamhost] Replacing DNS records", zap.String("zone", zone), zap.Any("records", toDelete))
		if err := p.client.deleteRecords(ctx, zone, toDelete); err != nil {
			return nil, err
		}
	}
	if len(toCreate) > 0 {
		p.getLogger().Info("[dreamhost] Creating DNS records", zap.String("zone", zone), zap.Any("records", toCreate))
		if err := p.client.createRecords(ctx, zone, toCreate); err != nil {
			return nil, err
		}
	}

	return settled, nil
}

// DeleteRecords deletes the records from the zone if they exist and match
// exactly, and returns only those that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}
	if err := p.init(); err != nil {
		return nil, err
	}

	p.mutex.Lock()
	defer p.mutex.Unlock()

	existing, err := p.client.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}

	var toDelete []apiRecordDelete
	var deleted []libdns.Record
	for _, record := range records {
		wantName := dhName(rrOf(record).Name, zone)
		wantType := strings.ToUpper(rrOf(record).Type)
		wantValue := rrOf(record).Data
		_, value, ferr := fieldsFromRecord(record)
		if ferr == nil && wantValue == "" {
			wantValue = value
		}

		for _, apiRecord := range existing {
			if !strings.EqualFold(dhName(apiRecord.Name, zone), wantName) {
				continue
			}
			if wantType != "" && !strings.EqualFold(apiRecord.Type, wantType) {
				continue
			}
			if wantValue != "" && strings.TrimSpace(apiRecord.Value) != strings.TrimSpace(wantValue) {
				continue
			}
			converted, cerr := recordFromAPI(apiRecord, zone)
			if cerr != nil {
				return nil, cerr
			}
			toDelete = append(toDelete, apiRecordDelete{
				Name: dhName(apiRecord.Name, zone), Type: apiRecord.Type, Value: apiRecord.Value,
			})
			deleted = append(deleted, converted)
		}
	}

	if len(toDelete) == 0 {
		return nil, nil
	}

	p.getLogger().Info("[dreamhost] Deleting DNS records", zap.String("zone", zone), zap.Any("records", toDelete))
	if err := p.client.deleteRecords(ctx, zone, toDelete); err != nil {
		return nil, err
	}
	return deleted, nil
}

// inputsFor turns records into API inputs, skipping ones the zone already
// holds when dedupe is requested.
func (p *Provider) inputsFor(ctx context.Context, zone string, records []libdns.Record, dedupe bool) ([]apiRecordInput, []libdns.Record, error) {
	var existing []apiRecord
	if dedupe {
		var err error
		if existing, err = p.client.listRecords(ctx, zone); err != nil {
			return nil, nil, err
		}
	}

	var inputs []apiRecordInput
	var created []libdns.Record
	for _, record := range records {
		fields, value, err := fieldsFromRecord(record)
		if err != nil {
			return nil, nil, err
		}
		name := dhName(rrOf(record).Name, zone)
		typ := strings.ToUpper(rrOf(record).Type)

		if dedupe {
			if holds(existing, zone, name, typ, value) {
				created = append(created, record)
				continue
			}
		}
		inputs = append(inputs, apiRecordInput{Name: name, Type: typ, Fields: fields})
		created = append(created, record)
	}
	return inputs, created, nil
}

func holds(existing []apiRecord, zone, name, typ, value string) bool {
	for _, apiRecord := range existing {
		if strings.EqualFold(dhName(apiRecord.Name, zone), name) &&
			strings.EqualFold(apiRecord.Type, typ) &&
			strings.TrimSpace(apiRecord.Value) == strings.TrimSpace(value) {
			return true
		}
	}
	return false
}

// rrOf reads the opaque RR form of any libdns record.
func rrOf(record libdns.Record) libdns.RR { return record.RR() }

func (p *Provider) getLogger() *zap.Logger {
	if p.Logger == nil {
		return zap.NewNop()
	}
	return p.Logger
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
