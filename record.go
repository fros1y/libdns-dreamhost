package dreamhost

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/libdns/libdns"
)

// DreamHost API v1 keys records by a relative name ( "@" for the zone apex)
// and a per-type "fields" object. libdns records are also relative to the
// zone, so the name mapping is nearly a pass-through.

// dhName converts a libdns record name to the relative name DreamHost wants.
func dhName(name, zone string) string {
	n := strings.TrimSuffix(strings.TrimSpace(name), ".")
	z := strings.TrimSuffix(zone, ".")
	if n == "" || n == "@" {
		return "@"
	}
	// Tolerate a fully-qualified name sneaking in.
	if strings.EqualFold(n, z) {
		return "@"
	}
	if len(n) > len(z)+1 && strings.EqualFold(n[len(n)-len(z)-1:], "."+z) {
		return n[:len(n)-len(z)-1]
	}
	return n
}

// libdnsName converts a DreamHost record name to a libdns relative name.
func libdnsName(name, zone string) string {
	n := strings.TrimSuffix(strings.TrimSpace(name), ".")
	z := strings.TrimSuffix(zone, ".")
	if n == "" || n == "@" {
		return "@"
	}
	if strings.EqualFold(n, z) {
		return "@"
	}
	if len(n) > len(z)+1 && strings.EqualFold(n[len(n)-len(z)-1:], "."+z) {
		return n[:len(n)-len(z)-1]
	}
	return n
}

// fieldsFromRecord renders a libdns record into DreamHost's typed fields plus
// the flat value string the DELETE endpoint matches on.
func fieldsFromRecord(rec libdns.Record) (fields map[string]any, value string, err error) {
	switch r := rec.(type) {
	case libdns.TXT:
		return map[string]any{"content": r.Text}, r.Text, nil
	case libdns.Address:
		ip := r.IP.String()
		return map[string]any{"ip": ip}, ip, nil
	case libdns.CNAME:
		return map[string]any{"content": r.Target}, r.Target, nil
	case libdns.NS:
		return map[string]any{"content": r.Target}, r.Target, nil
	case libdns.MX:
		return map[string]any{"priority": r.Preference, "content": r.Target},
			fmt.Sprintf("%d %s", r.Preference, r.Target), nil
	case libdns.SRV:
		return map[string]any{
			"priority": r.Priority,
			"weight":   r.Weight,
			"port":     r.Port,
			"content":  r.Target,
		}, fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, r.Target), nil
	case libdns.CAA:
		return map[string]any{"flag": r.Flags, "tag": r.Tag, "value": r.Value},
			fmt.Sprintf("%d %s %q", r.Flags, r.Tag, r.Value), nil
	case libdns.ServiceBinding:
		if r.Priority == 0 { // ALIAS-style binding
			return map[string]any{"content": r.Target}, r.Target, nil
		}
		return nil, "", fmt.Errorf("dreamhost: SVCB/HTTPS records are not supported by the DreamHost API")
	}

	// Fall back to the opaque RR form for types without a libdns struct
	// (PTR, for instance) and for callers that hand over RR values.
	rr := rec.RR()
	data := rr.Data
	switch strings.ToUpper(rr.Type) {
	case "A", "AAAA":
		return map[string]any{"ip": data}, data, nil
	case "TXT":
		text := strings.Trim(data, `"`)
		return map[string]any{"content": text}, text, nil
	case "CNAME", "ALIAS", "NS", "PTR":
		return map[string]any{"content": data}, data, nil
	case "MX":
		precedence, target, ok := strings.Cut(data, " ")
		if !ok {
			return nil, "", fmt.Errorf("dreamhost: cannot parse MX value %q", data)
		}
		pref, perr := strconv.ParseUint(precedence, 10, 16)
		if perr != nil {
			return nil, "", fmt.Errorf("dreamhost: cannot parse MX preference in %q: %w", data, perr)
		}
		return map[string]any{"priority": uint16(pref), "content": target}, data, nil
	case "SRV":
		priority, weight, port, target := "", "", "", ""
		if fields := strings.Fields(data); len(fields) == 4 {
			priority, weight, port, target = fields[0], fields[1], fields[2], fields[3]
		} else {
			return nil, "", fmt.Errorf("dreamhost: cannot parse SRV value %q", data)
		}
		p, perr := strconv.ParseUint(priority, 10, 16)
		w, werr := strconv.ParseUint(weight, 10, 16)
		pp, perr2 := strconv.ParseUint(port, 10, 16)
		if perr != nil || werr != nil || perr2 != nil {
			return nil, "", fmt.Errorf("dreamhost: cannot parse SRV value %q", data)
		}
		return map[string]any{
			"priority": uint16(p), "weight": uint16(w), "port": uint16(pp), "content": target,
		}, data, nil
	default:
		return nil, "", fmt.Errorf("dreamhost: unsupported record type %q", rr.Type)
	}
}

// recordFromAPI converts a DreamHost record to the matching libdns struct so
// that GetRecords returns the concrete types libdns callers expect.
func recordFromAPI(rec apiRecord, zone string) (libdns.Record, error) {
	name := libdnsName(rec.Name, zone)
	typ := strings.ToUpper(rec.Type)

	switch typ {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(fieldString(rec.Fields, "ip", rec.Value))
		if err != nil {
			return nil, fmt.Errorf("dreamhost: bad %s record %q: %w", typ, rec.Value, err)
		}
		return libdns.Address{Name: name, IP: ip}, nil
	case "TXT":
		text := fieldString(rec.Fields, "content", rec.Value)
		return libdns.TXT{Name: name, Text: strings.Trim(text, `"`)}, nil
	case "CNAME":
		return libdns.CNAME{Name: name, Target: fieldString(rec.Fields, "content", rec.Value)}, nil
	case "NS":
		return libdns.NS{Name: name, Target: fieldString(rec.Fields, "content", rec.Value)}, nil
	case "ALIAS":
		return libdns.ServiceBinding{Name: name, Priority: 0, Target: fieldString(rec.Fields, "content", rec.Value)}, nil
	case "MX":
		target := fieldString(rec.Fields, "content", "")
		precedence := fieldNumber(rec.Fields, "priority")
		if target == "" || precedence == 0 {
			// Fall back to the rendered value: "<preference> <target>".
			head, tail, ok := strings.Cut(rec.Value, " ")
			if !ok {
				return nil, fmt.Errorf("dreamhost: bad MX record %q", rec.Value)
			}
			parsed, perr := strconv.ParseUint(head, 10, 16)
			if perr != nil {
				return nil, fmt.Errorf("dreamhost: bad MX preference in %q: %w", rec.Value, perr)
			}
			target, precedence = tail, uint64(parsed)
		}
		return libdns.MX{Name: name, Preference: uint16(precedence), Target: target}, nil
	case "SRV":
		target := fieldString(rec.Fields, "content", "")
		priority, weight, port := fieldNumber(rec.Fields, "priority"), fieldNumber(rec.Fields, "weight"), fieldNumber(rec.Fields, "port")
		if target == "" || port == 0 {
			fields := strings.Fields(rec.Value)
			if len(fields) != 4 {
				return nil, fmt.Errorf("dreamhost: bad SRV record %q", rec.Value)
			}
			p, _ := strconv.ParseUint(fields[0], 10, 16)
			w, _ := strconv.ParseUint(fields[1], 10, 16)
			pp, _ := strconv.ParseUint(fields[2], 10, 16)
			target, priority, weight, port = fields[3], p, w, pp
		}
		return libdns.SRV{
			Name: name, Priority: uint16(priority), Weight: uint16(weight), Port: uint16(port), Target: target,
		}, nil
	case "CAA":
		tag := fieldString(rec.Fields, "tag", "")
		value := fieldString(rec.Fields, "value", "")
		flag := fieldNumber(rec.Fields, "flag")
		if tag == "" {
			fields := strings.Fields(rec.Value)
			if len(fields) >= 2 {
				f, _ := strconv.ParseUint(fields[0], 10, 8)
				flag, tag, value = f, fields[1], strings.Trim(strings.Join(fields[2:], " "), `"`)
			}
		}
		return libdns.CAA{Name: name, Flags: uint8(flag), Tag: tag, Value: value}, nil
	default:
		return libdns.RR{Name: name, Type: typ, Data: rec.Value}, nil
	}
}

// renderedValue rebuilds DreamHost's flat "value" rendering from a typed
// fields object, so a queued write can be matched against what GET
// /v1/dns/{domain} reports.
func renderedValue(typ string, fields map[string]any) string {
	switch strings.ToUpper(typ) {
	case "A", "AAAA":
		return fieldString(fields, "ip", "")
	case "MX":
		return fmt.Sprintf("%d %s", fieldNumber(fields, "priority"), fieldString(fields, "content", ""))
	case "SRV":
		return fmt.Sprintf("%d %d %d %s",
			fieldNumber(fields, "priority"), fieldNumber(fields, "weight"),
			fieldNumber(fields, "port"), fieldString(fields, "content", ""))
	case "CAA":
		return fmt.Sprintf("%d %s %q", fieldNumber(fields, "flag"), fieldString(fields, "tag", ""), fieldString(fields, "value", ""))
	default:
		return fieldString(fields, "content", "")
	}
}

func fieldString(fields map[string]any, key, fallback string) string {
	if v, ok := fields[key]; ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return fallback
}

func fieldNumber(fields map[string]any, key string) uint64 {
	switch v := fields[key].(type) {
	case float64:
		return uint64(v)
	case int:
		return uint64(v)
	case int64:
		return uint64(v)
	case json.Number:
		n, _ := strconv.ParseUint(string(v), 10, 64)
		return n
	case string:
		n, _ := strconv.ParseUint(v, 10, 64)
		return n
	}
	return 0
}
