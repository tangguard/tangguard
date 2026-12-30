// Package protocol defines the application messages carried by tangguard.v1.
package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"regexp"
	"strings"
)

type Code string

const (
	Invalid            Code = "invalid_message"
	Unsupported        Code = "unsupported_version"
	Unexpected         Code = "unexpected_message"
	Timeout            Code = "timeout"
	AccessLost         Code = "access_lost"
	CredentialMismatch Code = "credential_mismatch"
	Overloaded         Code = "overloaded"
	Internal           Code = "internal_error"
)

func (c Code) Status() int {
	switch c {
	case Unsupported, Unexpected:
		return 1002
	case Invalid, Timeout, AccessLost, CredentialMismatch:
		return 1008
	case Overloaded:
		return 1013
	case Internal:
		return 1011
	}
	return 0
}

func (c Code) Frame() []byte {
	b, _ := json.Marshal(struct {
		Type string `json:"type"`
		Code Code   `json:"code"`
	}{"error", c})
	return b
}

type Welcome struct {
	Type         string   `json:"type"`
	Version      int      `json:"version"`
	Installation string   `json:"installation_id"`
	Backend      string   `json:"backend_id"`
	Session      string   `json:"session_id"`
	Capabilities []string `json:"capabilities"`
}

// jsontext rejects duplicate decoded names and malformed Unicode (including
// unpaired surrogate escapes) before the ordinary decoder can repair them.
// Only decode a bounded, single object. Keep numbers exact and field names
// case sensitive; ordinary struct decoding accepts case-insensitive matches.
func object(raw []byte) map[string]any {
	if len(raw) > 65536 {
		return nil
	}
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	if d.PeekKind() != '{' {
		return nil
	}
	for {
		t, err := d.ReadToken()
		if err != nil || t.Kind() == '0' && strings.ContainsAny(t.String(), "-+.Ee") {
			return nil
		}
		if d.StackDepth() > 16 {
			return nil
		}
		if d.StackDepth() == 0 {
			break
		}
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return nil
	}
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&fields) != nil {
		return nil
	}
	return fields
}

func encoded(value any, n int) bool {
	s, ok := value.(string)
	if !ok || len(s) != base64.RawURLEncoding.EncodedLen(n) {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == n
}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func greeting(m map[string]any) Code {
	if v, ok := m["version"].(json.Number); !ok {
		return Invalid
	} else if v != "1" {
		return Unsupported
	}
	caps, ok := m["capabilities"].([]any)
	if !ok || len(caps) > 3 {
		return Invalid
	}
	var observe, approval, bounded bool
	for _, capability := range caps {
		switch capability {
		case "observe":
			if observe {
				return Invalid
			}
			observe = true
		case "approval":
			if approval {
				return Invalid
			}
			approval = true
		case "bounded-grant":
			if bounded {
				return Invalid
			}
			bounded = true
		default:
			return Invalid
		}
	}
	if bounded && !approval {
		return Invalid
	}
	tag, cached := m["inventory_etag"]
	if cached && (!observe || !encoded(tag, 32)) {
		return Invalid
	}
	count := 3
	if cached {
		count++
	}
	if m["type"] == "welcome" {
		count += 3
		id, _ := m["installation_id"].(string)
		if !uuid.MatchString(id) || !encoded(m["backend_id"], 16) || !encoded(m["session_id"], 16) {
			return Invalid
		}
		if observe {
			count += 2
			stream, _ := m["stream_id"].(string)
			cursor, ok := m["current_event_id"].(json.Number)
			if !cached || !uuid.MatchString(stream) || !ok {
				return Invalid
			}
			if _, err := cursor.Int64(); err != nil {
				return Invalid
			}
		}
	}
	if len(m) != count {
		return Invalid
	}
	return ""
}

// Client validates the foundation messages in the current receive phase.
// An empty expected type means active with no negotiated operations.
// Never answer a peer error with another error, even for an invalid code.
func Client(raw []byte, expected string) (failure Code, silent bool) {
	m := object(raw)
	kind, _ := m["type"].(string)
	switch kind {
	case "hello", "welcome":
		if c := greeting(m); c != "" {
			return c, false
		}
	case "ready", "devices.synced", "approvals.synced":
		if len(m) != 1 {
			return Invalid, false
		}
	case "error":
		code, _ := m["code"].(string)
		if len(m) != 2 || Code(code).Status() == 0 {
			return Invalid, true
		}
		return Code(code), true
	case "approval.decision", "approval.dispatched", "approval.review", "approval.result", "approval.withdrawn",
		"device", "device.added", "device.updated", "device.removed", "device.maintenance",
		"events.subscribe", "events.unsubscribe", "events.result", "event", "event.gap",
		"renewal.request", "renewal.csr", "renewal.issued", "renewal.confirm", "renewal.confirmed", "trust.update", "trust.acknowledge":
		// No presenter, subscription, renewal or trust exchange is open.
		return Unexpected, false
	default:
		return Invalid, false
	}
	if kind != expected {
		return Unexpected, false
	}
	return "", false
}
