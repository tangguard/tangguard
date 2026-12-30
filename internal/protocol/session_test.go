package protocol

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestGreetingPrecedence(t *testing.T) {
	for raw, want := range map[string]Code{
		`{"type":"hello","version":2,"extra":false}`:                                                               Unsupported,
		`{"type":"hello","version":99999999999999999999999999}`:                                                    Unsupported,
		`{"type":"hello","version":2,"extra":-1}`:                                                                  Invalid,
		`{"type":"hello","version":2,"extra":{"a":0,"\u0061":1}}`:                                                  Invalid,
		`{"type":"hello","version":1,"Capabilities":[]}`:                                                           Invalid,
		`{"type":"hello","version":1,"capabilities":[{}]}`:                                                         Invalid,
		`{"type":"hello","version":1,"capabilities":["approval","bounded-grant"]}`:                                 "",
		`{"type":"hello","version":1,"capabilities":["observe"],"inventory_etag":null}`:                            Invalid,
		`{"type":"ready","other":null}`:                                                                            Invalid,
		`{"type":"renewal.confirm","renewal_id":"AAAAAAAAAAAAAAAAAAAAAA","pin":"` + strings.Repeat("0", 64) + `"}`: Unexpected,
		`{"type":"hello","version":2,"x":` + strings.Repeat("[", 15) + strings.Repeat("]", 15) + `}`:               Unsupported,
		`{"type":"hello","version":2,"x":` + strings.Repeat("[", 16) + strings.Repeat("]", 16) + `}`:               Invalid,
	} {
		if got, silent := Client([]byte(raw), "hello"); got != want || silent {
			t.Errorf("%s: got %q want %q", raw, got, want)
		}
	}
}

func TestServerGreetingSchemaBeforeDirection(t *testing.T) {
	b, err := os.ReadFile("../../testdata/protocol/v1/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct{ Inputs map[string]json.RawMessage }
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]Code{
		"snapshot": Unexpected, "zero": Unexpected, "bounded": Unexpected, "responder": Unexpected,
		"missing-snapshot": Invalid, "bad-id": Invalid, "bad-uuid": Invalid, "leak": Invalid, "overflow": Invalid, "newline": Invalid,
	} {
		var raw string
		if err := json.Unmarshal(m.Inputs[name], &raw); err != nil {
			t.Fatal(err)
		}
		if got, _ := Client([]byte(raw), "ready"); got != want {
			t.Errorf("%s: got %q want %q", name, got, want)
		}
	}
}
