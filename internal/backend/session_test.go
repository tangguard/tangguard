package backend

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tangguard/tangguard/internal/storage"
)

const hello = `{"type":"hello","version":1,"capabilities":[]}`
const ready = `{"type":"ready"}`

func (w wire) failure(t *testing.T, code string, status uint16) {
	t.Helper()
	got := w.receive(t, 0x81)
	if string(got) != `{"type":"error","code":"`+code+`"}` {
		t.Fatalf("expected %s, got %q", code, got)
	}
	w.closed(t, status)
}

func (w wire) welcome(t *testing.T, x fixture) string {
	t.Helper()
	state, err := x.s.Backends(x.f)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(w.receive(t, 0x81), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"type": `"welcome"`, "version": "1", "capabilities": "[]",
		"installation_id": `"` + state.Info.InstanceID + `"`, "backend_id": `"` + state.ByAlias["home"].ID + `"`}
	if len(m) != 6 {
		t.Fatal("unexpected welcome fields")
	}
	for k, v := range want {
		if string(m[k]) != v {
			t.Fatal("invalid welcome", k)
		}
	}
	var id string
	if json.Unmarshal(m["session_id"], &id) != nil {
		t.Fatal("missing session id")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(b) != 16 || len(id) != 22 {
		t.Fatal("invalid session id")
	}
	return id
}

func payload(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return []byte(text)
	}
	var spec struct {
		Text, Hex string
		Pad       int
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Hex != "" {
		b, err := hex.DecodeString(spec.Hex)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return append([]byte(spec.Text), bytes.Repeat([]byte(" "), spec.Pad-len(spec.Text))...)
}

func (w wire) fixtureText(t *testing.T, raw json.RawMessage) {
	t.Helper()
	data := payload(t, raw)
	if len(data) > 65535 {
		w.send(t, 1, data[:32768])
		w.send(t, 0x80, data[32768:])
	} else {
		w.send(t, 0x81, data)
	}
}

// Replay every single-step client rejection in the current-pin hello
// phase from the public corpus, including the raw non-JSON payloads.
func TestGreetingCorpus(t *testing.T) {
	b, err := os.ReadFile("../../testdata/protocol/v1/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Inputs      map[string]json.RawMessage
		Transcripts map[string]struct {
			Start string
			Steps [][]any
		}
	}
	if err := json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, tc := range corpus.Transcripts {
		if tc.Start != "" || len(tc.Steps) != 1 {
			continue
		}
		step := tc.Steps[0]
		if step[0] != "client" || step[2] != "closed" {
			continue
		}
		n++
		t.Run(name, func(t *testing.T) {
			x, c, _ := running(t, nil)
			w := x.connect(t, c).upgrade(t, request, 101)
			w.fixtureText(t, corpus.Inputs[step[1].(string)])
			status := uint16(step[4].(float64))
			if status == 1007 || status == 1009 || name == "error-detail" {
				w.closed(t, status)
			} else {
				w.failure(t, step[3].(string), status)
			}
		})
	}
	if n < 24 {
		t.Fatal("missing rejection fixtures", n)
	}
	for _, name := range []string{"hello", "all", "observe", "cache", "miss", "limit"} {
		t.Run(name, func(t *testing.T) {
			x, c, _ := running(t, nil)
			w := x.connect(t, c).upgrade(t, request, 101)
			w.fixtureText(t, corpus.Inputs[name])
			w.welcome(t, x)
			w.send(t, 0x81, []byte(ready))
			w.send(t, 0x81, []byte(ready))
			w.failure(t, "unexpected_message", 1002)
		})
	}
	for _, name := range []string{"welcome", "hello", "synced", "approvals"} {
		t.Run("unexpected-"+name, func(t *testing.T) {
			x, c, _ := running(t, nil)
			w := x.connect(t, c).upgrade(t, request, 101)
			w.fixtureText(t, corpus.Inputs["hello"])
			w.welcome(t, x)
			w.fixtureText(t, corpus.Inputs[name])
			w.failure(t, "unexpected_message", 1002)
		})
	}
}

func TestSessionLifetime(t *testing.T) {
	x, c, _ := running(t, nil)
	w := x.connect(t, c).upgrade(t, request, 101)
	w.send(t, 0x81, []byte(hello))
	first := w.welcome(t, x)
	w.send(t, 0x81, []byte(ready))
	x.connect(t, c).upgrade(t, request, 409)
	w.send(t, 0x81, []byte(`{"type":"error","code":"internal_error"}`))
	w.closed(t, 1011)
	if _, err := w.br.ReadByte(); err == nil {
		t.Fatal("expected disconnect")
	}
	w = x.connect(t, c).upgrade(t, request, 101)
	w.send(t, 0x81, []byte(hello))
	if w.welcome(t, x) == first {
		t.Fatal("session id reused")
	}
	x.change(t, "suspend")
	w.failure(t, "access_lost", 1008)
}

func TestSessionDeadlines(t *testing.T) {
	for _, name := range []string{"no hello", "late ready", "pipelined", "active"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := newStream()
				s.peer.owner = new(storage.BackendSession)
				s.peer.check = func() error { return nil }
				go establish(ctx, s)
				if name == "no hello" {
					time.Sleep(5 * time.Second)
					if (<-s.end).report != "timeout" {
						t.Fatal("greeting deadline")
					}
					return
				}
				s.in <- incoming{[]byte(hello), s.start, s.start}
				out := <-s.out
				time.Sleep(2 * time.Second)
				out.written <- time.Now()
				switch name {
				case "late ready":
					time.Sleep(28 * time.Second)
					s.in <- incoming{[]byte(ready), time.Now(), time.Now()}
					if (<-s.end).report != "timeout" {
						t.Fatal("extended deadline")
					}
				case "pipelined":
					s.in <- incoming{[]byte(ready), s.start, time.Now()}
					if (<-s.end).report != "unexpected_message" {
						t.Fatal("early ready accepted")
					}
				case "active":
					s.in <- incoming{[]byte(ready), time.Now(), time.Now()}
					synctest.Wait()
					time.Sleep(time.Minute)
					synctest.Wait()
					select {
					case <-s.end:
						t.Fatal("expired active session")
					default:
					}
					s.in <- incoming{[]byte(ready), time.Now(), time.Now()}
					if (<-s.end).report != "unexpected_message" {
						t.Fatal("repeat ready accepted")
					}
				}
			})
		})
	}
}
