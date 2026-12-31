package backend

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/storage"
)

func (x fixture) connections(t *testing.T, alias string) map[string]string {
	t.Helper()
	r := storage.BackendRequest{Action: "list"}
	if alias != "" {
		r.Action = "show"
		r.Alias = alias
	}
	_, out, _, err := x.s.BackendAdmin(x.f, r)
	if err != nil {
		t.Fatal(err)
	}
	result := make(map[string]string)
	for _, b := range out.Registrations {
		result[b.Alias] = b.Connection
	}
	return result
}

func (x fixture) waitReady(t *testing.T, alias string) {
	t.Helper()
	// ready intentionally has no acknowledgement on the wire.
	deadline := time.Now().Add(2 * time.Second)
	for x.connections(t, alias)[alias] != "ready" {
		if !time.Now().Before(deadline) {
			t.Fatal("not ready", alias)
		}
		time.Sleep(time.Millisecond)
	}
}

func (x fixture) live(t *testing.T, c *tls.Config, id string) wire {
	t.Helper()
	w := x.connect(t, c).upgrade(t, request, 101)
	w.send(t, 0x81, []byte(hello))
	var greeting struct {
		ID string `json:"backend_id"`
	}
	if err := json.Unmarshal(w.receive(t, 0x81), &greeting); err != nil || greeting.ID != id {
		t.Fatal("wrong backend", err)
	}
	w.send(t, 0x81, []byte(ready))
	return w
}

func TestImmediateInvalidation(t *testing.T) {
	x, c, _ := running(t, nil)
	if x.connections(t, "home")["home"] != "disconnected" {
		t.Fatal("initial state")
	}
	state, err := x.s.Backends(x.f)
	if err != nil {
		t.Fatal(err)
	}
	id := state.ByAlias["home"].ID
	other, otherID := x.enrollAlias(t, "pair", "other")
	observer := x.live(t, other, otherID)
	x.waitReady(t, "other")
	w := x.connect(t, c).upgrade(t, request, 101)
	if x.connections(t, "")["home"] != "connecting" {
		t.Fatal("missing setup state")
	}
	w.send(t, 0x81, []byte(hello))
	w.welcome(t, x)
	if x.connections(t, "home")["home"] != "connecting" {
		t.Fatal("premature readiness")
	}
	w.send(t, 0x81, []byte(ready))
	x.waitReady(t, "home")

	// Do not acknowledge the old Close until the resumed credential has
	// completed a fresh handshake. Delayed cleanup must not evict it.
	x.change(t, "suspend")
	x.change(t, "resume")
	if x.connections(t, "home")["home"] != "disconnected" {
		t.Fatal("restored session")
	}
	next := x.live(t, c, id)
	x.waitReady(t, "home")
	w.failure(t, "access_lost", 1008)
	x.connect(t, c).upgrade(t, request, 409)
	replaced, _ := x.enroll(t, "replace")
	next.failure(t, "access_lost", 1008)
	w = x.live(t, replaced, id)
	x.waitReady(t, "home")
	x.change(t, "revoke")
	w.failure(t, "access_lost", 1008)
	restored, _ := x.enroll(t, "reactivate")
	if x.connections(t, "home")["home"] != "disconnected" {
		t.Fatal("reactivation restored session")
	}
	w = x.live(t, restored, id)
	x.waitReady(t, "home")
	x.change(t, "remove")
	w.failure(t, "access_lost", 1008)
	fresh, newID := x.enroll(t, "pair")
	if newID == id {
		t.Fatal("reused ID")
	}
	x.live(t, fresh, newID)
	x.waitReady(t, "home")
	rows := x.connections(t, "")
	if rows["home"] != "ready" || rows["other"] != "ready" {
		t.Fatal(rows)
	}
	observer.send(t, 0x89, []byte("still here"))
	if string(observer.receive(t, 0x8a)) != "still here" {
		t.Fatal("unrelated connection interrupted")
	}
}

func TestStalledClose(t *testing.T) {
	x, c, _ := running(t, nil)
	w := x.connect(t, c).upgrade(t, request, 101)
	w.send(t, 0x81, []byte(hello))
	w.welcome(t, x)
	w.send(t, 0x81, []byte(ready))
	x.waitReady(t, "home")
	x.change(t, "revoke")
	if x.connections(t, "home")["home"] != "disconnected" {
		t.Fatal("still connected")
	}
	w.receive(t, 0x81)
	w.receive(t, 0x88)
	// Never reply. The close handshake must not keep the socket alive.
	if _, err := w.br.ReadByte(); err == nil {
		t.Fatal("unexpected data after Close")
	} else if timeout, ok := err.(interface{ Timeout() bool }); ok && timeout.Timeout() {
		t.Fatal("stalled close not drained")
	}
}

// Run as a separately compiled test under scripts/dev session-check.
// The cgroup includes the client side and the disposable installation.
func TestSessionCapacity(t *testing.T) {
	if os.Getenv("TG_SESSION_CHECK") != "1" {
		t.Skip("requires isolated fixture")
	}
	read := func(name string) string {
		b, _ := os.ReadFile("/sys/fs/cgroup/" + name)
		return strings.TrimSpace(string(b))
	}
	cpu, mem, swap := read("cpu.max"), read("memory.max"), read("memory.swap.max")
	t.Logf("cpu.max=%q memory.max=%q swap.max=%q", cpu, mem, swap)
	limited := cpu == "100000 100000" && mem == "268435456" && swap == "0"
	if os.Getenv("GITHUB_ACTIONS") == "true" && !limited {
		t.Fatal("missing cgroup limits")
	}
	x, first, cancel := running(t, nil)
	state, err := x.s.Backends(x.f)
	if err != nil {
		t.Fatal(err)
	}
	clients := []*tls.Config{first}
	ids := []string{state.ByAlias["home"].ID}
	for i := 1; i <= 64; i++ {
		c, id := x.enrollAlias(t, "pair", fmt.Sprintf("client-%d", i))
		clients = append(clients, c)
		ids = append(ids, id)
	}
	var peers []wire
	for i, c := range clients[:64] {
		peers = append(peers, x.live(t, c, ids[i]))
	}
	x.waitReady(t, "client-63")
	x.connect(t, clients[64]).upgrade(t, request, 503)
	rows := x.connections(t, "")
	if len(rows) != 65 || rows["client-64"] != "disconnected" {
		t.Fatal("unexpected admission")
	}
	for name, status := range rows {
		if name != "client-64" && status != "ready" {
			t.Fatal(name, status)
		}
	}
	t.Log("64 ready, excess upgrade rejected")
	if limited {
		t.Logf("combined cgroup peak bytes: %s", read("memory.peak"))
	} else {
		t.Log("functional run only; cgroup limits not verified")
	}
	cancel()
	for _, w := range peers {
		w.closed(t, 1000)
	}
}
