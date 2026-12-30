package storage

import (
	"testing"

	"github.com/tangguard/tangguard/internal/config"
)

func TestPairReviewBinding(t *testing.T) {
	s, f, d, _ := localFixture(t)
	f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
	roles := map[string]config.Permissions{"home": {Respond: true}}
	f.Policies[d.Policy] = config.Policy{Approval: config.Approval{Mode: "required"}, Backends: roles}
	if err := s.InitBackend(s.Info(), f); err != nil {
		t.Fatal(err)
	}
	r := PairRequest{Operation: "pair", Alias: "home", Request: testRequest(t).text}
	preview := func(r PairRequest) PairRequest {
		t.Helper()
		before := s.Info()
		info, p, text, err := s.Pair(f, r)
		if err != nil || info != before || s.Info() != before || text != "" || !p.ValidFor(r) || p.Access.Configured != 1 {
			t.Fatal("preview", err)
		}
		r.Confirm = p.Digest
		return r
	}
	reject := func(r PairRequest, want error) {
		t.Helper()
		before := s.Info()
		_, p, text, err := s.Pair(f, r)
		if err != want || s.Info() != before || text != "" || p != nil {
			t.Fatal("unexpected issuance", err, want)
		}
	}
	confirmed := preview(r)
	other := confirmed
	other.Request = testRequest(t).text
	reject(other, ErrStale)
	other = confirmed
	other.Alias = "elsewhere"
	reject(other, ErrStale)
	other = confirmed
	other.Operation = "replace"
	reject(other, ErrStale)
	other = confirmed
	other.Pin = newUUID()
	reject(other, ErrPin)
	roles["home"] = config.Permissions{Respond: true, AllowOverride: true}
	reject(confirmed, ErrStale)
	confirmed = preview(r)
	if _, _, err := s.Devices(t.Context(), f, Request{Action: "disable", Name: d.Name}); err != nil {
		t.Fatal(err)
	}
	reject(confirmed, ErrStale)
	confirmed = preview(r)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, _, text, err := s.Pair(f, confirmed)
			if (text != "") != (err == nil) {
				err = ErrInvalid
			}
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || second != ErrStale {
		t.Fatal(first, second)
	}
	r.Operation = "replace"
	reject(r, ErrBackendConflict)
	r.Request = testRequest(t).text
	repair := preview(r)
	r.Request = testRequest(t).text
	if _, _, _, err := s.Pair(f, preview(r)); err != nil {
		t.Fatal(err)
	}
	reject(repair, ErrStale)
	v, err := s.Backends(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"suspend", "revoke", "resume"} {
		if err := s.commitBackend(s.Info(), backendChange{operation: op, id: v.ByAlias["home"].ID, alias: "home"}); err != nil {
			t.Fatal(err)
		}
		r.Request = testRequest(t).text
		reject(r, ErrBackendConflict)
	}
}
