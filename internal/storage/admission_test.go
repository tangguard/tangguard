package storage

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/worker"
)

func TestSimultaneousMixedBurst(t *testing.T) {
	var pool admission
	start := make(chan struct{})
	results := make(chan *lease, 100)
	for i := range 100 {
		go func() {
			<-start
			l, err := pool.reserve(t.Context(), fmt.Sprint(i), traffic(i%3))
			if err != nil && err != ErrCapacity {
				t.Error(err)
			}
			results <- l
		}()
	}
	close(start)
	var counts [3]int
	for range 100 {
		if l := <-results; l != nil {
			counts[l.class]++
		}
	}
	if len(pool.active) != 8 || counts[advertisement] > 6 || counts[unattended] < 1 {
		t.Fatal("mixed burst", counts)
	}
	for l := range pool.active {
		pool.release(l)
	}
}

func TestOrderedBursts(t *testing.T) {
	for _, order := range [][]traffic{{advertisement, approved, unattended}, {unattended, approved, advertisement}, {approved, advertisement, unattended}} {
		var pool admission
		var held []*lease
		for _, class := range order {
			// Hold every success until all three waves finish. No retries.
			results := make(chan *lease, 100)
			start := make(chan struct{})
			for i := range 100 {
				go func() {
					<-start
					l, err := pool.reserve(t.Context(), fmt.Sprintf("%d-%d", class, i), class)
					if err != nil && err != ErrCapacity {
						t.Error(err)
					}
					results <- l
				}()
			}
			close(start)
			before := len(held)
			for range 100 {
				if l := <-results; l != nil {
					held = append(held, l)
				}
			}
			t.Logf("class %d: admitted %d of 100 at occupancy %d", class, len(held)-before, before)
			if before == 0 && len(held) != map[traffic]int{advertisement: 6, approved: 7, unattended: 8}[class] {
				t.Fatal("wrong initial limit")
			}
			if order[0] == advertisement && len(held) != map[traffic]int{advertisement: 6, approved: 7, unattended: 8}[class] {
				t.Fatal("reservation lost")
			}
		}
		if len(held) != 8 {
			t.Fatal("unused capacity")
		}
		for _, l := range held {
			pool.release(l)
		}
		if len(pool.active) != 0 {
			t.Fatal("leaked capacity")
		}
	}
}

func TestReservationsByClassAndDevice(t *testing.T) {
	var pool admission
	defer func() {
		for l := range pool.active {
			pool.release(l)
		}
	}()
	for i, class := range []traffic{unattended, approved, advertisement, advertisement, advertisement, advertisement, advertisement, advertisement} {
		if _, err := pool.reserve(t.Context(), fmt.Sprint(i/2), class); err != nil {
			t.Fatal(i, err)
		}
		if i == 1 {
			if _, err := pool.reserve(t.Context(), "0", advertisement); err != ErrCapacity {
				t.Fatal("third worker", err)
			}
		}
	}
	if _, err := pool.reserve(t.Context(), "other", unattended); err != ErrCapacity {
		t.Fatal("ninth worker", err)
	}
}

func TestProtectedAdvertisement(t *testing.T) {
	s, f := setupDevices(t)
	ctx := t.Context()
	ds, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "fixture", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	p, err := (worker.Request{Method: "GET", Path: "/adv/" + d.Signing}).Prepare()
	if err != nil {
		t.Fatal(err)
	}
	// Backend enrollment is not available yet. No grant is required or
	// consumed for the public advertisement of a protected device.
	a := config.Assignment{Mode: "required", BackendID: "backend", Sources: []netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8::1/128"),
	}}
	for _, prefix := range a.Sources {
		source := prefix.Addr()
		if _, err := s.pin(ctx, d, source.Next(), a, p); err != ErrDenied {
			t.Fatal("source bypass", err)
		}
		l, err := s.pin(ctx, d, source, a, p)
		if err != nil {
			t.Fatal(err)
		}
		s.workers.release(l)
	}
}

func TestDrainBeforePurge(t *testing.T) {
	s, f := setupDevices(t)
	ctx := t.Context()
	ds, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "fixture", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	p, err := (worker.Request{Method: "GET", Path: "/adv"}).Prepare()
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.admit(ctx, f, d.ID, netip.MustParseAddr("192.0.2.1"), p)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.workers.reserve(ctx, "other", unattended)
	if err != nil {
		t.Fatal(err)
	}
	defer s.workers.release(other)
	done := make(chan error, 1)
	go func() {
		_, _, err := s.Devices(ctx, f, Request{Action: "disable", Name: d.Name})
		done <- err
	}()
	select {
	case <-l.ctx.Done():
	case <-time.After(3 * time.Second):
		s.workers.release(l)
		t.Fatal("no cancellation")
	}
	select {
	case <-done:
		s.workers.release(l)
		t.Fatal("disable returned before reaping")
	default:
	}
	s.workers.release(l)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := l.fd.Stat(); err == nil {
		t.Fatal("descriptor still open")
	}
	if _, _, err := s.Devices(ctx, f, confirmation(t, s, f, d)); err != nil {
		t.Fatal(err)
	}
	if other.ctx.Err() != nil {
		t.Fatal("unrelated worker interrupted")
	}
}
