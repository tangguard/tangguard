//go:build tg_resources

package storage

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/sqlite"
)

type loadProfile struct{ devices, pending, denials, grants, rounds int }

var profiles = map[string]loadProfile{
	"home": {10, 2, 5, 0, 10}, "small": {50, 10, 50, 0, 10},
	"burst": {100, 100, 100, 0, 100}, "idle": {1024, 0, 0, 0, 0},
	"fleet": {1024, 100, 1024, 0, 10}, "active": {1024, 1024, 0, 0, 10},
	"candidates": {1024, 8192, 0, 0, 5}, "grants": {1024, 0, 0, 1024, 0},
	"denials": {1024, 0, 65536, 0, 0}, "combined": {1024, 8192, 65536, 0, 3},
	"long": {1024, 8192, 65536, 0, 3}, "vm": {100, 100, 100, 0, 3},
	"migration": {1024, 1024, 1024, 0, 0},
	"pressure":  {2, 16, 128, 0, 3},
	"varied":    {1024, 8192, 65536, 0, 3},
	"recent":    {1024, 8192, 65536, 0, 6},
	"live":      {100, 0, 100, 0, 0},
}

func labCheck(err error) {
	if err != nil {
		panic(err)
	}
}
func labRequire(ok bool) {
	if !ok {
		panic("resource fixture invariant")
	}
}
func labRead(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "unavailable"
	}
	return strings.TrimSpace(string(b))
}
func labMemory(stage string) {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Printf("%s live=%d total_alloc=%d sqlite=%d", stage, m.HeapAlloc, m.TotalAlloc, sqliteBytes())
	for line := range strings.SplitSeq(labRead("/proc/self/status"), "\n") {
		if strings.HasPrefix(line, "VmRSS:") || strings.HasPrefix(line, "VmHWM:") {
			fmt.Print(" ", strings.Join(strings.Fields(line), " "))
		}
	}
	fmt.Println()
}
func labMS(d time.Duration) float64 { return float64(d) / 1e6 }
func labStats(label string, ds []time.Duration) {
	if len(ds) == 0 {
		return
	}
	slices.Sort(ds)
	fmt.Printf("%s n=%d", label, len(ds))
	for _, q := range []int{50, 95, 99, 100} {
		if q == 100 || len(ds) >= 100/(100-q) {
			fmt.Printf(" p%d_ms=%.3f", q, labMS(ds[(len(ds)*q+99)/100-1]))
		}
	}
	fmt.Println()
}
func labID() string { var id [16]byte; rand.Read(id[:]); return b64.EncodeToString(id[:]) }
func labTarget(d Device, i int) auth.Target {
	return auth.Target{Source: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), Key: d.Exchange}
}

// Populate valid records directly in one setup transaction, outside timing.
// No per-decision history is synthesized. All measured mutations use the owner.
func seedReviews(t *testing.T, s *Store, ds []Device, p loadProfile, env auth.Environment, actor string, varied bool) {
	tx, err := s.conn.BeginTx(t.Context(), nil)
	labCheck(err)
	defer tx.Rollback()
	for i, d := range ds {
		r := auth.Record{Policy: env.Policy, Created: env.Clock.UTC, Last: env.Clock.UTC}
		r.Policy.Device = d.ID
		if p.devices == 1024 && p.denials > 0 {
			at := env.Clock.UTC.Add(-time.Minute).Format(instant)
			_, err = tx.Exec(`INSERT INTO interaction_summaries VALUES (?,?,3,'consumed',?,?,?,?,1)`,
				d.ID, labID(), at, env.Policy.Backend, actor, at)
			labCheck(err)
		}
		var notice any
		if i < p.pending {
			notice = labID()
		}
		if i >= p.pending && i >= p.denials && i >= p.grants {
			continue
		}
		_, err = tx.Exec("INSERT INTO device_reviews VALUES(?,1,?,0,NULL,0)", d.ID, notice)
		labCheck(err)
		add := func(phase auth.Phase, k int) {
			v := r
			v.Ref = auth.Ref{ID: labID(), Version: 1}
			v.Phase, v.Target = phase, labTarget(d, k)
			if phase != auth.Denied {
				v.Until = v.Created.Add(120 * time.Second)
			}
			if phase != auth.Pending {
				v.Actor, v.DecisionAt, v.Version = actor, v.Created, 2
			}
			if varied && phase == auth.Denied {
				v.Actor = actor[:234] + v.ID
				v.Policy.Binding = v.Policy.Binding[:234] + v.ID
				v.Policy.Backend = v.Policy.Backend[:234] + v.ID
			}
			labCheck(insertInteraction(tx, v, ""))
		}
		for j := i; j < p.denials; j += len(ds) {
			add(auth.Denied, 8+j/len(ds))
		}
		for j := i; j < p.pending; j += len(ds) {
			add(auth.Pending, j/len(ds))
		}
		if i < p.grants {
			add(auth.Granted, 0)
		}
	}
	labCheck(tx.Commit())
}

func labProfile() func() {
	dir := os.Getenv("TG_METERS")
	if dir == "" {
		return func() {}
	}
	heap := func(name string) {
		runtime.GC()
		file, err := os.Create(filepath.Join(dir, name))
		labCheck(err)
		labCheck(pprof.WriteHeapProfile(file))
		labCheck(file.Close())
	}
	heap("before")
	file, err := os.Create(filepath.Join(dir, "cpu"))
	labCheck(err)
	labCheck(pprof.StartCPUProfile(file))
	return func() {
		pprof.StopCPUProfile()
		labCheck(file.Close())
		heap("after")
	}
}

func TestResourceLab(t *testing.T) {
	name := os.Getenv("TG_PROFILE")
	p, ok := profiles[name]
	labRequire(ok)
	fmt.Println(runtime.Version(), runtime.GOARCH, sqlite.Version(), "cpu.max", labRead("/sys/fs/cgroup/cpu.max"), "memory.max", labRead("/sys/fs/cgroup/memory.max"))
	s, f := setupDevices(t)
	dir, pin := s.dir, s.Info().InstanceID
	defer func() { labCheck(s.Close()) }()
	ds := make([]Device, p.devices)
	for i := range ds {
		rows, _, err := s.provision(t.Context(), f, Request{Action: "create", Name: fmt.Sprintf("device%d", i), Policy: "unattended", Sources: []string{"192.0.2.0/24"}}, nil)
		labCheck(err)
		ds[i] = rows[0]
	}
	env := auth.Environment{Session: "lab", Eligible: true, Override: true,
		Clock:  auth.Clock{UTC: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Trusted: true},
		Policy: auth.Policy{Backend: "lab", Binding: "fixture", Timing: config.Timing{Inactivity: 120 * time.Second, Grant: 120 * time.Second, MaxRecoveries: 1}}}
	actor := "reviewer"
	if name == "long" || name == "varied" {
		env.Policy.Binding = strings.Repeat("x", 256)
		env.Policy.Backend = strings.Repeat("b", 256)
		actor = strings.Repeat("a", 256)
	}
	seedReviews(t, s, ds, p, env, actor, name == "varied")
	if name == "migration" {
		l := &authorizationLab{t: t, s: s}
		l.schemaSix()
		s = l.s
		start := time.Now()
		labCheck(s.Migrate(Migration{From: 6, To: 7, Apply: func(tx *sql.Tx) error { return upgradeReviews(tx, 6) },
			Ready: func(conn *sql.Conn, source Info) error {
				var size int64
				for _, file := range []string{"state.db", "provisional.db"} {
					st, err := os.Stat(filepath.Join(dir, file))
					labCheck(err)
					size += st.Size()
				}
				fmt.Println("ready_pair_bytes", size)
				got, err := verify(conn, source.InstanceID)
				labRequire(got.Schema == 7)
				return err
			}}))
		fmt.Printf("migration_ms=%.3f\n", labMS(time.Since(start)))
	}
	labCheck(s.Close())
	stat, err := os.Stat(filepath.Join(dir, "state.db"))
	labCheck(err)
	fmt.Println("database_bytes", stat.Size())
	labMemory("seeded")
	open := func() *Authorization {
		start := time.Now()
		s, err = Open(dir, pin)
		labCheck(err)
		opened := time.Now()
		a, err := s.StartAuthorization(func() auth.Clock { return env.Clock }, func(id string) auth.Environment { e := env; e.Policy.Device = id; return e })
		labCheck(err)
		fmt.Printf("verify_ms=%.3f restore_ms=%.3f\n", labMS(opened.Sub(start)), labMS(time.Since(opened)))
		return a
	}
	a := open()
	labMemory("restored")
	admin := func(action string, d Device) {
		start := time.Now()
		rows, _, err := s.Devices(t.Context(), f, Request{Action: action, Name: d.Name, All: action == "denials.clear"})
		labCheck(err)
		fmt.Printf("%s_ms=%.3f\n", action, labMS(time.Since(start)))
		for _, row := range rows {
			labRequire(row.Healthy)
		}
	}
	admin("list", Device{})
	admin("inspect", ds[0])
	if p.devices == 1024 && p.denials > 0 {
		var count int
		labCheck(s.conn.QueryRowContext(t.Context(), "SELECT count(*) FROM interaction_summaries").Scan(&count))
		labRequire(count == 1024)
	}
	full := os.Getenv("FULL_VIEW") == "1"
	fmt.Println("full_view", full)
	stop := labProfile()
	labMemory("before_retries")
	if name == "live" {
		labLive(t, a, ds, f, &env, full)
	}
	var flush, wave []time.Duration
	for round := 0; round < p.rounds; round++ {
		env.Clock.UTC = env.Clock.UTC.Add(time.Second)
		env.Clock.Elapsed += time.Second
		if name == "recent" {
			start := time.Now()
			for _, d := range ds {
				header := a.devices[d.ID].header
				for k := 8; k < 72; k++ {
					labCheck(a.Observe(d.ID, labTarget(d, k)))
				}
				got := a.devices[d.ID].header
				labRequire(got.Notice == header.Notice && got.Attempts == 0)
				denials := a.devices[d.ID].engine.AppendDenials(nil)
				labRequire(len(denials) == 64)
				for _, x := range denials {
					labRequire(x.Recent && x.Current.Last == env.Clock.UTC)
				}
			}
			fmt.Printf("denied_wave_ms=%.3f\n", labMS(time.Since(start)))
			labMemory("all_recent")
		}
		start := time.Now()
		for j := 0; j < p.pending; j++ {
			d := ds[j%len(ds)]
			target := labTarget(d, j/len(ds))
			if full {
				out, err := a.Apply(d.ID, auth.Event{Op: auth.Observe, Target: target}, 0)
				labCheck(err)
				labRequire(out.Dirty && !out.Send && !out.Forward)
			} else {
				labCheck(a.Observe(d.ID, target))
				labRequire(a.dirty[d.ID])
			}
		}
		wave = append(wave, time.Since(start))
		start = time.Now()
		labCheck(a.Flush())
		flush = append(flush, time.Since(start))
		if name == "recent" {
			// First activation is durable immediately. Only subsequent
			// passes checkpoint the denied sources alongside candidates.
			n := p.pending
			if round > 0 {
				n += p.denials
			}
			fmt.Printf("checkpoint_targets=%d ms=%.3f\n", n, labMS(flush[round]))
		}
		if round == p.rounds/2 {
			labMemory("mid")
		}
	}
	labStats("retries", wave)
	labStats("flush", flush)
	labMemory("steady")
	stop()
	if p.pending >= 8*len(ds) {
		// Different key at an eligible address, then an explicitly denied IP.
		d := ds[0]
		other := labTarget(d, 0)
		other.Key = ds[1].Exchange
		_, err = a.Apply(d.ID, auth.Event{Op: auth.Observe, Target: other}, 0)
		labRequire(err == auth.ErrCandidatesFull)
		for i := 0; i < 100; i++ {
			addr := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(i)})
			_, err = a.Apply(d.ID, auth.Event{Op: auth.Observe, Target: auth.Target{Source: addr, Key: d.Exchange}}, 0)
			labRequire(err == auth.ErrCandidatesFull)
		}
		if p.denials > 0 {
			out, err := a.Apply(d.ID, auth.Event{Op: auth.Observe, Target: labTarget(d, 8)}, 0)
			if name == "varied" {
				// Historical policy differs: restriction survives, demand cannot refresh.
				labRequire(err == auth.ErrRejected && !resultFor(out, labTarget(d, 8)).Recent)
			} else {
				labCheck(err)
			}
			labRequire(!out.Send && !out.Forward && out.Attempts == 0 && a.devices[d.ID].denied(labTarget(d, 8).Source))
		}
	}
	if name == "burst" || name == "vm" || name == "live" {
		labDecisions(t, a, ds, f, env)
	}
	start := time.Now()
	labCheck(s.Close())
	fmt.Printf("close_ms=%.3f\n", labMS(time.Since(start)))
	env.Session = ""
	a = open()
	labMemory("reopened")
	if name == "burst" || name == "vm" || name == "live" {
		for i, d := range ds {
			r := a.devices[d.ID]
			labRequire(r.countDenied() == 1+i%2)
			if i%2 == 0 {
				labRequire(r.primary().Suspended && r.primary().Current.Remaining() == 1)
			}
		}
	} else {
		n, denied, grants := 0, 0, 0
		for _, review := range a.devices {
			denied += review.countDenied()
			if name == "recent" {
				for _, x := range review.engine.AppendDenials(nil) {
					labRequire(!x.Recent && x.Current.Last == env.Clock.UTC)
				}
			}
			for _, x := range review.targets {
				switch x.Current.Phase {
				case auth.Pending:
					n++
					labRequire(x.Suspended && x.Current.Last == env.Clock.UTC)
				case auth.Denied:
					t.Fatal("denial retained in positive cache")
				case auth.Granted:
					grants++
					labRequire(x.Suspended && x.Current.Remaining() == 1)
				}
			}
		}
		labRequire(n == p.pending && denied == p.denials && grants == p.grants)
	}
	if name == "pressure" {
		env.Session = "replacement"
		labPressure(a, ds[0], &env)
	}
	if p.denials > 0 {
		admin("denials.clear", ds[0])
	}
	admin("disable", ds[len(ds)-1])
	labMemory("final")
	if labRead("/sys/fs/cgroup/memory.max") == "268435456" {
		fmt.Println("cgroup_peak", labRead("/sys/fs/cgroup/memory.peak"))
	}
}

func labPressure(a *Authorization, d Device, env *auth.Environment) {
	view, err := a.Apply(d.ID, auth.Event{Op: auth.Check}, 0)
	labCheck(err)
	e := auth.Event{Session: env.Session, Actor: "operator", Target: labTarget(d, 0)}
	for _, x := range view.Targets {
		if x.Current.Target == e.Target {
			e.Ref = x.Current.Ref
		}
	}
	for _, op := range []auth.Operation{auth.Dispatch, auth.Present, auth.Acknowledge} {
		e.Op = op
		out, err := a.Apply(d.ID, e, view.Version)
		labCheck(err)
		labRequire(out.Send == (op == auth.Dispatch))
	}
	e.Op = auth.Deny
	_, err = a.Apply(d.ID, e, view.Version)
	labRequire(err == ErrDenialLimit)
	for step := 1; step <= 4; step++ {
		env.Clock.UTC = env.Clock.UTC.Add(30 * time.Second)
		env.Clock.Elapsed += 30 * time.Second
		for i := 0; i < 7; i++ {
			_, err = a.Apply(d.ID, auth.Event{Op: auth.Observe, Target: labTarget(d, i)}, 0)
			labCheck(err)
		}
		out, err := a.Apply(d.ID, auth.Event{Op: auth.Observe, Target: labTarget(d, 80)}, 0)
		if step < 4 {
			labRequire(err == auth.ErrCandidatesFull)
			continue
		}
		labCheck(err)
		labRequire(out.Notice == view.Notice && out.Attempts == 1 && out.Acknowledged && !out.Send && len(out.Targets) == 72)
		labRequire(a.devices[d.ID].countDenied() == 64)
	}
}

// Use a barrier per second so the injected clock cannot change during Apply.
func labLive(t *testing.T, a *Authorization, ds []Device, f config.File, env *auth.Environment, full bool) {
	start := time.Now()
	var waves, ticks []time.Duration
	for round := 0; round < 121; round++ {
		time.Sleep(time.Until(start.Add(time.Duration(round) * time.Second)))
		env.Clock.UTC = env.Clock.UTC.Add(time.Second)
		env.Clock.Elapsed += time.Second
		before := time.Now()
		var wg sync.WaitGroup
		gate := make(chan struct{})
		for _, d := range ds {
			wg.Go(func() {
				<-gate
				if !full {
					labCheck(a.Observe(d.ID, labTarget(d, 0)))
					return
				}
				out, err := a.Apply(d.ID, auth.Event{Op: auth.Observe, Target: labTarget(d, 0)}, 0)
				labCheck(err)
				labRequire(!out.Forward && !out.Send && len(out.Targets) == 2)
			})
		}
		if round%30 == 0 {
			wg.Go(func() {
				<-gate
				_, _, err := a.store.Devices(t.Context(), f, Request{Action: "list"})
				labCheck(err)
			})
		}
		close(gate)
		wg.Wait()
		waves = append(waves, time.Since(before))
		for _, d := range ds {
			review := a.devices[d.ID]
			labRequire(len(review.targets) == 1 && review.countDenied() == 1 && review.primary().Current.Last == env.Clock.UTC)
		}
		before = time.Now()
		labCheck(a.tick())
		ticks = append(ticks, time.Since(before))
		if round%30 == 0 {
			labMemory("paced")
		}
	}
	labStats("paced_wave", waves)
	labStats("paced_tick", ticks)
}

func labDecisions(t *testing.T, a *Authorization, ds []Device, f config.File, env auth.Environment) {
	decisions := make([]time.Duration, len(ds))
	var wg sync.WaitGroup
	gate := make(chan struct{})
	start := time.Now()
	for i, d := range ds {
		wg.Go(func() {
			<-gate
			view, err := a.Apply(d.ID, auth.Event{Op: auth.Check}, 0)
			labCheck(err)
			e := auth.Event{Session: env.Session, Actor: "operator", Target: labTarget(d, 0)}
			for _, x := range view.Targets {
				if x.Current.Phase == auth.Pending {
					e.Ref = x.Current.Ref
				}
			}
			for _, op := range []auth.Operation{auth.Dispatch, auth.Present, auth.Acknowledge, auth.Dispatch} {
				e.Op = op
				out, err := a.Apply(d.ID, e, view.Version)
				if op == auth.Dispatch && out.Acknowledged {
					labRequire(err == auth.ErrRejected && !out.Send)
					continue
				}
				labCheck(err)
				labRequire(out.Send == (op == auth.Dispatch))
			}
			e.Op = auth.Approve
			if i%2 == 1 {
				e.Op = auth.Deny
			}
			before := time.Now()
			_, err = a.Apply(d.ID, e, view.Version)
			labCheck(err)
			decisions[i] = time.Since(before)
			_, err = a.Apply(d.ID, e, view.Version)
			labRequire(err == auth.ErrConflict)
		})
	}
	close(gate)
	_, _, err := a.store.Devices(t.Context(), f, Request{Action: "list"})
	labCheck(err)
	wg.Wait()
	fmt.Printf("contended_wave_ms=%.3f\n", labMS(time.Since(start)))
	labStats("contended_decision", decisions)
}
