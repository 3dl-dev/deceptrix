package enrol

import (
	"errors"
	"testing"
	"time"
)

type stubOrdersAPI struct {
	orders        Orders
	ordersErr     error
	plantedCall   map[string]string
	plantedLaptop string
	plantedUser   string
	forgotten     []string
}

func (s *stubOrdersAPI) Orders() (Orders, error) { return s.orders, s.ordersErr }
func (s *stubOrdersAPI) Planted(laptop, user string, h map[string]string) error {
	s.plantedCall, s.plantedLaptop, s.plantedUser = h, laptop, user
	return nil
}
func (s *stubOrdersAPI) Forget(ids []string) error { s.forgotten = ids; return nil }

type stubLifecycle struct {
	refreshed     map[string]time.Time // handle -> lastUsed it was refreshed to
	refreshStores map[string]string    // handle -> store
	removed       []string             // ids removed
	refreshErr    error
}

func (l *stubLifecycle) RefreshFake(store, handle string, lastUsed time.Time) error {
	if l.refreshErr != nil {
		return l.refreshErr
	}
	if l.refreshed == nil {
		l.refreshed, l.refreshStores = map[string]time.Time{}, map[string]string{}
	}
	l.refreshed[handle], l.refreshStores[handle] = lastUsed, store
	return nil
}
func (l *stubLifecycle) Remove(f Fake, handle string) error {
	l.removed = append(l.removed, f.ID)
	return nil
}

// One lifecycle pass: a refresh is applied to the native store and acked via /planted (re-reporting the
// handle); a remove is applied and acked via /forget. Acks reuse the existing endpoints.
func TestProcessOrdersRefreshesAndRemoves(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	api := &stubOrdersAPI{orders: Orders{
		Refresh: []RefreshOrder{{ID: "c1", Store: "cookies", Handle: "7",
			Record: Descriptor{Service: "mail.corp", User: "ana.keller", Store: "cookies", Laptop: "ANA-PC"}}},
		Remove: []RemoveOrder{{ID: "c2", Store: "cookies", Handle: "9"}},
	}}
	lc := &stubLifecycle{}
	if err := ProcessOrders(api, lc, now); err != nil {
		t.Fatal(err)
	}
	if lc.refreshStores["7"] != "cookies" {
		t.Errorf("refresh applied to store %q, want cookies", lc.refreshStores["7"])
	}
	if lu := lc.refreshed["7"]; lu.After(now) || now.Sub(lu) > 7*24*time.Hour {
		t.Errorf("invented last-used %v not within the last 7 days of %v", lu, now)
	}
	if api.plantedCall["c1"] != "7" || api.plantedLaptop != "ANA-PC" || api.plantedUser != "ana.keller" {
		t.Errorf("refresh not acked via /planted: handles=%v laptop=%q user=%q", api.plantedCall, api.plantedLaptop, api.plantedUser)
	}
	if len(lc.removed) != 1 || lc.removed[0] != "c2" {
		t.Errorf("remove not applied: %v", lc.removed)
	}
	if len(api.forgotten) != 1 || api.forgotten[0] != "c2" {
		t.Errorf("remove not acked via /forget: %v", api.forgotten)
	}
}

// Nothing pending -> no acks (don't call /planted or /forget with empty work).
func TestProcessOrdersEmpty(t *testing.T) {
	api := &stubOrdersAPI{orders: Orders{}}
	if err := ProcessOrders(api, &stubLifecycle{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if api.plantedCall != nil || api.forgotten != nil {
		t.Errorf("empty orders acked something: planted=%v forgotten=%v", api.plantedCall, api.forgotten)
	}
}

// A failed store action is an error and nothing is acked -- the order stays uncleared to retry next poll.
func TestProcessOrdersRefreshFailureDoesNotAck(t *testing.T) {
	api := &stubOrdersAPI{orders: Orders{Refresh: []RefreshOrder{{ID: "c1", Store: "cookies", Handle: "7"}}}}
	lc := &stubLifecycle{refreshErr: errors.New("patch failed")}
	if err := ProcessOrders(api, lc, time.Now()); err == nil {
		t.Fatal("a failed refresh should be an error")
	}
	if api.plantedCall != nil {
		t.Error("a failed refresh should not be acked")
	}
}

// The invented refresh time is deterministic per fake (re-running re-mints the same instant, no drifting
// trail) and spread across fakes (a batch refresh does not stamp them all at one instant -- a shared tell).
func TestRefreshLastUsedDeterministicAndSpread(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	a := refreshLastUsed("id-A", now)
	if a != refreshLastUsed("id-A", now) {
		t.Error("refresh time is not deterministic for the same id")
	}
	if a.After(now) || now.Sub(a) > 7*24*time.Hour {
		t.Errorf("refresh time %v outside the last-7-days window of %v", a, now)
	}
	spread := false
	for _, id := range []string{"id-B", "id-C", "id-D", "id-E"} {
		if refreshLastUsed(id, now) != a {
			spread = true
			break
		}
	}
	if !spread {
		t.Error("every id mapped to the same instant -- a batch-refresh tell")
	}
}
