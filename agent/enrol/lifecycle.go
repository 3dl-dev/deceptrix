package enrol

import (
	"fmt"
	"hash/fnv"
	"time"
)

// cookieLifetime is how far ahead a refreshed cookie's expiry is set, matching the store's plant default
// (SESSION_LIFETIME, 14 days), so a refreshed cookie stays live for the same window a freshly planted one has.
const cookieLifetime = 14 * 24 * time.Hour

// OrdersAPI is the controller side of the planted-fake lifecycle. The acks reuse /planted (refresh) and
// /forget (remove) -- no new endpoint -- per the contract settled with the controller session.
type OrdersAPI interface {
	Orders() (Orders, error)
	Planted(laptop, user string, handles map[string]string) error
	Forget(ids []string) error
}

// Lifecycle is what the agent does to the native store for an order: refresh a fake's dates in place
// (keeping the encrypted value), or remove it. Remove reuses the plant-time Planter.Remove.
type Lifecycle interface {
	RefreshFake(store, handle string, lastUsed time.Time) error
	Remove(f Fake, handle string) error
}

// refreshLastUsed invents the fresh "last used" time for a refreshed fake. The order carries NO dates (the
// enrol wire omits them, so the controller holds none), so the agent invents them, as it did at plant.
//
// FIRST-CUT MODEL (flagged for refinement against the fit at K6): deterministic per fake id, spread over
// the last 7 days. Deterministic so re-running a refresh re-mints the identical time and leaves no drifting
// trail; spread so a batch refresh does NOT stamp every fake with the same instant -- that clustering would
// be a flaw shared by all fakes, exactly what defeats scale (Principle 1). It is intentionally simple; a
// faithful refresh would re-draw from the fitted usage shape, which needs a re-survey the agent does not
// retain -- a modelling decision deferred, not a reason to batch-stamp now.
func refreshLastUsed(id string, now time.Time) time.Time {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	hours := int64(h.Sum32() % uint32(cookieLifetime/2/time.Hour)) // within the last ~7 days
	return now.Add(-time.Duration(hours) * time.Hour)
}

// ProcessOrders runs one lifecycle pass: read the pending orders, refresh and remove each fake on the
// native store, and ack -- refreshes via /planted (re-reporting the handle, which clears the refresh
// order), removes via /forget (which clears the remove order). Acks are sent once, after the store actions
// succeed, so a failure mid-pass leaves the orders uncleared to retry next poll rather than acking work
// that did not happen. now is the clock for invented refresh dates (injectable for tests).
func ProcessOrders(api OrdersAPI, lc Lifecycle, now time.Time) error {
	orders, err := api.Orders()
	if err != nil {
		return fmt.Errorf("fetch orders: %w", err)
	}

	refreshed := make(map[string]string, len(orders.Refresh))
	var laptop, user string
	for _, r := range orders.Refresh {
		if err := lc.RefreshFake(r.Store, r.Handle, refreshLastUsed(r.ID, now)); err != nil {
			return fmt.Errorf("refresh %s (%s): %w", r.ID, r.Store, err)
		}
		refreshed[r.ID] = r.Handle
		laptop, user = r.Record.Laptop, r.Record.User
	}
	if len(refreshed) > 0 {
		if err := api.Planted(laptop, user, refreshed); err != nil {
			return fmt.Errorf("ack refreshes: %w", err)
		}
	}

	var removed []string
	for _, rm := range orders.Remove {
		if err := lc.Remove(Fake{ID: rm.ID, Store: rm.Store}, rm.Handle); err != nil {
			return fmt.Errorf("remove %s (%s): %w", rm.ID, rm.Store, err)
		}
		removed = append(removed, rm.ID)
	}
	if len(removed) > 0 {
		if err := api.Forget(removed); err != nil {
			return fmt.Errorf("ack removes: %w", err)
		}
	}
	return nil
}
