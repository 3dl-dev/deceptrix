//go:build realcontroller

package enrol

import (
	"os"
	"testing"
)

// Run by tests/test_laptop_identity.py against the real controller.
func TestAgainstTheRealController(t *testing.T) {
	c, err := NewPinnedClient(os.Getenv("REAL_CONTROLLER"), os.Getenv("REAL_PIN"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Orders(); err == nil {
		t.Error("got orders without an identity")
	}
	if _, err := c.Join(os.Getenv("REAL_CODE")); err != nil {
		t.Fatal(err)
	}
	e, _, err := Build("SOME-OTHER-NAME", "ana", []PlantSpec{{Store: "cookies", Service: "mail.lab", User: "ana"},
		{Store: "passwords", Service: "git.lab", User: "ana"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Enrol(e)
	if err != nil || !got.Accepted || got.Cookies[e.Fakes[0].ID].Token == "" || got.Logins[e.Fakes[1].ID].OriginURL == "" {
		t.Fatalf("enrol = %+v, %v", got, err)
	}
	if err := c.Planted("SOME-OTHER-NAME", "ana", map[string]string{e.Fakes[0].ID: "7"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Forget([]string{e.Fakes[0].ID}); err == nil {
		t.Error("a planted fake was forgotten without an order")
	}
	if err := c.Forget([]string{e.Fakes[1].ID}); err != nil {
		t.Errorf("a failed plant could not be forgotten: %v", err)
	}
}
