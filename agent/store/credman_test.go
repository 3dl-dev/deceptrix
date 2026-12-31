package store

import (
	"errors"
	"testing"
)

// The survey counts the person's own Credential Manager targets and subtracts ours by name, reading
// names only transiently to match. Nothing but {store, in_use, entries} comes out.
func TestSurveyCredentialsSubtractsOursByName(t *testing.T) {
	list := func() ([]string, error) {
		return []string{"git.corp", "vpn.corp", "fake-a.corp", "fake-b.corp", "fake-c.corp"}, nil
	}
	s, err := SurveyCredentials(list, []string{"fake-a.corp", "fake-b.corp", "fake-c.corp"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Store != "credential_manager" || !s.InUse || s.Entries != 2 {
		t.Fatalf("got %+v, want {credential_manager true 2}", s)
	}
}

// An entry named like one of ours but not planted still counts: only exact planted targets are ours.
func TestSurveyCredentialsCountsAllWhenNoneOurs(t *testing.T) {
	list := func() ([]string, error) { return []string{"git.corp", "vpn.corp"}, nil }
	s, err := SurveyCredentials(list, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.InUse || s.Entries != 2 {
		t.Fatalf("got %+v, want 2 entries in use", s)
	}
}

// A store holding only our fakes is not "in use": the person has none of their own.
func TestSurveyCredentialsOnlyOursIsNotInUse(t *testing.T) {
	list := func() ([]string, error) { return []string{"fake-a.corp", "fake-b.corp"}, nil }
	s, err := SurveyCredentials(list, []string{"fake-a.corp", "fake-b.corp"})
	if err != nil {
		t.Fatal(err)
	}
	if s.InUse || s.Entries != 0 {
		t.Fatalf("got %+v, want not in use, 0 entries", s)
	}
}

// An empty store is zero entries, not an error.
func TestSurveyCredentialsEmpty(t *testing.T) {
	s, err := SurveyCredentials(func() ([]string, error) { return nil, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.InUse || s.Entries != 0 {
		t.Fatalf("got %+v, want empty not-in-use", s)
	}
}

// An enumeration failure is surfaced, never counted as zero.
func TestSurveyCredentialsPropagatesError(t *testing.T) {
	want := errors.New("CredEnumerateW failed")
	if _, err := SurveyCredentials(func() ([]string, error) { return nil, want }, nil); !errors.Is(err, want) {
		t.Fatalf("err = %v, want it to wrap %v", err, want)
	}
}
