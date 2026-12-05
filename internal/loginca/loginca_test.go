package loginca

import "testing"

// A login CA key name is the factory's only while a factory runs, and a
// release ends one factory's hold once, however often it is called.
func TestFactoryOwned_OnlyWhileAFactoryRuns(t *testing.T) {
	if FactoryOwned("qrdb-login-ca-app") {
		t.Fatal("a prefixed name is the factory's before any factory runs")
	}
	first, second := Own(), Own()
	for _, name := range []string{KeyCN, KeyCN + "-acme"} {
		if !FactoryOwned(name) {
			t.Errorf("FactoryOwned(%q) = false while a factory runs", name)
		}
	}
	if FactoryOwned("qrdb-login-cache") || FactoryOwned("app") {
		t.Error("a name outside the prefix is the factory's")
	}
	first()
	first()
	if !Owned() {
		t.Error("a repeated release ended another factory's hold")
	}
	second()
	if Owned() {
		t.Error("the names stay the factory's after every factory released them")
	}
}
