package workbench

import (
	"slices"
	"testing"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
)

func TestGuestRouteSettingsRoundTrip(t *testing.T) {
	cfg := cage.DefaultConfig()
	view := settingsView(cfg, Preferences{Keyboard: "native"})
	view.RouteRules = []cage.RouteRule{
		{CIDR: "10.0.0.0/8", Mode: "proxy"},
		{CIDR: "10.0.0.1", Mode: "block"},
	}
	next, prefs, err := proposedSettings(view, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	saved := settingsView(next, prefs)
	if !slices.Equal(view.RouteRules, saved.RouteRules) {
		t.Fatalf("route list changed: %v", saved.RouteRules)
	}
	saved.RouteRules = []cage.RouteRule{}
	cleared, _, err := proposedSettings(saved, next, t.TempDir())
	if err != nil || len(cleared.RouteRules) != 0 {
		t.Fatalf("clear routes: %v, %v", cleared.RouteRules, err)
	}
}
