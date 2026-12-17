package config

import (
	"encoding/json"
	"testing"
)

func TestGuardTemplatesAndValidation(t *testing.T) {
	g, ok := TemplateGuard(TemplateStrict)
	if !ok || g.AllowedPorts != "80,443" || !g.BlockLAN {
		t.Fatalf("strict: %+v", g)
	}
	if n, _ := TemplateGuard(TemplateNormal); n != (Guard{}) {
		t.Fatalf("normal: %+v", n)
	}
	if _, ok := TemplateGuard("nope"); ok {
		t.Fatal("unknown template accepted")
	}
	c := Default()
	c.Active().Guard = Guard{AllowedPorts: "80,99999"}
	if c.Validate() == nil {
		t.Fatal("invalid port accepted")
	}
	c.Active().Guard = g
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Round trip; old configs without "guard" load as unrestricted.
	b, _ := json.Marshal(c.Active())
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil || p.Guard != g {
		t.Fatalf("round trip: %+v %v", p.Guard, err)
	}
	var old Profile
	json.Unmarshal([]byte(`{"name":"x","defaultPolicy":"allow","rules":[]}`), &old)
	if old.Guard != (Guard{}) {
		t.Fatal("legacy profile got a guard")
	}
}
