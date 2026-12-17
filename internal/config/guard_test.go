package config

import (
	"encoding/json"
	"testing"

	"github.com/caffinatedchicken/Cluckify/internal/rules"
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

func TestHardDenyAndBanConfig(t *testing.T) {
	c := Default()
	if _, err := c.AddHardDeny(rules.Rule{Host: "*"}); err == nil {
		t.Fatal("blanket HARD DENY accepted")
	}
	id, err := c.AddHardDeny(rules.Rule{Host: "evil.example", Action: rules.Allow})
	if err != nil || len(c.HardDeny) != 1 || c.HardDeny[0].Action != rules.Block || !c.HardDeny[0].Enabled {
		t.Fatalf("%v %+v", err, c.HardDeny)
	}
	if id2, _ := c.AddHardDeny(rules.Rule{Host: "EVIL.example"}); id2 != id || len(c.HardDeny) != 1 {
		t.Fatal("duplicate not reused")
	}
	if _, err := c.AddHardDeny(rules.Rule{Ports: "445"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.HardDeny[0].Action = rules.Allow // tampered file
	if c.Validate() == nil {
		t.Fatal("allow rule in HARD DENY accepted")
	}
	c.HardDeny[0].Action = rules.Block
	c.Ban = Ban{Enabled: true, Threshold: 5, Whitelist: []string{`C:\x\a.exe`}}
	if c.Validate() == nil {
		t.Fatal("path in whitelist accepted")
	}
	c.Ban.Whitelist = []string{"steam.exe"}
	c.Ban.Minutes = -1
	if c.Validate() == nil {
		t.Fatal("negative minutes accepted")
	}
	c.Ban.Minutes = 15
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
