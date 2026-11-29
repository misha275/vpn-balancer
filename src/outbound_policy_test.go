package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func setTestBinding(t *testing.T, cfg *Config, mode, id, policy string) {
	t.Helper()
	raw, err := json.Marshal(outboundBinding{Node: id, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplySettings(map[string]json.RawMessage{outboundKey(mode): raw}); err != nil {
		t.Fatal(err)
	}
}

func TestOutboundBindingsPerMode(t *testing.T) {
	c := mkChecker("admin", "limited", "member", "reserve")
	a, limited, member, reserve := c.st("admin"), c.st("limited"), c.st("member"), c.st("reserve")
	member.Node.InUsers, reserve.Node.InUsers = true, true
	a.score, limited.score, member.score, reserve.score = 15, 100, 5, 20
	setTestBinding(t, c.cfg, modeSpeed, a.Node.ID, policyManual)
	setTestBinding(t, c.cfg, modeUserPing, member.Node.ID, policyPin)
	if _, err := c.bindingNode(modeUserPing, a.Node.Tag(), policyManual); err == nil {
		t.Fatal("binding accepted a node from a different pool")
	}
	if n, r := c.decideModeLocked(modeUserPing, false); n != member.Node || r != "pinned" {
		t.Fatalf("pin: %v %q", n, r)
	}
	c.modeCur[modeUserPing] = member.Node.ID
	member.score = 0
	if n, r := c.decideModeLocked(modeUserPing, false); n != reserve.Node || r != "failover" {
		t.Fatalf("pin fallback: %v %q", n, r)
	}
	c.modeCur[modeUserPing], member.score = reserve.Node.ID, 5
	if n, r := c.decideModeLocked(modeUserPing, false); n != member.Node || r != "pinned" {
		t.Fatalf("restore pin: %v %q", n, r)
	}
	c.modeCur[modeSpeed], a.score = a.Node.ID, 0
	if n, _ := c.decideModeLocked(modeSpeed, true); n != nil {
		t.Fatalf("manual mode changed nodes on failure: %v", n)
	}
	if err := c.cfg.ApplySettings(map[string]json.RawMessage{"node_exclusions": json.RawMessage(`["name:LIMITED"]`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.bindingNode("", limited.Node.Tag(), policyManual); err == nil {
		t.Fatal("manual mode accepted an excluded node")
	}
	if probes := c.pick(func(*NodeState) bool { return true }); slices.Contains(probes, limited.Node) {
		t.Fatal("excluded node was picked for a probe")
	}
	if n, _, _ := c.decideLocked(false); n != nil {
		t.Fatalf("main mode selected excluded or cross-pool node: %v", n)
	}
}

func TestOutboundExclusionsAndManualGatewayRoutes(t *testing.T) {
	cfg := testCfg()
	a, b, limited := mkNode("alpha"), mkNode("beta"), mkNode("limited")
	u := mkNode("users")
	u.InUsers = true
	nodes := []*Node{limited, a, b, u}
	users := []User{{Name: "alice", UUID: testUUID}, {Name: "bob", UUID: testUUID, Channel: chanUsers}}
	if err := cfg.ApplySettings(map[string]json.RawMessage{"node_exclusions": json.RawMessage(`["server: LIMITED.EXAMPLE"]`)}); err != nil {
		t.Fatal(err)
	}
	setTestBinding(t, cfg, modeSpeed, b.ID, policyManual)
	setTestBinding(t, cfg, modePing, limited.ID, policyManual)
	setTestBinding(t, cfg, "", mkNode("missing").ID, policyManual)
	m := buildMap(t, cfg, nodes, users, a.Tag())
	selectors := map[string][]any{}
	for _, raw := range m["outbounds"].([]any) {
		o := raw.(map[string]any)
		tag := o["tag"].(string)
		if tag == limited.Tag() {
			t.Fatal("excluded node present in gateway")
		}
		if tags, ok := o["outbounds"].([]any); ok {
			selectors[tag] = tags
		}
	}
	if selectors["proxy"] != nil || selectors["proxy-ping"] != nil ||
		!reflect.DeepEqual(selectors["proxy-speed"], []any{b.Tag()}) ||
		!reflect.DeepEqual(selectors["proxy-u"], []any{u.Tag()}) ||
		!reflect.DeepEqual(selectors["proxy-stable"], []any{a.Tag(), b.Tag()}) {
		t.Fatalf("selector outbounds: %v", selectors)
	}
	route := m["route"].(map[string]any)
	routed := map[string]map[string]any{}
	for _, raw := range route["rules"].([]any) {
		r := raw.(map[string]any)
		names, _ := r["auth_user"].([]any)
		for _, user := range names {
			routed[user.(string)] = r
		}
	}
	for _, user := range []string{"alice~speed", "alice~ping", "bob~u"} {
		if routed[user] == nil {
			t.Fatalf("missing route for %s", user)
		}
	}
	if routed["alice~ping"]["action"] != "reject" ||
		routed["alice~speed"]["outbound"] != "proxy-speed" ||
		routed["bob~u"]["outbound"] != "proxy-u" ||
		route["final"] == "proxy" {
		t.Fatalf("invalid manual fallback: %v", route)
	}
}
