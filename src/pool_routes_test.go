package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPoolRouteConfig(t *testing.T) {
	cfg := policyCfg()
	cfg.GatewayBase = 21000
	cfg.TestSecret = "test"
	cfg.Reality.PrivateKey = testPriv
	cfg.Reality.HandshakeServer = "www.microsoft.com"
	cfg.Reality.HandshakePort = 443
	first := withExit(ParseLinks("trojan://demo@127.0.0.1:19000#first")[0], "DE")
	last := withExit(ParseLinks("trojan://demo@127.0.0.1:19001#last")[0], "NL")
	channel, route, group := "c"+strings.Repeat("a", 32), "c"+strings.Repeat("b", 32), "c"+strings.Repeat("c", 32)
	cfg.Channels = []Channel{{ID: channel, Name: "Chain", Route: route}}
	cfg.PoolCategories = []PoolCategory{{ID: group, Name: "Exit", Tags: []string{last.Tag()}}}
	cfg.PoolRoutes = []PoolRoute{{ID: route, Name: "Two hops", Steps: []string{"node:" + first.Tag(), "group:" + group}}}
	users := []User{{Name: "alice", UUID: testUUID, Channel: channel}}
	nodes := []*Node{first, last}
	raw, err := BuildConfig(cfg, nodes, users, "")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Outbounds []map[string]any }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	byTag := map[string]map[string]any{}
	for _, out := range doc.Outbounds {
		byTag[out["tag"].(string)] = out
	}
	hop := channel + "-hop-0"
	exit := routeNodeTag(channel, last.Tag())
	if byTag[exit]["detour"] != hop || byTag[hop]["type"] != "urltest" {
		t.Fatalf("chain not wired: %+v %+v", byTag[exit], byTag[hop])
	}
	if selector := byTag[modeTag(channelMode(channel, modeStable))]; selector["default"] != exit {
		t.Fatalf("unexpected stable exit: %+v", selector)
	}
	broken := buildMap(t, cfg, nodes[1:], users, "")
	found := false
	for _, r := range broken["route"].(map[string]any)["rules"].([]any) {
		rule := r.(map[string]any)
		if u, ok := rule["auth_user"].([]any); ok && len(u) > 0 && u[0] == "alice~"+channelMode(channel, "") && rule["action"] == "reject" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing route hop did not reject user traffic")
	}
	if bin := os.Getenv("SINGBOX_BIN"); bin != "" {
		file := filepath.Join(t.TempDir(), "chain.json")
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, bin, "check", "-c", file).CombinedOutput(); err != nil {
			t.Fatalf("sing-box rejected chain config: %v: %s", err, out)
		}
	}
}

func TestCatalogCategoryDelivery(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	cfg := modesSubCfg()
	cfg.NodeGrace = time.Hour
	off := false
	cfg.ExitCheck = &off
	id, err := st.SaveCustomNode(ctx, customNodeInput{Name: "Catalog server", Link: "trojan://demo@catalog.example.test:443", Mode: modeDirect})
	if err != nil {
		t.Fatal(err)
	}
	defer st.DeleteCustomNode(ctx, id)
	source := &Node{ID: catalogNodeID(id)}
	group := "c" + strings.Repeat("c", 32)
	cfg.PoolCategories = []PoolCategory{{ID: group, Name: "Catalog servers", Tags: []string{source.Tag()}}}
	bundle, err := st.SaveBundle(ctx, Bundle{Slug: "catalog-test", Name: "Catalog test", Enabled: true, PoolItems: []string{"group:" + group}})
	if err != nil {
		t.Fatal(err)
	}
	defer st.DeleteBundle(ctx, bundle)
	nodes, err := st.activeCatalogNodes(ctx, cfg)
	if err != nil || len(nodes) != 1 || !nodes[0].CatalogOnly {
		t.Fatalf("catalog: %v, %v", nodes, err)
	}
	index, err := st.LoadSubIndex(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, lines, ok := index.lines(cfg, User{UUID: testUUID}, "catalog-test")
	if !ok || len(lines) != 1 || !strings.Contains(lines[0], "catalog.example.test") {
		t.Fatalf("delivery: %v", lines)
	}
}
