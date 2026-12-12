package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

type PoolRoute struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Steps []string `json:"steps"`
}

func (c *Config) poolRoutes() []PoolRoute {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.PoolRoutes)
}

func routesSetting() settingDef {
	return settingDef{key: "pool_routes", help: "Цепочки серверов", get: func(c *Config) any { return c.PoolRoutes },
		parse: func(raw json.RawMessage) (func(*Config), error) {
			var routes []PoolRoute
			if err := json.Unmarshal(raw, &routes); err != nil {
				return nil, err
			}
			ids, names := map[string]bool{}, map[string]bool{}
			for i := range routes {
				r := &routes[i]
				r.Name = strings.TrimSpace(r.Name)
				name := strings.ToLower(r.Name)
				if !channelID.MatchString(r.ID) || name == "" || ids[r.ID] || names[name] || len(r.Steps) < 1 || len(r.Steps) > 12 {
					return nil, errors.New("Укажите уникальное название и от 1 до 12 переходов")
				}
				for _, step := range r.Steps {
					if !strings.HasPrefix(step, "node:n-") && !strings.HasPrefix(step, "group:") {
						return nil, fmt.Errorf("Неизвестный переход %q", step)
					}
				}
				ids[r.ID], names[name] = true, true
			}
			return func(c *Config) { c.PoolRoutes = routes }, nil
		}}
}

func (c *Config) routeForChannel(id string) (PoolRoute, bool) {
	for _, ch := range c.channels() {
		if ch.ID == id && ch.Route != "" {
			for _, route := range c.poolRoutes() {
				if route.ID == ch.Route {
					return route, true
				}
			}
			return PoolRoute{}, true // missing route must never fall back to a direct connection
		}
	}
	return PoolRoute{}, false
}

func (c *Config) matchesRouteStep(step string) func(*Node) bool {
	kind, ref, _ := strings.Cut(step, ":")
	if kind == "node" {
		return func(n *Node) bool { return n.Tag() == ref }
	}
	if kind == "group" {
		if strings.HasPrefix(ref,catalogSourcePrefix)||strings.HasPrefix(ref,catalogServerPrefix){
			return func(n *Node)bool{return slices.Contains(n.Sources,ref)}
		}
		for _, category := range c.categoryList() {
			if category.ID == ref {
				return func(n *Node) bool { return slices.Contains(category.Tags, n.Tag()) }
			}
		}
		for _, source := range c.poolSourceGroups() {
			if source.ID == ref {
				if ref == "manual" {
					return func(n *Node) bool {
						if slices.Contains(n.Sources,"manual"){return true}
						for _, id := range source.Sources {
							if slices.Contains(n.Sources, id) {
								return true
							}
						}
						return false
					}
				}
				return func(n *Node) bool { return slices.Contains(n.Sources, ref) }
			}
		}
	}
	return func(*Node) bool { return false }
}

func routeNodeTag(channel, tag string) string { return "chain-" + channel + "-" + tag }

func (c *Config) compileChannelRoute(channel string, r PoolRoute, nodes []*Node, exclusions []string) ([]any, bool) {
	if len(r.Steps) == 0 {
		return nil, false
	}
	var out []any
	var previous string
	for i, step := range r.Steps {
		var tags []string
		match := c.matchesRouteStep(step)
		last := i == len(r.Steps)-1
		for _, n := range nodes {
			if !match(n) || n.exclusion(exclusions) != "" || !n.Allowed(c) {
				continue
			}
			tag := fmt.Sprintf("%s-hop-%d-%s", channel, i, n.Tag())
			if last {
				tag = routeNodeTag(channel, n.Tag())
			}
			o := maps.Clone(n.Outbound)
			if len(o) == 0 {
				continue
			}
			o["tag"] = tag
			if previous != "" {
				o["detour"] = previous
			}
			out = append(out, o)
			tags = append(tags, tag)
		}
		if len(tags) == 0 {
			return nil, false
		}
		if !last {
			previous = fmt.Sprintf("%s-hop-%d", channel, i)
			out = append(out, map[string]any{"type": "urltest", "tag": previous, "outbounds": tags})
		}
	}
	return out, true
}
