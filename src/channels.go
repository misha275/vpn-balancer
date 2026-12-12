package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type Channel struct {
	ID         string                     `json:"id"`
	Name       string                     `json:"name"`
	Tags       []string                   `json:"tags"`
	Bindings   map[string]outboundBinding `json:"bindings,omitempty"`
	Groups     []string                   `json:"groups,omitempty"`
	Route      string                     `json:"route,omitempty"`
	CustomPool bool                       `json:"custom_pool,omitempty"`
}

type PoolCategory struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tags    []string `json:"tags"`
	Sources []string `json:"sources,omitempty"`
}

func poolSourceID(raw string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) }

func (c *Config) categoryList() []PoolCategory {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.PoolCategories)
}

func categoriesSetting() settingDef {
	return settingDef{key: "pool_categories", help: "Категории пула", get: func(c *Config) any { return c.PoolCategories },
		parse: func(raw json.RawMessage) (func(*Config), error) {
			var categories []PoolCategory
			if err := json.Unmarshal(raw, &categories); err != nil {
				return nil, err
			}
			ids, names := map[string]bool{}, map[string]bool{}
			for i := range categories {
				category := &categories[i]
				category.Name = strings.TrimSpace(category.Name)
				name := strings.ToLower(category.Name)
				if !channelID.MatchString(category.ID) || name == "" || ids[category.ID] || names[name] {
					return nil, errors.New("У каждой категории должны быть уникальные имя и ID")
				}
				ids[category.ID], names[name] = true, true
			}
			return func(c *Config) { c.PoolCategories = categories }, nil
		}}
}

func (c *Config) poolSourceGroups() []PoolCategory {
	var out []PoolCategory
	seen := map[string]bool{}
	manual := PoolCategory{ID: "manual", Name: "Добавленные вручную"}
	for _, raw := range append(c.getSubscriptions(), c.getUsersSubscriptions()...) {
		key := poolSourceID(raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		name := redact(raw)
		if isServerLink(raw) {
			manual.Sources = append(manual.Sources, key)
			continue
		}
		out = append(out, PoolCategory{ID: key, Name: name})
	}
	out = append(out, manual)
	return out
}

func (c *Config) channelMembership(id string) func(*Node) bool {
	if route, exists := c.routeForChannel(id); exists {
		if len(route.Steps) == 0 {
			return func(*Node) bool { return false }
		}
		return c.matchesRouteStep(route.Steps[len(route.Steps)-1])
	}
	tags := c.channelTags(id)
	groups := map[string]bool{}
	for _, ch := range c.channels() {
		if ch.ID == id {
			for _, group := range ch.Groups {
				groups[group] = true
			}
			break
		}
	}
	for _, cat := range c.categoryList() {
		if groups[cat.ID] {
			for _, tag := range cat.Tags {
				tags[tag] = true
			}
		}
	}
	sources := map[string]bool{}
	for _, group := range c.poolSourceGroups() {
		if groups[group.ID] {
			if group.ID == "manual" {
				for _, id := range group.Sources {
					sources[id] = true
				}
			} else {
				sources[group.ID] = true
			}
		}
	}
	for id:=range groups{if strings.HasPrefix(id,catalogSourcePrefix)||strings.HasPrefix(id,catalogServerPrefix)||id=="manual"{sources[id]=true}}
	return func(n *Node) bool {
		if tags[n.Tag()] {
			return true
		}
		for _, src := range n.Sources {
			if sources[src] {
				return true
			}
		}
		return false
	}
}

var channelID = regexp.MustCompile(`^c[a-f0-9]{32}$`)
var channelKinds = []string{"", modeSpeed, modePing, modeSpread, modeStable}

func channelMode(id, kind string) string {
	if kind == "" {
		return id + "-main"
	}
	return id + "-" + kind
}

func customMode(mode string) (string, string, bool) {
	id, kind, ok := strings.Cut(mode, "-")
	if !ok || !channelID.MatchString(id) {
		return "", "", false
	}
	if kind == "main" {
		return id, "", true
	}
	return id, kind, kind != "" && slices.Contains(channelKinds, kind)
}

func (c *Config) channels() []Channel {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.Channels)
}

func (c *Config) builtinChannel(user User) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.BuiltinChannel != "" && c.BuiltinChannel != "assigned" {
		return c.BuiltinChannel
	}
	return user.Chan()
}

func builtinChannelSetting() settingDef {
	return settingDef{key: "builtin_channel", help: "Канал встроенной группы выдачи",
		get: func(c *Config) any { return c.BuiltinChannel },
		parse: func(raw json.RawMessage) (func(*Config), error) {
			var id string
			if err := json.Unmarshal(raw, &id); err != nil {
				return nil, err
			}
			if id != "" && id != "assigned" && id != chanAdmin && id != chanUsers && !channelID.MatchString(id) {
				return nil, errors.New("Укажите канал балансировщика")
			}
			return func(c *Config) { c.BuiltinChannel = id }, nil
		}}
}

func (c *Config) hasChannel(id string) bool {
	if id == chanAdmin || id == chanUsers {
		return true
	}
	for _, ch := range c.channels() {
		if ch.ID == id {
			return true
		}
	}
	return false
}

func (c *Config) modes() []string {
	out := slices.Clone(allModes)
	for _, ch := range c.channels() {
		if !channelID.MatchString(ch.ID) {
			continue
		}
		for _, kind := range channelKinds {
			out = append(out, channelMode(ch.ID, kind))
		}
	}
	return out
}

func (c *Config) explicitPool(id string) bool {
	if channelID.MatchString(id) {
		return true
	}
	for _, ch := range c.channels() {
		if ch.ID == id {
			return ch.CustomPool || ch.Route != ""
		}
	}
	return false
}

func (c *Config) channelTags(id string) map[string]bool {
	tags := map[string]bool{}
	for _, ch := range c.channels() {
		if ch.ID == id {
			for _, tag := range ch.Tags {
				tags[tag] = true
			}
			break
		}
	}
	return tags
}

func channelsSetting() settingDef {
	return settingDef{key: "channels", help: "Каналы балансировщика", get: func(c *Config) any { return c.Channels },
		parse: func(raw json.RawMessage) (func(*Config), error) {
			var channels []Channel
			if err := json.Unmarshal(raw, &channels); err != nil {
				return nil, err
			}
			ids, names := map[string]bool{}, map[string]bool{}
			for i := range channels {
				ch := &channels[i]
				ch.Name = strings.TrimSpace(ch.Name)
				name := strings.ToLower(ch.Name)
				if (ch.ID != chanAdmin && ch.ID != chanUsers && !channelID.MatchString(ch.ID)) || name == "" || ids[ch.ID] || names[name] {
					return nil, errors.New("У каждого канала должны быть уникальные имя и ID")
				}
				ids[ch.ID], names[name] = true, true
				for mode, binding := range ch.Bindings {
					id, _, ok := customMode(mode)
					if !ok || id != ch.ID || binding.Node == "" || (binding.Policy != policyPin && binding.Policy != policyManual) {
						return nil, errors.New("Некорректное закрепление узла канала")
					}
				}
			}
			return func(c *Config) { c.Channels = channels }, nil
		}}
}
