package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
)

type outboundBinding struct {
	Node   string `json:"node"`
	Policy string `json:"policy"`
}

const (
	policyPin    = "pin"
	policyManual = "manual"
)

func outboundKey(mode string) string {
	if mode == "" {
		return "outbound_main"
	}
	return "outbound_" + mode
}

func outboundSettings() []settingDef {
	defs := []settingDef{{
		key:  "node_exclusions",
		help: "исключения из пула: name:текст, server:текст, tag:n-…",
		parse: func(raw json.RawMessage) (func(*Config), error) {
			var rules []string
			if err := json.Unmarshal(raw, &rules); err != nil {
				return nil, fmt.Errorf("node_exclusions: нужен список правил")
			}
			rules, err := normalizeExclusions(rules)
			if err != nil {
				return nil, err
			}
			return func(c *Config) { c.NodeExclusions = rules }, nil
		},
		get: func(c *Config) any { return c.NodeExclusions },
	}}
	for _, mode := range allModes {
		defs = append(defs, settingDef{
			key:  outboundKey(mode),
			help: modeTitle(mode) + ": {node: ID, policy: pin или manual}, пустой node возвращает автоматический выбор",
			parse: func(raw json.RawMessage) (func(*Config), error) {
				var binding outboundBinding
				if err := json.Unmarshal(raw, &binding); err != nil {
					return nil, fmt.Errorf("нужен объект {node, policy}")
				}
				if binding.Node != "" && (len(binding.Node) < 10 || len(binding.Node) > 128 ||
					(binding.Policy != policyPin && binding.Policy != policyManual)) {
					return nil, fmt.Errorf("нужны ID узла и policy: pin или manual")
				}
				return func(c *Config) {
					if binding.Node == "" {
						delete(c.outboundBindings, mode)
						return
					}
					if c.outboundBindings == nil {
						c.outboundBindings = make(map[string]outboundBinding)
					}
					c.outboundBindings[mode] = binding
				}, nil
			},
			get: func(c *Config) any { return c.outboundBindings[mode] },
		})
	}
	return defs
}

func normalizeExclusions(rules []string) ([]string, error) {
	for i, rule := range rules {
		field, value, _ := strings.Cut(strings.ToLower(strings.TrimSpace(rule)), ":")
		value = strings.TrimSpace(value)
		if value == "" || (field != "name" && field != "server" && field != "tag") {
			return nil, fmt.Errorf("node_exclusions[%d]: укажите name:текст, server:текст или tag:n-…", i+1)
		}
		rules[i] = field + ":" + value
	}
	return rules, nil
}

func (n *Node) exclusion(rules []string) string {
	for _, rule := range rules {
		field, value, _ := strings.Cut(rule, ":")
		if (field == "name" && strings.Contains(strings.ToLower(n.Name), value)) ||
			(field == "server" && strings.Contains(strings.ToLower(n.Server), value)) ||
			(field == "tag" && n.Tag() == value) {
			return rule
		}
	}
	return ""
}

func (c *Config) excluded(n *Node) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return n.exclusion(c.NodeExclusions)
}

func (c *Config) binding(mode string) outboundBinding {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if id, _, ok := customMode(mode); ok {
		for _, ch := range c.Channels {
			if ch.ID == id {
				return ch.Bindings[mode]
			}
		}
	}
	return c.outboundBindings[mode]
}

func (c *Config) outboundPolicy() ([]string, map[string]outboundBinding) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	bindings := map[string]outboundBinding{}
	maps.Copy(bindings, c.outboundBindings)
	for _, ch := range c.Channels {
		maps.Copy(bindings, ch.Bindings)
	}
	return c.NodeExclusions, bindings
}

func (n *Node) balancerAllowed(c *Config) bool {
	return c.excluded(n) == "" && n.Allowed(c)
}
