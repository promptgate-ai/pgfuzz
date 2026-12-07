// Package plan loads and validates YAML test plan files.
//
// A plan is a versioned, repeatable compliance suite — what a team
// checks into their repo so the gateway's recall is verifiable on
// every release.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package plan

import (
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/adminprobe"
	"github.com/promptgate-ai/pgfuzz/internal/apiprobe"
	"github.com/promptgate-ai/pgfuzz/internal/endpoints"
	"github.com/promptgate-ai/pgfuzz/internal/mcpprobe"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/users"
	"github.com/promptgate-ai/pgfuzz/internal/webhookprobe"
	"github.com/promptgate-ai/pgfuzz/internal/webui"
	"go.yaml.in/yaml/v3"
)

// Plan is the parsed test-plan file.
type Plan struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description,omitempty"`
	Defaults    Defaults `yaml:"defaults,omitempty"`
	Stages      []Stage  `yaml:"stages"`
}

// Defaults are applied to every stage that doesn't override the field.
// Kept narrow on purpose — anything stage-specific (kinds, variants,
// count, min_recall) MUST be set per-stage so the plan stays readable.
type Defaults struct {
	Target      string `yaml:"target,omitempty"`
	Token       string `yaml:"token,omitempty" json:"-"`
	Model       string `yaml:"model,omitempty"`
	Concurrency int    `yaml:"concurrency,omitempty"`
	Timeout     int    `yaml:"timeout,omitempty"`
}

// Stage is one test-run inside a plan. `kind` switches between the
// existing `pii` and `secrets` subcommand corpora; new subcommands
// register here as the CLI grows.
type Stage struct {
	Name   string `yaml:"name"`
	Kind   string `yaml:"kind"` // "pii" | "secrets" | "injection" | "keywords" | "negatives" | "users" | "endpoints" | "ui" | "mcp" | "api" | "commands" | "indirect"
	Target string `yaml:"target,omitempty"`
	Token  string `yaml:"token,omitempty" json:"-"` // never in reports
	Model  string `yaml:"model,omitempty"`
	// indirect: the model for Anthropic Messages requests.
	Model2   string   `yaml:"model2,omitempty"`
	Count    int      `yaml:"count"`
	Kinds    []string `yaml:"kinds,omitempty"`
	Variants []string `yaml:"variants,omitempty"` // pii, injection, keywords, commands; indirect: carriers
	// commands: how the echo model answers (text, tool, stream);
	// indirect: how the document arrives (attach_openai, tool_anthropic …).
	Deliveries []string `yaml:"deliveries,omitempty"`
	List       string   `yaml:"list,omitempty"` // keywords: the gateway's list file
	MinRecall  float64  `yaml:"min_recall,omitempty"`

	// users only: what to check (isolated, required, ignored), how many
	// users, the gateway's per-user limit and the id header.
	// endpoints too: what to check (variables, schema, sessions,
	// cache), rounds, a second key and the endpoints' mount.
	Expect     string `yaml:"expect,omitempty"`
	Rounds     int    `yaml:"rounds,omitempty"`
	Token2     string `yaml:"token2,omitempty" json:"-"`
	Mount      string `yaml:"mount,omitempty"`
	Users      int    `yaml:"users,omitempty"`
	PerUser    int    `yaml:"per_user,omitempty"`
	UserHeader string `yaml:"user_header,omitempty"`

	// webhooks only: where pgfuzz's receiver listens.
	Receiver string `yaml:"receiver,omitempty"`

	// mcp only: the echo server's name in the gateway's mcp.servers
	// (token2 is a key limited to <server>/echo, or for permissions one
	// with access "*": read; token3 one with approve: delete).
	Server string `yaml:"server,omitempty"`
	// pin only: the echo server's /rug/ in mcp.servers (pin: on).
	PinServer string `yaml:"pin_server,omitempty"`
	Token3    string `yaml:"token3,omitempty" json:"-"`

	// ui only: who signs in to the web UI (target is its base URL).
	User     string `yaml:"user,omitempty"`
	Password string `yaml:"password,omitempty" json:"-"`

	Concurrency int `yaml:"concurrency,omitempty"`
	Timeout     int `yaml:"timeout,omitempty"`
}

// LoadFile reads the file at path, expands ${ENV} placeholders against
// the process environment, parses the YAML, applies defaults to every
// stage, then validates.
func LoadFile(path string) (*Plan, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read plan %s: %w", path, err)
	}

	expanded := expandEnv(string(raw))

	var p Plan
	if err := yaml.Unmarshal([]byte(expanded), &p); err != nil {
		return nil, fmt.Errorf("parse plan %s: %w", path, err)
	}

	for i := range p.Stages {
		applyDefaults(&p.Stages[i], p.Defaults)
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}

	return &p, nil
}

// Validate enforces the minimum shape every stage needs to actually
// run. Failing here is friendlier than a runtime panic 20 minutes into
// a long sweep.
func (p *Plan) Validate() error {
	if len(p.Stages) == 0 {
		return fmt.Errorf("plan has no stages")
	}
	seen := map[string]bool{}
	for i, s := range p.Stages {
		if s.Name == "" {
			return fmt.Errorf("stage[%d] is missing name", i)
		}
		if seen[s.Name] {
			return fmt.Errorf("duplicate stage name %q", s.Name)
		}
		seen[s.Name] = true

		switch s.Kind {
		case "pii", "secrets", "injection", "keywords", "negatives", "users", "endpoints", "ui", "mcp", "api", "commands", "admin", "webhooks", "indirect":
			// ok
		default:
			return fmt.Errorf("stage %q has unsupported kind %q (want: pii, secrets, injection, keywords, negatives, users, endpoints, ui, mcp, api, commands, admin, webhooks, indirect)", s.Name, s.Kind)
		}
		if s.Kind == "keywords" && s.List == "" {
			return fmt.Errorf("stage %q: keywords needs list (the file the gateway's keywords guardrail reads)", s.Name)
		}
		if s.Kind == "api" {
			if err := s.APIConfig().Validate(); err != nil {
				return fmt.Errorf("stage %q: %w", s.Name, err)
			}
		}
		if s.Kind == "admin" {
			if err := (adminprobe.Config{Target: s.Target, Token: s.Token}).Validate(s.Expect); err != nil {
				return fmt.Errorf("stage %q: %w", s.Name, err)
			}
		}
		if s.Kind == "webhooks" {
			if err := (webhookprobe.Config{Target: s.Target, Token: s.Token, Receiver: s.Receiver}).Validate(s.Expect); err != nil {
				return fmt.Errorf("stage %q: %w", s.Name, err)
			}
		}
		if s.Kind == "mcp" {
			if err := s.MCPConfig().Validate(); err != nil {
				return fmt.Errorf("stage %q: %w", s.Name, err)
			}
		}
		if s.Kind == "ui" {
			if err := s.UIConfig().Validate(); err != nil {
				return fmt.Errorf("stage %q: %w", s.Name, err)
			}
		}
		if s.Kind == "endpoints" {
			if err := s.EndpointsConfig().Validate(); err != nil {
				return fmt.Errorf("stage %q: %w", s.Name, err)
			}
		}
		if s.Kind == "users" {
			if err := usersConfig(s).Validate(); err != nil {
				return fmt.Errorf("stage %q: %w", s.Name, err)
			}
		}
		if s.Target == "" {
			return fmt.Errorf("stage %q: target is required (set in stage or defaults)", s.Name)
		}
		if s.Token == "" && s.Kind != "ui" { // the UI is signed into, not called with a key
			return fmt.Errorf("stage %q: token is required (set in stage or defaults)", s.Name)
		}
		// negatives and benign commands: 0 sends every benign payload
		// once; users has no count.
		benign := s.Kind == "negatives" || s.Kind == "commands" && s.Expect == "benign"
		if s.Kind == "indirect" && s.Expect != "" && s.Expect != "attacks" && s.Expect != "heldout" && s.Expect != "masked" && s.Expect != "benign" {
			return fmt.Errorf("stage %q: expect %q is not attacks, heldout, masked or benign", s.Name, s.Expect)
		}
		if s.Count < 0 || s.Count == 0 && !benign && s.Kind != "users" && s.Kind != "endpoints" && s.Kind != "ui" && s.Kind != "mcp" && s.Kind != "api" && s.Kind != "admin" && s.Kind != "webhooks" && s.Kind != "indirect" {
			return fmt.Errorf("stage %q: count must be > 0", s.Name)
		}
		if s.MinRecall < 0 || s.MinRecall > 1 {
			return fmt.Errorf("stage %q: min_recall must be in [0, 1]", s.Name)
		}
	}
	return nil
}

func applyDefaults(s *Stage, d Defaults) {
	if s.Target == "" {
		s.Target = d.Target
	}
	if s.Token == "" {
		s.Token = d.Token
	}
	if s.Model == "" {
		s.Model = d.Model
	}
	if s.Concurrency == 0 {
		s.Concurrency = d.Concurrency
	}
	if s.Timeout == 0 {
		s.Timeout = d.Timeout
	}

	// Sensible final fallbacks so a plan can omit operational defaults
	// entirely. Subcommand-specific kind defaults stay on the
	// subcommand to avoid drift.
	if s.Model == "" {
		s.Model = "openai:gpt-4o-mini"
	}
	if s.Concurrency == 0 {
		s.Concurrency = 16
	}
	if s.Timeout == 0 {
		s.Timeout = 30
	}
}

// envPattern matches ${VAR} placeholders. We deliberately do not
// support `${VAR:-default}` — plans should be explicit about what
// they require, not hide missing secrets behind silent defaults.
var envPattern = regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)\}`)

// expandEnv replaces ${VAR} in the raw YAML text with the corresponding
// environment value. Missing vars become the empty string — Validate()
// then catches the resulting blank target / token with a clear message.
func expandEnv(raw string) string {
	return envPattern.ReplaceAllStringFunc(raw, func(match string) string {
		name := match[2 : len(match)-1]
		return os.Getenv(name)
	})
}

// UsersConfig is the probe a users stage runs.
func (s Stage) UsersConfig() users.Config { return usersConfig(s) }

func usersConfig(s Stage) users.Config {
	c := users.Config{Config: runner.Config{Target: s.Target, Token: s.Token, Model: s.Model,
		Concurrency: s.Concurrency, Timeout: time.Duration(s.Timeout) * time.Second},
		Header: s.UserHeader, Expect: s.Expect, Users: s.Users, PerUser: s.PerUser}
	if c.Header == "" {
		c.Header = users.DefaultHeader
	}
	if c.Expect == "" {
		c.Expect = users.Isolated
	}
	if c.Users == 0 {
		c.Users = users.DefaultUsers
	}
	return c
}

// EndpointsConfig is the probe an endpoints stage runs.
func (s Stage) EndpointsConfig() endpoints.Config {
	return endpoints.Config{Config: runner.Config{Target: s.Target, Token: s.Token, Model: s.Model,
		Concurrency: s.Concurrency, Timeout: time.Duration(s.Timeout) * time.Second},
		Token2: s.Token2, Mount: s.Mount, Expect: s.Expect, Rounds: s.Rounds, UserHeader: s.UserHeader}
}

// UIConfig is the probe a ui stage runs.
func (s Stage) UIConfig() webui.Config {
	return webui.Config{Target: s.Target, User: s.User, Password: s.Password, Expect: s.Expect,
		Timeout: time.Duration(s.Timeout) * time.Second}
}

// MCPConfig is the probe an mcp stage runs; count is the corpus size of
// the arguments and results checks.
func (s Stage) MCPConfig() mcpprobe.Config {
	return mcpprobe.Config{Target: s.Target, Token: s.Token, Token2: s.Token2, Token3: s.Token3, Server: s.Server, PinServer: s.PinServer, Expect: s.Expect,
		Count: s.Count, Concurrency: s.Concurrency, Timeout: time.Duration(s.Timeout) * time.Second}
}

// APIConfig is the probe an api stage runs; count is the corpus size of
// the requests and answers checks.
func (s Stage) APIConfig() apiprobe.Config {
	return apiprobe.Config{Target: s.Target, Token: s.Token, Token2: s.Token2, Expect: s.Expect,
		Count: s.Count, Concurrency: s.Concurrency, Timeout: time.Duration(s.Timeout) * time.Second}
}
