package config

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/javadh75/SSHepherd/internal/authkeys"
	"github.com/javadh75/SSHepherd/internal/testkeys"
)

// FuzzLoad fuzzes the manifest trust gate every write passes through. Parse
// must never panic, and anything it accepts must satisfy the invariants
// apply's renderer relies on: every rendered field (server name/host/user,
// desired comments, key options) passes the same safety predicates, and
// each server's rendered authorized_keys re-parses cleanly and re-renders
// byte-exactly — fingerprints, options and comments intact.
func FuzzLoad(f *testing.F) {
	k1, k2 := testkeys.Line(f, 1), testkeys.Line(f, 2)
	seeds := []string{
		"users: [{name: a, operator: true, keys: ['" + testkeys.HybridLine() + "']}]\nservers: [{name: a, host: a, user: a, manage_hybrid_keys: true}]",
		"",
		"users: [",
		manifest(k1, k2),
		// anchors and aliases
		"users: &u\n  - {name: a, keys: [\"" + k1 + "\"]}\nservers: []\naccess: *u\n",
		// huge and negative ports
		"servers:\n  - {name: s, host: h, user: u, port: 99999999999999999999}\n",
		"servers:\n  - {name: s, host: h, user: u, port: -1}\n",
		// escapes in every rendered field
		"users:\n  - {name: \"a\\e[31m\", comment: \"c\\u2028d\", keys: [\"" + k1 + "\"]}\n",
		"servers:\n  - {name: \"s\\e[1A\", host: \"h\\n\", user: \"u\\u202e\"}\n",
		"users:\n  - {name: a, keys: ['from=\"1.2.3.4\\e[2J\" " + k1 + "']}\n",
		// multi-document, wildcard, operator, overrides
		"users: []\n---\nusers: []\n",
		`
users:
  - {name: op, operator: true, keys: ['restrict,command="echo a,b" ` + k1 + ` op@x']}
  - {name: bob, comment: bob@work, keys: ["` + k2 + `"]}
servers:
  - {name: s1, host: h, user: u, authorized_keys_file: "~/.ssh/k"}
  - {name: s2, host: h, user: u, port: 2222, authorized_keys_file: "/etc/%u"}
access:
  - {user: bob, servers: ["*"], except: [s2]}
`,
		// revocation memory: serial, key and access tombstones, a conflict, D1e
		"serial: 7\n" + manifest(k1, k2) + "revoked:\n  - {fingerprint: " + fpFor(f, k1) + ", user: alice, date: 2026-11-08, reason: offboarded}\n  - {user: bob, servers: [web-1, db-9], date: 2026-11-08}\n",
		"serial: -1\nusers: []\n",
		"revoked:\n  - {fingerprint: 'SHA256:x', servers: ['*'], date: '2026-1-8', user: \"a\\e\"}\n",
		// tags, @tag selectors, a blocked grant, reserved names
		`
users:
  - {name: bob, keys: ["` + k2 + `"]}
servers:
  - {name: s1, host: h1, user: root, tags: [prod, a.b_c-d]}
  - {name: s2, host: h2, user: u, tags: [prod, prod]}
  - {name: "@x", host: h3, user: u, tags: [Bad]}
access:
  - {user: bob, servers: ["@prod", s2], except: [s1]}
  - {user: bob, servers: ["@nope"]}
revoked:
  - {user: bob, servers: [s2, "@prod"], date: 2026-11-08}
`,
		`
users:
  - {name: bob, keys: ["` + k2 + `"]}
servers:
  - {name: s1, host: h1, user: root, tags: [prod]}
  - {name: s2, host: h2, user: u, tags: [prod]}
access:
  - {user: bob, servers: ["@prod"]}
revoked:
  - {user: bob, servers: [s2], date: 2026-11-08}
`,
		// groups: a member blocked by a tombstone, an empty group, bad shapes
		`
users:
  - {name: alice, keys: ["` + k1 + `"]}
  - {name: bob, keys: ["` + k2 + `"]}
groups:
  - {name: team, description: d, members: [alice, bob]}
  - {name: empty, members: []}
servers:
  - {name: s1, host: h1, user: root, tags: [prod]}
  - {name: s2, host: h2, user: u, tags: [prod]}
access:
  - {group: team, servers: ["*"], except: [s2]}
  - {group: empty, servers: [s1]}
  - {user: bob, servers: ["@prod"]}
revoked:
  - {user: alice, servers: [s1], date: 2026-11-08}
`,
		"groups:\n  - {name: Bad, members: [x, x]}\n  - {name: Bad}\naccess:\n  - {user: a, group: b, servers: []}\n  - {servers: [s]}\n  - {group: nope, servers: [s]}\n",
		// protected: no key needed, an operator's own wildcard, a redundant entry
		`
users:
  - {name: ci, protected: true, keys: []}
  - {name: alice, protected: true, keys: ["` + k1 + `"]}
  - {name: op, operator: true, keys: ["` + k2 + `"]}
servers:
  - {name: s1, host: h1, user: root, tags: [prod]}
  - {name: s2, host: h2, user: u}
access:
  - {user: ci, servers: [s1]}
  - {user: alice, servers: ["@prod"]}
  - {user: op, servers: ["*"], except: [s2]}
  - {user: op, servers: ["@prod"]}
`,
		// bastions that load: a jump_only hop, a two-hop chain, two users at
		// one address over one route, the operator on "*"
		`
users:
  - {name: op, operator: true, keys: ["` + k1 + `"]}
servers:
  - {name: edge, host: e, user: jump, jump_only: true}
  - {name: mid, host: m, user: u, via: edge}
  - {name: s1, host: h1, user: u, via: mid}
  - {name: s2, host: h1, user: v, via: mid}
access:
  - {user: op, servers: ["*"]}
`,
		// bastions refused: one address over two routes, a via loop, a tag
		// only the jump_only server carries
		`
users:
  - {name: op, operator: true, keys: ["` + k1 + `"]}
servers:
  - {name: edge, host: e, user: jump, jump_only: true, tags: [edge]}
  - {name: mid, host: m, user: u, via: edge}
  - {name: s1, host: h1, user: u, via: mid}
  - {name: s2, host: h1, user: v, via: edge}
  - {name: x, host: x, user: u, via: y}
  - {name: y, host: y, user: u, via: x}
access:
  - {user: op, servers: ["@edge"]}
`,
		// a fleet-wide operator (no own "*") beside a jump_only bastion: the
		// implicit grant skips the bastion
		`
users:
  - {name: op, operator: true, keys: ["` + k1 + `"]}
servers:
  - {name: edge, host: e, user: jump, jump_only: true}
  - {name: s1, host: h1, user: u, via: edge}
`,
		// preserve: rules that load (command and comment) and refused ones:
		// on a jump_only server, both fields, no literal prefix, a probe
		// match, an unterminated \Q, an empty rule (spec S6)
		`
users:
  - {name: alice, keys: ["` + k1 + `"]}
servers:
  - {name: gitea, host: g, user: git, preserve: [{command: '/usr/local/bin/gitea serv key-[0-9]+'}, {comment: 'google-ssh .*'}]}
access:
  - {user: alice, servers: [gitea]}
`,
		`
servers:
  - {name: edge, host: e, user: jump, jump_only: true, preserve: [{comment: 'google-ssh .*'}]}
  - {name: s1, host: h1, user: u, via: edge, preserve: [{command: 'a', comment: 'b'}, {command: '.*'}, {comment: 'user@.*'}, {command: '\Qgitea'}, {}]}
`,
		// preserve: on a jump_only server alone, so checkPreserve sees the
		// manifest if the jump_only refusal is ever dropped
		`
servers:
  - {name: edge, host: e, user: jump, jump_only: true, preserve: [{comment: 'google-ssh .*'}]}
  - {name: s1, host: h1, user: u, via: edge}
`,
		// per-grant restrictions (spec S7): a group, a tag and an operator's
		// implicit grant clashing on s1; refused ones: a widening option, a
		// cert option, a key-line clash in another case, a repeated from=
		`
users:
  - {name: op, operator: true, keys: ["` + k1 + `"]}
  - {name: bob, keys: ['no-pty ` + k2 + `']}
groups:
  - {name: team, members: [op, bob]}
servers:
  - {name: s1, host: h1, user: u, tags: [prod]}
  - {name: s2, host: h2, user: u}
access:
  - {group: team, servers: ["@prod"], options: ['from="10.0.0.0/8"', restrict]}
  - {user: bob, servers: [s1, s2], options: [no-x11-forwarding]}
`,
		"users:\n  - {name: a, keys: ['FROM=\"1.2.3.4\" " + k1 + "']}\nservers:\n  - {name: s, host: h, user: u}\naccess:\n  - {user: a, servers: [s], options: [pty, cert-authority, 'from=\"a\"', 'from=\"b\"']}\n",
		// a tombstone blocks a fleet-wide operator's restricted group grant
		// on s1: the implicit grant still renders it there (checkGrantOptions'
		// sources-equal-render rule; mutant G10b)
		`
users:
  - {name: op, operator: true, keys: ["` + k1 + `"]}
groups:
  - {name: ops, members: [op]}
servers:
  - {name: s1, host: h1, user: u}
  - {name: s2, host: h2, user: u}
access:
  - {group: ops, servers: ["*"], options: [restrict]}
revoked:
  - {user: op, servers: [s1], date: 2026-11-10}
`,
		// one grant option smuggling clauses, then a second key, past an
		// early closing quote (PRD-6 repair): refused, so checkRenderRoundTrip
		// never sees a rendered line that parses back as something else
		"users:\n  - {name: a, keys: ['restrict " + k1 + "']}\nservers:\n  - {name: s, host: h, user: u}\naccess:\n  - {user: a, servers: [s], options: ['from=\"10.0.0.0/8\",pty,port-forwarding']}\n",
		"users:\n  - {name: a, keys: ['" + k1 + "']}\nservers:\n  - {name: s, host: h, user: u}\naccess:\n  - {user: a, servers: [s], options: ['from=\"10.0.0.0/8\" " + k2 + " \"']}\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	// The CLI goldens are real generated manifests (import/adopt output).
	goldens, _ := filepath.Glob(filepath.Join("..", "..", "cmd", "sshepherd", "testdata", "*.golden"))
	for _, g := range goldens {
		if data, err := os.ReadFile(g); err == nil { // #nosec G304 -- fixed test fixture glob
			f.Add(data)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		for _, s := range cfg.Servers {
			for _, field := range []string{s.Name, s.Host, s.User} {
				if issue := ServerFieldIssue(field); issue != "" {
					t.Fatalf("accepted server field %q %s", field, issue)
				}
			}
			if issue := ServerNameIssue(s.Name); issue != "" {
				t.Fatalf("accepted server name %q %s", s.Name, issue)
			}
			for _, tag := range s.Tags {
				if !tagShape.MatchString(tag) {
					t.Fatalf("accepted tag %q on %q", tag, s.Name)
				}
			}
			checkRenderRoundTrip(t, cfg, s.Name)
			checkPreserve(t, cfg, s)
			checkGrantOptions(t, cfg, s)
		}
		for _, s := range cfg.Servers {
			chain := cfg.Chain(s)
			if len(chain) > MaxViaDepth || slices.Contains(chain, s.Name) {
				t.Fatalf("accepted %q behind chain %v", s.Name, chain)
			}
			for _, hop := range chain {
				if _, ok := cfg.ServerNamed(hop); !ok {
					t.Fatalf("accepted %q via %q, which is not a server", s.Name, hop)
				}
			}
			if s.JumpOnly && len(cfg.DesiredFor(s.Name)) > 0 {
				t.Fatalf("jump_only %q renders keys", s.Name)
			}
		}
		for pair := range cfg.blocked {
			if cfg.Covers(pair.user, pair.server) || slices.Contains(cfg.grants[pair.server], pair.user) {
				t.Fatalf("blocked pair %+v is still granted", pair)
			}
		}
		for _, g := range cfg.Groups {
			if !tagShape.MatchString(g.Name) {
				t.Fatalf("accepted group name %q", g.Name)
			}
			for _, m := range g.Members {
				if !slices.ContainsFunc(cfg.Users, func(u User) bool { return u.Name == m }) {
					t.Fatalf("accepted unknown member %q in group %q", m, g.Name)
				}
			}
		}
		for _, a := range cfg.Access {
			if (a.User == "") == (a.Group == "") {
				t.Fatalf("accepted access entry %+v with neither or both of user and group", a)
			}
		}
		for _, u := range cfg.Users {
			if !cfg.FleetWide(u.Name) {
				continue
			}
			if !u.Operator || slices.ContainsFunc(cfg.Access, func(a Access) bool { return a.User == u.Name && slices.Contains(a.Servers, "*") }) {
				t.Fatalf("user %q is fleet-wide but is no operator, or holds its own wildcard", u.Name)
			}
			for _, s := range cfg.Servers {
				if s.JumpOnly {
					continue // the implicit grant skips a jump_only server (spec S5)
				}
				if !slices.Contains(desiredFPs(cfg, s.Name), cfg.keysByUser[u.Name][0].Fingerprint) {
					t.Fatalf("fleet-wide operator %q is not desired on %q", u.Name, s.Name)
				}
			}
		}
		if cfg.Serial() > MaxSerial {
			t.Fatalf("accepted serial %d over %d", cfg.Serial(), MaxSerial)
		}
		names := make(map[string]bool, len(cfg.Servers))
		for _, s := range cfg.Servers {
			names[s.Name] = true
		}
		for _, tb := range cfg.Tombstones {
			for _, v := range []string{tb.User, tb.Reason} {
				if authkeys.RenderTextIssue(v) != "" || len(v) > maxTombstoneText {
					t.Fatalf("accepted tombstone text %q", v)
				}
			}
		}
		for _, c := range cfg.Conflicts() {
			for _, s := range c.Servers {
				if !names[s] {
					t.Fatalf("conflict %+v names unknown server %q", c, s)
				}
			}
		}
	})
}

func fpFor(tb testing.TB, line string) string {
	tb.Helper()
	k, err := authkeys.ParseManagedLine(line)
	if err != nil || k == nil {
		tb.Fatalf("fpFor: %v", err)
	}
	return k.Fingerprint
}

// checkRenderRoundTrip renders server's desired file exactly as apply does
// and asserts it parses back without loss and re-renders byte-identically.
func checkRenderRoundTrip(t *testing.T, cfg *Config, server string) {
	t.Helper()
	desired := cfg.DesiredFor(server)
	entries := make([]authkeys.RenderEntry, 0, len(desired))
	for _, k := range desired {
		u, ok := cfg.OwnerOf(k.Fingerprint)
		if !ok {
			t.Fatalf("server %q: desired key %s has no owner", server, k.Fingerprint)
		}
		comment := DesiredComment(u, k)
		if issue := authkeys.RenderTextIssue(comment); issue != "" {
			t.Fatalf("server %q: accepted comment %q %s", server, comment, issue)
		}
		for _, opt := range k.Options {
			if issue := optionIssue(opt); issue != "" {
				t.Fatalf("server %q: accepted option %q %s", server, opt, issue)
			}
		}
		entries = append(entries, authkeys.RenderEntry{Key: k, Comment: comment})
	}
	out, err := authkeys.Render(entries)
	if err != nil {
		t.Fatalf("server %q: Render: %v", server, err)
	}
	srv, _ := cfg.ServerNamed(server)
	back, perrs := authkeys.ParseFileForServer(out, srv.ManageHybridKeys)
	if len(perrs) > 0 || len(back) != len(entries) {
		t.Fatalf("server %q: rendered file does not re-parse (%d keys of %d, errs %v):\n%s",
			server, len(back), len(entries), perrs, out)
	}
	again := make([]authkeys.RenderEntry, len(back))
	for i, k := range back {
		want := entries[i]
		if k.Fingerprint != want.Key.Fingerprint || k.Comment != want.Comment ||
			!slices.Equal(k.Options, want.Key.Options) {
			t.Fatalf("server %q: line %d came back as %+v, want %+v", server, i+1, k, want)
		}
		again[i] = authkeys.RenderEntry{Key: k, Comment: k.Comment}
	}
	out2, err := authkeys.Render(again)
	if err != nil || !bytes.Equal(out, out2) {
		t.Fatalf("server %q: re-render differs (err %v):\n%s\n---\n%s", server, err, out, out2)
	}
}

// checkPreserve: an accepted server's preserve: rules are all compiled, none
// sits on a jump_only server, and none matches a probe (spec S6).
func checkPreserve(t *testing.T, cfg *Config, s Server) {
	t.Helper()
	rules := cfg.preserve[s.Name]
	if len(rules) != len(s.Preserve) || (s.JumpOnly && len(rules) > 0) {
		t.Fatalf("server %q: %d of %d preserve: rules compiled (jump_only %v)", s.Name, len(rules), len(s.Preserve), s.JumpOnly)
	}
	for _, r := range rules {
		for _, p := range preserveProbes {
			if r.re.MatchString(p) {
				t.Fatalf("server %q: accepted preserve: pattern %q, which matches %q", s.Name, r.re.String(), p)
			}
		}
	}
}

// checkGrantOptions (spec S7): on an accepted server each desired key keeps
// its key line's options as a prefix and adds only restrictions, the whole
// line passes OptionIssue, and a user with keys renders there exactly when a
// grant source reaches it.
func checkGrantOptions(t *testing.T, cfg *Config, s Server) {
	t.Helper()
	desired := cfg.DesiredFor(s.Name)
	for _, k := range desired {
		u, _ := cfg.OwnerOf(k.Fingerprint) // checkRenderRoundTrip already proved an owner
		i := slices.IndexFunc(cfg.keysByUser[u.Name], func(l authkeys.Key) bool { return l.Fingerprint == k.Fingerprint })
		line := cfg.keysByUser[u.Name][i].Options
		if len(k.Options) < len(line) || !slices.Equal(k.Options[:len(line)], line) {
			t.Fatalf("server %q: %s renders %q, which does not start with its key line's %q", s.Name, k.Fingerprint, k.Options, line)
		}
		for _, o := range k.Options[len(line):] {
			if !authkeys.IsRestriction(o) {
				t.Fatalf("server %q: a grant added %q, which is not a restriction", s.Name, o)
			}
		}
		if err := authkeys.OptionIssue(k.Options); err != nil {
			t.Fatalf("server %q: rendered options %q: %v", s.Name, k.Options, err)
		}
	}
	for _, u := range cfg.Users {
		keys := cfg.keysByUser[u.Name]
		if len(keys) == 0 {
			continue
		}
		rendered := slices.ContainsFunc(desired, func(k authkeys.Key) bool { return k.Fingerprint == keys[0].Fingerprint })
		if reached := len(cfg.grantSources(u.Name, s)) > 0; reached != rendered {
			t.Fatalf("server %q: user %q reached by a grant source = %v, rendered = %v", s.Name, u.Name, reached, rendered)
		}
	}
}
