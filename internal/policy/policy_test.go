package policy

import (
	"strings"
	"testing"
)

const validPolicy = `
version: 1
disabled: false

defaults:
  valid_after_offset_seconds: -30
  max_valid_for_seconds: 900
  allowed_public_key_types:
    - "ssh-ed25519"

rules:
  - name: "prod-deploy"
    enabled: true
    match:
      jwt:
        issuer: "https://token.actions.githubusercontent.com"
        audience: "ssh-ca-prod"
        claims_exact:
          repository: "your-org/your-repo"
          ref: "refs/heads/main"
    certificate:
      principals: ["gha-prod-deploy"]
      valid_for_seconds: 600
      key_id_template: "gha:${repository}:${run_id}:${run_attempt}"
`

func TestParseValidPolicy(t *testing.T) {
	p, err := Parse([]byte(validPolicy))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(p.Rules) != 1 || p.Rules[0].Name != "prod-deploy" {
		t.Fatalf("unexpected rules: %+v", p.Rules)
	}
	if p.MaxValidForSeconds() != 900 || p.ValidAfterOffsetSeconds() != -30 {
		t.Fatalf("unexpected defaults")
	}
	if got := p.Issuers(); len(got) != 1 || got[0] != "https://token.actions.githubusercontent.com" {
		t.Fatalf("Issuers() = %v", got)
	}
}

func TestParseDefaultsApplied(t *testing.T) {
	minimal := `
version: 1
rules:
  - name: "r1"
    match:
      jwt:
        issuer: "https://example.com"
        audience: "aud"
    certificate:
      principals: ["p"]
      valid_for_seconds: 600
      key_id_template: "x:${sub}"
`
	p, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.MaxValidForSeconds() != DefaultMaxValidForSeconds {
		t.Errorf("MaxValidForSeconds = %d", p.MaxValidForSeconds())
	}
	if p.ValidAfterOffsetSeconds() != DefaultValidAfterOffsetSeconds {
		t.Errorf("ValidAfterOffsetSeconds = %d", p.ValidAfterOffsetSeconds())
	}
	if got := p.AllowedPublicKeyTypes(); len(got) != 1 || got[0] != "ssh-ed25519" {
		t.Errorf("AllowedPublicKeyTypes = %v", got)
	}
	if ext := p.ExtensionsFor(&p.Rules[0]); ext != (Extensions{}) {
		t.Errorf("extensions should default to all-disabled, got %+v", ext)
	}
	if !p.Rules[0].IsEnabled() {
		t.Errorf("rule without enabled flag must default to enabled")
	}
}

// defaultsInheritPolicy sets valid_for_seconds, key_id_template, and
// source_address in the defaults block and omits them from the rule, so the
// rule must inherit all three.
const defaultsInheritPolicy = `
version: 1
defaults:
  valid_for_seconds: 450
  key_id_template: "gha:${repository}:${run_id}"
  source_address:
    - "192.0.2.0/24"
rules:
  - name: "r1"
    match:
      jwt:
        issuer: "https://example.com"
        audience: "aud"
    certificate:
      principals: ["p"]
`

func TestDefaultsInherited(t *testing.T) {
	p, err := Parse([]byte(defaultsInheritPolicy))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	r := &p.Rules[0]
	if got := p.ValidForSecondsFor(r); got != 450 {
		t.Errorf("ValidForSecondsFor = %d, want 450", got)
	}
	if got := p.KeyIDTemplateFor(r); got != "gha:${repository}:${run_id}" {
		t.Errorf("KeyIDTemplateFor = %q", got)
	}
	if got := p.SourceAddressFor(r); len(got) != 1 || got[0] != "192.0.2.0/24" {
		t.Errorf("SourceAddressFor = %v", got)
	}
}

func TestDefaultsOverriddenByRule(t *testing.T) {
	src := strings.Replace(defaultsInheritPolicy,
		`      principals: ["p"]`,
		"      principals: [\"p\"]\n      valid_for_seconds: 120\n      key_id_template: \"r:${sub}\"\n      source_address:\n        - \"203.0.113.0/24\"",
		1)
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	r := &p.Rules[0]
	if got := p.ValidForSecondsFor(r); got != 120 {
		t.Errorf("ValidForSecondsFor = %d, want 120 (rule overrides default)", got)
	}
	if got := p.KeyIDTemplateFor(r); got != "r:${sub}" {
		t.Errorf("KeyIDTemplateFor = %q, want rule value", got)
	}
	if got := p.SourceAddressFor(r); len(got) != 1 || got[0] != "203.0.113.0/24" {
		t.Errorf("SourceAddressFor = %v, want rule value", got)
	}
}

func TestDefaultsMissingRequiredFields(t *testing.T) {
	// Neither the rule nor defaults set valid_for_seconds / key_id_template.
	const noDefaults = `
version: 1
rules:
  - name: "r1"
    match:
      jwt:
        issuer: "https://example.com"
        audience: "aud"
    certificate:
      principals: ["p"]
`
	cases := []struct {
		name     string
		mutate   func(string) string
		contains string
	}{
		{"valid_for_seconds missing everywhere", func(s string) string {
			// Provide key_id_template only, so the error isolates valid_for_seconds.
			return strings.Replace(s, `      principals: ["p"]`,
				"      principals: [\"p\"]\n      key_id_template: \"x:${sub}\"", 1)
		}, "valid_for_seconds is required"},
		{"key_id_template missing everywhere", func(s string) string {
			return strings.Replace(s, `      principals: ["p"]`,
				"      principals: [\"p\"]\n      valid_for_seconds: 300", 1)
		}, "key_id_template is required"},
		{"default valid_for_seconds over max", func(s string) string {
			return strings.Replace(s, "version: 1",
				"version: 1\ndefaults:\n  max_valid_for_seconds: 300\n  valid_for_seconds: 600\n  key_id_template: \"x:${sub}\"", 1)
		}, "defaults.valid_for_seconds 600 exceeds"},
		{"default key_id_template malformed", func(s string) string {
			return strings.Replace(s, "version: 1",
				"version: 1\ndefaults:\n  valid_for_seconds: 300\n  key_id_template: \"x:$sub\"", 1)
		}, "defaults.key_id_template"},
		{"default source_address not CIDR", func(s string) string {
			return strings.Replace(s, "version: 1",
				"version: 1\ndefaults:\n  valid_for_seconds: 300\n  key_id_template: \"x:${sub}\"\n  source_address:\n    - \"192.0.2.10\"", 1)
		}, "defaults.source_address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.mutate(noDefaults)))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.contains)
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("error %q does not contain %q", err, tc.contains)
			}
		})
	}
}

// withCertField appends a field to the rule's certificate block.
func withCertField(policyYAML, field string) string {
	const anchor = `      key_id_template: "gha:${repository}:${run_id}:${run_attempt}"`
	return strings.Replace(policyYAML, anchor, anchor+"\n      "+field, 1)
}

func TestParseCertificateRestrictions(t *testing.T) {
	src := withCertField(validPolicy, `force_command: "/usr/local/bin/deploy.sh"`)
	src = withCertField(src, "source_address:\n        - \"192.0.2.0/24\"\n        - \"2001:db8::/32\"")
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	c := p.Rules[0].Certificate
	if c.ForceCommand != "/usr/local/bin/deploy.sh" {
		t.Errorf("ForceCommand = %q", c.ForceCommand)
	}
	if len(c.SourceAddress) != 2 || c.SourceAddress[0] != "192.0.2.0/24" {
		t.Errorf("SourceAddress = %v", c.SourceAddress)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(string) string
		contains string
	}{
		{"unknown field", func(s string) string {
			return s + "\nunknown_field: true\n"
		}, "field unknown_field not found"},
		{"aws match rejected", func(s string) string {
			return strings.Replace(s, "    match:\n", "    match:\n      aws:\n        account_id: \"123456789012\"\n", 1)
		}, "field aws not found"},
		{"bad version", func(s string) string {
			return strings.Replace(s, "version: 1", "version: 2", 1)
		}, "unsupported version"},
		{"ttl over max", func(s string) string {
			return strings.Replace(s, "valid_for_seconds: 600", "valid_for_seconds: 1200", 1)
		}, "exceeds"},
		{"empty principals", func(s string) string {
			return strings.Replace(s, `principals: ["gha-prod-deploy"]`, "principals: []", 1)
		}, "principals"},
		{"principal with space", func(s string) string {
			return strings.Replace(s, `principals: ["gha-prod-deploy"]`, `principals: ["gha prod deploy"]`, 1)
		}, "outside"},
		{"principal with newline", func(s string) string {
			return strings.Replace(s, `principals: ["gha-prod-deploy"]`, "principals: [\"gha\\nroot\"]", 1)
		}, "outside"},
		{"principal too long", func(s string) string {
			long := strings.Repeat("a", 129)
			return strings.Replace(s, `principals: ["gha-prod-deploy"]`, `principals: ["`+long+`"]`, 1)
		}, "outside"},
		{"key_id_template literal newline", func(s string) string {
			return strings.Replace(s, `key_id_template: "gha:${repository}:${run_id}:${run_attempt}"`,
				"key_id_template: \"gha:${repository}\\nx\"", 1)
		}, "literal text"},
		{"missing key_id_template", func(s string) string {
			return strings.Replace(s, `key_id_template: "gha:${repository}:${run_id}:${run_attempt}"`, "", 1)
		}, "key_id_template"},
		{"missing audience", func(s string) string {
			return strings.Replace(s, `audience: "ssh-ca-prod"`, "", 1)
		}, "audience"},
		{"unsupported key type", func(s string) string {
			return strings.Replace(s, `- "ssh-ed25519"`, `- "ssh-rsa"`, 1)
		}, "unsupported public key type"},
		{"malformed template", func(s string) string {
			return strings.Replace(s, "gha:${repository}", "gha:$repository", 1)
		}, "malformed variable"},
		{"duplicate rule names", func(s string) string {
			dup := strings.Replace(strings.SplitAfter(s, "rules:\n")[1], "ssh-ca-prod", "ssh-ca-other", 1)
			return s + "\n" + dup
		}, "duplicate rule name"},
		{"source_address not CIDR", func(s string) string {
			return withCertField(s, `source_address: ["192.0.2.10"]`)
		}, "CIDR"},
		{"force_command templating", func(s string) string {
			return withCertField(s, `force_command: "deploy ${repository}"`)
		}, "templating"},
		{"force_command control char", func(s string) string {
			return withCertField(s, "force_command: \"deploy\\tnow\"")
		}, "control character"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.mutate(validPolicy)))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.contains)
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("error %q does not contain %q", err, tc.contains)
			}
		})
	}
}

func testIdentity() *Identity {
	return &Identity{
		Issuer:    "https://token.actions.githubusercontent.com",
		Audiences: []string{"ssh-ca-prod"},
		Claims: map[string]any{
			"repository":  "your-org/your-repo",
			"ref":         "refs/heads/main",
			"run_id":      "123456789",
			"run_attempt": "1",
		},
	}
}

func TestEvaluateSingleMatch(t *testing.T) {
	p, _ := Parse([]byte(validPolicy))
	d := p.Evaluate(testIdentity())
	if !d.Allowed || d.Rule.Name != "prod-deploy" {
		t.Fatalf("expected allow by prod-deploy, got %+v", d)
	}
}

func TestEvaluateDenies(t *testing.T) {
	t.Run("no match on claim mismatch", func(t *testing.T) {
		p, _ := Parse([]byte(validPolicy))
		id := testIdentity()
		id.Claims["ref"] = "refs/heads/feature"
		if d := p.Evaluate(id); d.Allowed || d.Reason != ReasonNoRuleMatched {
			t.Fatalf("expected no_rule_matched, got %+v", d)
		}
	})
	t.Run("missing claim denies", func(t *testing.T) {
		p, _ := Parse([]byte(validPolicy))
		id := testIdentity()
		delete(id.Claims, "ref")
		if d := p.Evaluate(id); d.Allowed {
			t.Fatalf("absent claim must not match")
		}
	})
	t.Run("audience mismatch denies", func(t *testing.T) {
		p, _ := Parse([]byte(validPolicy))
		id := testIdentity()
		id.Audiences = []string{"ssh-ca-staging"}
		if d := p.Evaluate(id); d.Allowed {
			t.Fatalf("audience mismatch must deny")
		}
	})
	t.Run("disabled policy denies", func(t *testing.T) {
		p, _ := Parse([]byte(strings.Replace(validPolicy, "disabled: false", "disabled: true", 1)))
		if d := p.Evaluate(testIdentity()); d.Allowed || d.Reason != ReasonPolicyDisabled {
			t.Fatalf("expected policy_disabled, got %+v", d)
		}
	})
	t.Run("disabled rule does not match", func(t *testing.T) {
		p, _ := Parse([]byte(strings.Replace(validPolicy, "enabled: true", "enabled: false", 1)))
		if d := p.Evaluate(testIdentity()); d.Allowed {
			t.Fatalf("disabled rule must not match")
		}
	})
	t.Run("multiple matches deny", func(t *testing.T) {
		second := strings.Replace(strings.SplitAfter(validPolicy, "rules:\n")[1], "prod-deploy", "prod-deploy-2", 1)
		p, err := Parse([]byte(validPolicy + "\n" + second))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		d := p.Evaluate(testIdentity())
		if d.Allowed || d.Reason != ReasonMultipleRules {
			t.Fatalf("expected multiple_rules_matched, got %+v", d)
		}
		if len(d.MatchedRules) != 2 {
			t.Fatalf("MatchedRules = %v", d.MatchedRules)
		}
	})
}

func TestExplainRule(t *testing.T) {
	p, _ := Parse([]byte(validPolicy))
	id := testIdentity()
	id.Claims["ref"] = "refs/heads/feature"
	ok, why := ExplainRule(&p.Rules[0], id)
	if ok || !strings.Contains(why, `claim "ref" mismatch`) {
		t.Fatalf("ok=%v why=%q", ok, why)
	}
}

// ownerRepoPolicy matches via the owner/reponame split rather than a
// claims_exact repository entry. testIdentity() has repository
// "your-org/your-repo".
const ownerRepoPolicy = `
version: 1
rules:
  - name: "prod-deploy"
    match:
      jwt:
        issuer: "https://token.actions.githubusercontent.com"
        audience: "ssh-ca-prod"
        owner: "your-org"
        reponame: "your-repo"
    certificate:
      principals: ["gha-prod-deploy"]
      valid_for_seconds: 600
      key_id_template: "gha:${repository}:${run_id}:${run_attempt}"
`

func TestParseOwnerRepository(t *testing.T) {
	p, err := Parse([]byte(ownerRepoPolicy))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	m := p.Rules[0].Match.JWT
	if m.Owner != "your-org" || m.RepoName != "your-repo" {
		t.Fatalf("owner=%q reponame=%q", m.Owner, m.RepoName)
	}
}

func TestParseOwnerRepositoryRejectsSlash(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(string) string
		contains string
	}{
		{"owner with slash", func(s string) string {
			return strings.Replace(s, `owner: "your-org"`, `owner: "your-org/your-repo"`, 1)
		}, "match.jwt.owner"},
		{"reponame with slash", func(s string) string {
			return strings.Replace(s, `reponame: "your-repo"`, `reponame: "your-org/your-repo"`, 1)
		}, "match.jwt.reponame"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.mutate(ownerRepoPolicy)))
			if err == nil || !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("expected error containing %q, got %v", tc.contains, err)
			}
		})
	}
}

func TestEvaluateOwnerRepository(t *testing.T) {
	parse := func(t *testing.T, owner, repo string) *Policy {
		t.Helper()
		src := ownerRepoPolicy
		if owner == "" {
			src = strings.Replace(src, "        owner: \"your-org\"\n", "", 1)
		} else {
			src = strings.Replace(src, `owner: "your-org"`, `owner: "`+owner+`"`, 1)
		}
		if repo == "" {
			src = strings.Replace(src, "        reponame: \"your-repo\"\n", "", 1)
		} else {
			src = strings.Replace(src, `reponame: "your-repo"`, `reponame: "`+repo+`"`, 1)
		}
		p, err := Parse([]byte(src))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return p
	}

	t.Run("both match", func(t *testing.T) {
		if d := parse(t, "your-org", "your-repo").Evaluate(testIdentity()); !d.Allowed {
			t.Fatalf("expected allow, got %+v", d)
		}
	})
	t.Run("owner only matches any repo", func(t *testing.T) {
		if d := parse(t, "your-org", "").Evaluate(testIdentity()); !d.Allowed {
			t.Fatalf("expected allow, got %+v", d)
		}
	})
	t.Run("reponame only matches any owner", func(t *testing.T) {
		if d := parse(t, "", "your-repo").Evaluate(testIdentity()); !d.Allowed {
			t.Fatalf("expected allow, got %+v", d)
		}
	})
	t.Run("owner mismatch denies", func(t *testing.T) {
		if d := parse(t, "other-org", "your-repo").Evaluate(testIdentity()); d.Allowed {
			t.Fatalf("owner mismatch must deny")
		}
	})
	t.Run("reponame mismatch denies", func(t *testing.T) {
		if d := parse(t, "your-org", "other-repo").Evaluate(testIdentity()); d.Allowed {
			t.Fatalf("reponame mismatch must deny")
		}
	})
	t.Run("missing repository claim denies", func(t *testing.T) {
		id := testIdentity()
		delete(id.Claims, "repository")
		if d := parse(t, "your-org", "your-repo").Evaluate(id); d.Allowed {
			t.Fatalf("absent repository claim must deny")
		}
	})
	t.Run("repository claim without slash denies", func(t *testing.T) {
		id := testIdentity()
		id.Claims["repository"] = "noslash"
		if d := parse(t, "your-org", "your-repo").Evaluate(id); d.Allowed {
			t.Fatalf("repository claim without '/' must deny")
		}
	})
}

func TestExplainRuleOwnerRepository(t *testing.T) {
	p, _ := Parse([]byte(ownerRepoPolicy))
	id := testIdentity()
	id.Claims["repository"] = "your-org/other-repo"
	ok, why := ExplainRule(&p.Rules[0], id)
	if ok || !strings.Contains(why, "reponame mismatch") {
		t.Fatalf("ok=%v why=%q", ok, why)
	}
}

func TestHybridPublicKeyTypeAllowed(t *testing.T) {
	p, err := Parse([]byte(strings.Replace(validPolicy, `- "ssh-ed25519"`, `- "ssh-mldsa44-ed25519"`, 1)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := p.AllowedPublicKeyTypes(); len(got) != 1 || got[0] != "ssh-mldsa44-ed25519" {
		t.Errorf("AllowedPublicKeyTypes = %v", got)
	}
}
