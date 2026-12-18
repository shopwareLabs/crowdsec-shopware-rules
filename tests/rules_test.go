package tests

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/appsec_rule"
	"gopkg.in/yaml.v3"
)

type ruleFile struct {
	Name        string                   `yaml:"name"`
	Description string                   `yaml:"description"`
	Rules       []appsec_rule.CustomRule `yaml:"rules"`
	Labels      map[string]any           `yaml:"labels"`
}
type requestCase struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Blocked bool              `json:"blocked"`
}

// Use the real CrowdSec YAML converter and the same Coraza version as CrowdSec
// v1.7.6, not a home-grown approximation of JSON flattening or regex matching.
// These are engine-level tests, NOT a test of a running bouncer/Shopware server.
const base = `
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/json(?:;|$)" "id:100,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/x-www-form-urlencoded(?:;|$)" "id:101,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^multipart/form-data(?:;|$)" "id:102,phase:1,pass,nolog,ctl:requestBodyProcessor=MULTIPART"
`

func loadRule(t *testing.T, path string) ruleFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rule ruleFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&rule); err != nil {
		t.Fatal(err)
	}
	if rule.Name == "" || rule.Description == "" || len(rule.Rules) == 0 {
		t.Fatalf("incomplete rule %s", path)
	}
	return rule
}
func compile(t *testing.T, rule ruleFile) string {
	t.Helper()
	var out []string
	for _, r := range rule.Rules {
		text, _, err := r.Convert(appsec_rule.ModsecurityRuleType, rule.Name, rule.Description)
		if err != nil {
			t.Fatalf("%s: %v", rule.Name, err)
		}
		out = append(out, text)
	}
	return strings.Join(out, "\n")
}
func TestRules(t *testing.T) {
	paths, err := filepath.Glob("../appsec-rules/shopware/*.yaml")
	if err != nil || len(paths) == 0 {
		t.Fatal("no rules", err)
	}
	for _, path := range paths {
		slug := strings.TrimSuffix(filepath.Base(path), ".yaml")
		t.Run(slug, func(t *testing.T) {
			rule := loadRule(t, path)
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(base + compile(t, rule)))
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile("cases/" + slug + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var cases []requestCase
			if err := json.Unmarshal(data, &cases); err != nil {
				t.Fatal(err)
			}
			positive, negative := 0, 0
			for _, c := range cases {
				if c.Blocked {
					positive++
				} else {
					negative++
				}
				t.Run(c.Name, func(t *testing.T) {
					tx := waf.NewTransaction()
					defer tx.Close()
					tx.ProcessConnection("192.0.2.1", 12345, "192.0.2.2", 80)
					tx.ProcessURI(c.URI, c.Method, "HTTP/1.1")
					tx.AddRequestHeader("Host", "shop.example.test")
					for k, v := range c.Headers {
						tx.AddRequestHeader(k, v)
					}
					tx.AddRequestHeader("Content-Length", fmt.Sprint(len(c.Body)))
					if it := tx.ProcessRequestHeaders(); it != nil {
						t.Fatalf("unexpected phase 1 interruption: %+v", it)
					}
					if it, _, err := tx.WriteRequestBody([]byte(c.Body)); err != nil || it != nil {
						t.Fatalf("write body: %v %+v", err, it)
					}
					it, err := tx.ProcessRequestBody()
					if err != nil {
						t.Fatal(err)
					}
					if got := it != nil; got != c.Blocked {
						t.Errorf("blocked=%v, want %v; matched rules=%+v", got, c.Blocked, tx.MatchedRules())
					}
				})
			}
			if positive == 0 || negative == 0 {
				t.Fatal("each rule must have block and pass cases")
			}
		})
	}
}

func TestProfiles(t *testing.T) {
	rulePaths, err := filepath.Glob("../appsec-rules/shopware/*.yaml")
	if err != nil || len(rulePaths) == 0 {
		t.Fatal("no rules", err)
	}
	casePaths, err := filepath.Glob("cases/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(casePaths) != len(rulePaths) {
		t.Fatalf("rule/case count mismatch: %d rules, %d case files", len(rulePaths), len(casePaths))
	}

	rules := make(map[string]ruleFile, len(rulePaths))
	for _, path := range rulePaths {
		slug := strings.TrimSuffix(filepath.Base(path), ".yaml")
		rule := loadRule(t, path)
		if rule.Name != "shopware/"+slug {
			t.Fatalf("name mismatch in %s: %s", path, rule.Name)
		}
		rules[slug] = rule
	}
	for _, path := range casePaths {
		slug := strings.TrimSuffix(filepath.Base(path), ".json")
		if _, ok := rules[slug]; !ok {
			t.Fatalf("request cases have no matching rule: %s", path)
		}
	}

	allRules := map[string]bool{}
	for _, profile := range []string{"targeted", "containment"} {
		data, err := os.ReadFile("../appsec-configs/shopware/" + profile + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Name        string   `yaml:"name"`
			Remediation string   `yaml:"default_remediation"`
			Rules       []string `yaml:"inband_rules"`
		}
		if err := yaml.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		if config.Name != "shopware/"+profile || config.Remediation != "ban" {
			t.Fatal("bad config")
		}
		if !slices.IsSorted(config.Rules) {
			t.Fatalf("profile %s rules are not sorted", profile)
		}
		combined := base
		for _, name := range config.Rules {
			if allRules[name] {
				t.Fatalf("duplicate in profiles: %s", name)
			}
			allRules[name] = true
			slug := strings.TrimPrefix(name, "shopware/")
			rule, ok := rules[slug]
			if !ok {
				t.Fatalf("profile %s references unknown rule: %s", profile, name)
			}
			combined += "\n" + compile(t, rule)
		}
		// Also catch duplicate generated SecRule IDs across the complete profile.
		if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(combined)); err != nil {
			t.Fatalf("profile %s: %v", profile, err)
		}
	}
	if len(allRules) != len(rules) {
		t.Fatal("profile/rule count mismatch")
	}
}
