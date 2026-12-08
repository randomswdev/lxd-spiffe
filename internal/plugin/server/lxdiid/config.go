package lxdiid

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/dihedron/lxd-spiffe/internal/plugin/config"
	"github.com/dihedron/lxd-spiffe/internal/plugin/server/lxdserver"
	"github.com/dihedron/lxd-spiffe/internal/policy"
	"github.com/dihedron/lxd-spiffe/internal/proof"
	"github.com/dihedron/lxd-spiffe/internal/selectors"
)

// Config is the plugin_data block of the plugin in the SPIRE Server
// configuration (attestor spec, Configuration → Server).
type Config struct {
	AgentPathTemplate string                      `hcl:"agent_path_template"`
	ProofMode         string                      `hcl:"proof_mode"`
	ClaimOnlyAck      bool                        `hcl:"i_understand_claim_only_is_insecure"`
	ProofTimeout      string                      `hcl:"proof_timeout"`
	ProofDir          string                      `hcl:"proof_dir"`
	Reattest          string                      `hcl:"reattest"`
	Policy            *PolicyConfig               `hcl:"policy"`
	Servers           map[string]lxdserver.Config `hcl:"servers"`
	Selectors         *SelectorsConfig            `hcl:"selectors"`
	Limits            *lxdserver.LimitsConfig     `hcl:"limits"`
	DevMode           bool                        `hcl:"dev_mode"`
}

// PolicyConfig is the policy block (FR-S5).
type PolicyConfig struct {
	AllowPrivileged bool     `hcl:"allow_privileged"`
	DenyConfigKeys  []string `hcl:"deny_config_keys"`
}

// SelectorsConfig is the selectors block (FR-S8).
type SelectorsConfig struct {
	Enable     []string `hcl:"enable"`
	ConfigKeys []string `hcl:"config_keys"`
	UserKeys   []string `hcl:"user_keys"`
}

// configKeys lists the keys Config accepts: any other key is an error.
var configKeys = []string{
	"agent_path_template", "proof_mode", "i_understand_claim_only_is_insecure", "proof_timeout", "proof_dir", "reattest", "dev_mode",
	"policy.allow_privileged", "policy.deny_config_keys",
	"servers.*.url", "servers.*.client_cert_file", "servers.*.client_key_file", "servers.*.bearer_token_file",
	"servers.*.server_cert_fingerprint", "servers.*.ca_bundle_file", "servers.*.projects", "servers.*.keep_alive",
	"selectors.enable", "selectors.config_keys", "selectors.user_keys",
	"limits.max_inflight", "limits.rate_per_sec",
	"limits.breaker_threshold", "limits.breaker_open", "limits.breaker_max_open",
}

// ConfigKeys returns the keys Config accepts, for the documents'
// completeness test (docs/docs_test.go).
func ConfigKeys() []string { return slices.Clone(configKeys) }

// serverError prefixes an error with the servers entry it is about.
const serverError = "server %s: %v"

// pluginName is the attestor's name, the first segment of the agent path.
const pluginName = "lxd_iid"

const (
	defaultPathTemplate = "{{ .PluginName }}/{{ .ServerID }}/{{ .InstanceUUID }}"
	defaultProofDir     = "/run/spire/lxd"
	// sampleUUID renders the path template at Configure.
	sampleUUID = "00000000-0000-4000-8000-000000000000"
)

// The proof modes of proof_mode.
const (
	modeFilePull   = "file_pull"
	modeConfigPush = "config_push"
	modeAuto       = "auto"
	modeNone       = "none"
)

// settings is a validated configuration; Configure replaces it as a whole.
type settings struct {
	trustDomain  string
	mode         string
	proofTimeout time.Duration
	proofDir     string
	reattest     bool
	pathTemplate *template.Template
	// policy is the policy of every server, Projects aside.
	policy    policy.Policy
	selectors selectors.Config
	limits    lxdserver.Limits
	devMode   bool
	servers   []*lxdserver.Server // sorted by id
	// limiter is the plugin's, shared by every configuration.
	limiter *lxdserver.Limiter
}

// pathData is what agent_path_template may use: configured and LXD-sourced
// values only (SEC-15).
type pathData struct {
	PluginName   string
	ServerID     string
	InstanceUUID string
}

// agentPath renders the agent's SPIFFE ID path, after the trust domain's
// /spire/agent/ (FR-S7).
func (s *settings) agentPath(serverID, instanceUUID string) (string, error) {
	var b strings.Builder
	if err := s.pathTemplate.Execute(&b, pathData{PluginName: pluginName, ServerID: serverID, InstanceUUID: instanceUUID}); err != nil {
		return "", fmt.Errorf("agent_path_template: %w", err)
	}
	if err := lxdserver.ValidPath(b.String()); err != nil {
		return "", fmt.Errorf("agent_path_template renders %w", err)
	}
	return b.String(), nil
}

// invalid wraps a configuration error as config.ErrInvalid.
func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", config.ErrInvalid, fmt.Sprintf(format, a...))
}

// newSettings validates c (Validation at Configure) and prepares a client
// per server, without contacting any (FR-S12 checks them on first use).
func newSettings(ctx context.Context, c *Config, trustDomain string) (*settings, error) {
	if trustDomain == "" {
		return nil, invalid("SPIRE passed no trust domain")
	}
	s := &settings{trustDomain: trustDomain, devMode: c.DevMode, reattest: true}
	var err error
	if s.mode, err = proofMode(c); err != nil {
		return nil, err
	}
	// the proof timeout is also the server nonce's lifetime (SEC-03)
	if s.proofTimeout, err = config.Duration("proof_timeout", c.ProofTimeout, 10*time.Second, time.Second, 2*time.Minute); err != nil {
		return nil, err
	}
	if s.proofDir, err = proofDir(c.ProofDir); err != nil {
		return nil, err
	}
	switch c.Reattest {
	case "", "allow":
	case "deny":
		s.reattest = false
	default:
		return nil, invalid("reattest must be allow or deny")
	}
	if s.pathTemplate, err = template.New("agent_path_template").Option("missingkey=error").Parse(cmpOr(c.AgentPathTemplate, defaultPathTemplate)); err != nil {
		return nil, invalid("agent_path_template: %v", err)
	}
	if s.policy, err = policySettings(c.Policy, s.proofDir); err != nil {
		return nil, err
	}
	if c.Selectors != nil {
		s.selectors = selectors.Config{Enable: c.Selectors.Enable, ConfigKeys: c.Selectors.ConfigKeys, UserKeys: c.Selectors.UserKeys}
	}
	if err := s.selectors.Validate(); err != nil {
		return nil, invalid("selectors: %v", err)
	}
	if s.limits, err = lxdserver.ParseLimits(c.Limits); err != nil {
		return nil, err
	}
	if s.servers, err = serverSettings(ctx, c, s); err != nil {
		return nil, err
	}
	if c.DevMode {
		slog.Warn("dev_mode is on: LXD servers without a pin or CA bundle are not verified (SEC-07)")
	}
	return s, nil
}

func cmpOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// proofMode checks proof_mode and the acknowledgement of none (SEC-02).
func proofMode(c *Config) (string, error) {
	mode := cmpOr(c.ProofMode, modeFilePull)
	switch mode {
	case modeFilePull, modeConfigPush, modeAuto:
	case modeNone:
		if !c.ClaimOnlyAck {
			return "", invalid(`proof_mode "none" issues identities on a claim alone: it needs i_understand_claim_only_is_insecure = true (SEC-02)`)
		}
		slog.Warn(`proof_mode is "none": identities are issued on a claim alone, without proof of co-location (SEC-02)`)
	default:
		return "", invalid("proof_mode must be file_pull, config_push, auto or none")
	}
	return mode, nil
}

// proofDir checks proof_dir: an absolute, clean path below /, short enough
// that every proof path fits the protocol's string limit (SEC-11).
func proofDir(dir string) (string, error) {
	dir = cmpOr(dir, defaultProofDir)
	if err := proof.ValidDir(dir); err != nil {
		return "", invalid("%v", err)
	}
	return dir, nil
}

func policySettings(c *PolicyConfig, proofDir string) (policy.Policy, error) {
	p := policy.Policy{ProofDir: proofDir}
	if c == nil {
		return p, nil
	}
	if slices.Contains(c.DenyConfigKeys, "") {
		return p, invalid("policy.deny_config_keys: an empty key")
	}
	p.AllowPrivileged, p.DenyConfigKeys = c.AllowPrivileged, c.DenyConfigKeys
	return p, nil
}

// serverSettings checks the servers entries (FR-S11, FR-S19, SEC-07,
// SEC-08) and prepares their clients.
func serverSettings(ctx context.Context, c *Config, s *settings) ([]*lxdserver.Server, error) {
	if len(c.Servers) == 0 {
		return nil, invalid("servers: at least one LXD server is needed (FR-S11)")
	}
	ids := make([]string, 0, len(c.Servers))
	for id := range c.Servers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []*lxdserver.Server
	for _, id := range ids {
		sc := c.Servers[id]
		if err := lxdserver.Check(id, sc, c.DevMode); err != nil {
			return nil, err
		}
		if _, err := s.agentPath(id, sampleUUID); err != nil {
			return nil, invalid(serverError, id, err)
		}
		srv, err := lxdserver.New(ctx, id, sc, c.DevMode, s.limits.Breaker)
		if err != nil {
			return nil, invalid(serverError, id, err)
		}
		out = append(out, srv)
	}
	return out, nil
}
