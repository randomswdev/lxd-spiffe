// Package lxdserver holds what the server-side attestor plugins share to
// reach LXD (attestor spec FR-S11, FR-S12, FR-S15, FR-S19, SEC-07, SEC-08,
// SEC-09): a configured LXD server with its client and circuit breaker, the
// limits on concurrent attestations, and the checks of the servers block.
package lxdserver

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/dihedron/lxd-spiffe/internal/claim"
	"github.com/dihedron/lxd-spiffe/internal/limits"
	"github.com/dihedron/lxd-spiffe/internal/lxd"
	"github.com/dihedron/lxd-spiffe/internal/plugin/config"
)

// Config is one entry of servers; its key is the server_id (FR-S11).
type Config struct {
	URL                   string   `hcl:"url"`
	ClientCertFile        string   `hcl:"client_cert_file"`
	ClientKeyFile         string   `hcl:"client_key_file"`
	BearerTokenFile       string   `hcl:"bearer_token_file"`
	ServerCertFingerprint string   `hcl:"server_cert_fingerprint"`
	CABundleFile          string   `hcl:"ca_bundle_file"`
	Projects              []string `hcl:"projects"`
	KeepAlive             bool     `hcl:"keep_alive"`
}

// LimitsConfig is the limits block (SEC-09, FR-S15).
type LimitsConfig struct {
	MaxInflight      int    `hcl:"max_inflight"`
	RatePerSec       int    `hcl:"rate_per_sec"`
	BreakerThreshold int    `hcl:"breaker_threshold"`
	BreakerOpen      string `hcl:"breaker_open"`
	BreakerMaxOpen   string `hcl:"breaker_max_open"`
}

// Limits are the limits of SEC-09.
type Limits struct {
	MaxInflight int
	RatePerSec  int
	Breaker     BreakerSettings
}

// BreakerSettings are a server's circuit breaker's (FR-S15): it opens after
// Threshold transport failures in a row, for Open, doubling up to MaxOpen.
type BreakerSettings struct {
	Threshold     int
	Open, MaxOpen time.Duration
}

// invalid wraps a configuration error as config.ErrInvalid.
func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", config.ErrInvalid, fmt.Sprintf(format, a...))
}

// ParseLimits validates the limits block, whose defaults apply when it is
// nil or a value is 0.
func ParseLimits(c *LimitsConfig) (Limits, error) {
	l := Limits{MaxInflight: 16, RatePerSec: 20}
	if c == nil {
		c = &LimitsConfig{}
	}
	bounded := func(key string, v, def, maxValue int) (int, error) {
		switch {
		case v == 0:
			return def, nil
		case v < 0 || v > maxValue:
			return 0, invalid("limits.%s must be between 1 and %d", key, maxValue)
		}
		return v, nil
	}
	var err error
	if l.MaxInflight, err = bounded("max_inflight", c.MaxInflight, 16, 1024); err != nil {
		return l, err
	}
	if l.RatePerSec, err = bounded("rate_per_sec", c.RatePerSec, 20, 10000); err != nil {
		return l, err
	}
	b := &l.Breaker
	if b.Threshold, err = bounded("breaker_threshold", c.BreakerThreshold, 5, 100); err != nil {
		return l, err
	}
	if b.Open, err = config.Duration("limits.breaker_open", c.BreakerOpen, 5*time.Second, time.Second, 5*time.Minute); err != nil {
		return l, err
	}
	b.MaxOpen, err = config.Duration("limits.breaker_max_open", c.BreakerMaxOpen, max(time.Minute, b.Open), b.Open, time.Hour)
	return l, err
}

// Check checks one servers entry, its credential files included, before a
// client is made for it (FR-S11, FR-S19, SEC-07, SEC-08).
func Check(id string, sc Config, devMode bool) error {
	if err := ValidSegment(id); err != nil {
		return invalid("server id %q: %v (it is the server_id of the SPIFFE ID)", id, err)
	}
	if err := checkURL(sc.URL); err != nil {
		return invalid("server %s: url: %v", id, err)
	}
	if err := checkCredential(sc); err != nil {
		return invalid("server %s: %v", id, err)
	}
	switch {
	case sc.ServerCertFingerprint != "" && sc.CABundleFile != "":
		return invalid("server %s: server_cert_fingerprint or ca_bundle_file, not both (SEC-07)", id)
	case sc.ServerCertFingerprint == "" && sc.CABundleFile == "" && !devMode:
		return invalid("server %s: server_cert_fingerprint or ca_bundle_file is required (SEC-07)", id)
	}
	if len(sc.Projects) == 0 {
		return invalid("server %s: projects: at least one project", id)
	}
	for i, p := range sc.Projects {
		if err := claim.ValidProject(p); err != nil {
			return invalid("server %s: projects: %v", id, err)
		}
		if slices.Contains(sc.Projects[:i], p) {
			return invalid("server %s: projects: %q is listed twice", id, p)
		}
	}
	return nil
}

// checkURL accepts https://host[:port] and nothing else.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return err
	case u.Scheme != "https" || u.Host == "":
		return errors.New("must be https://host[:port]")
	case u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "":
		return errors.New("must have no user, path, query or fragment")
	}
	return nil
}

// checkCredential requires exactly one credential, from files only their
// owner may read (FR-S19, SEC-08).
func checkCredential(sc Config) error {
	cert, key, token := sc.ClientCertFile != "", sc.ClientKeyFile != "", sc.BearerTokenFile != ""
	switch {
	case token && (cert || key):
		return errors.New("a client certificate or bearer_token_file, not both (FR-S19)")
	case token:
		t, err := lxd.ReadSecretFile(sc.BearerTokenFile)
		if err != nil {
			return err
		}
		return lxd.CheckBearerToken(t)
	case cert != key:
		return errors.New("client_cert_file and client_key_file go together")
	case !cert:
		return errors.New("a credential is required: client_cert_file and client_key_file, or bearer_token_file")
	}
	if _, err := os.Stat(sc.ClientCertFile); err != nil {
		return fmt.Errorf("client_cert_file: %w", err)
	}
	info, err := os.Stat(sc.ClientKeyFile)
	if err != nil {
		return fmt.Errorf("client_key_file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("client_key_file is readable by group or others (mode %o, SEC-08)", info.Mode().Perm())
	}
	return nil
}

// ValidSegment accepts a SPIFFE ID path segment: letters, digits, ".",
// "-" and "_", but not "." or "..".
func ValidSegment(s string) error {
	switch {
	case s == "" || len(s) > limits.MaxName:
		return fmt.Errorf("must be 1 to %d characters", limits.MaxName)
	case s == "." || s == "..":
		return errors.New(`must not be "." or ".."`)
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
			return errors.New("may hold letters, digits, '.', '-' and '_' only")
		}
	}
	return nil
}

// ValidPath accepts a relative path of SPIFFE ID segments.
func ValidPath(p string) error {
	for seg := range strings.SplitSeq(p, "/") {
		if err := ValidSegment(seg); err != nil {
			return fmt.Errorf("an invalid SPIFFE ID path segment: %w", err)
		}
	}
	return nil
}
