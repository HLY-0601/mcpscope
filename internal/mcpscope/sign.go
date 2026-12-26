package mcpscope

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Signed baselines: the baseline is the thing drift detection trusts, so a
// tampered baseline (accept the attacker's new tool by editing the file)
// defeats the whole feature. HMAC-SHA256 over the canonical baseline JSON
// makes edits detectable. The key never leaves the machine: env
// MCPSCOPE_BASELINE_KEY, or ~/.mcpscope/baseline.key (0600, generated).

// BaselineKeyPath is where the generated signing key lives.
func BaselineKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "mcpscope-baseline.key"
	}
	return filepath.Join(home, ".mcpscope", "baseline.key")
}

// LoadBaselineKey returns the signing key, generating and persisting one
// (0600) on first use. MCPSCOPE_BASELINE_KEY overrides the file (CI).
func LoadBaselineKey() ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("MCPSCOPE_BASELINE_KEY")); v != "" {
		if raw, err := hex.DecodeString(v); err == nil && len(raw) >= 16 {
			return raw, nil
		}
		return []byte(v), nil
	}
	path := BaselineKeyPath()
	if data, err := os.ReadFile(path); err == nil {
		key, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err == nil && len(key) >= 16 {
			return key, nil
		}
		return nil, fmt.Errorf("baseline key file %s is corrupt", path)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func baselineMAC(b Baseline, key []byte) (string, error) {
	unsigned := b
	unsigned.Signature = ""
	data, err := json.Marshal(unsigned) // map keys sort: canonical enough
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// SignBaseline stamps b with an HMAC signature over its contents.
func SignBaseline(b *Baseline, key []byte) error {
	sig, err := baselineMAC(*b, key)
	if err != nil {
		return err
	}
	b.Signature = sig
	return nil
}

// ErrBaselineUnsigned / ErrBaselineTampered distinguish "never signed"
// (fine, legacy) from "signed but edited" (stop).
var (
	ErrBaselineUnsigned = errors.New("baseline is not signed")
	ErrBaselineTampered = errors.New("baseline signature does not match — file was edited after signing")
)

// VerifyBaseline checks the signature. Unsigned baselines return
// ErrBaselineUnsigned so callers can warn instead of failing.
func VerifyBaseline(b Baseline, key []byte) error {
	if b.Signature == "" {
		return ErrBaselineUnsigned
	}
	want, err := baselineMAC(b, key)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(b.Signature)
	if err != nil {
		return ErrBaselineTampered
	}
	wantRaw, _ := hex.DecodeString(want)
	if !hmac.Equal(got, wantRaw) {
		return ErrBaselineTampered
	}
	return nil
}
