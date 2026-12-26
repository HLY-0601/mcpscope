package mcpscope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BackupManifest describes one config backup directory.
type BackupManifest struct {
	CreatedAt time.Time     `json:"createdAt"`
	Version   string        `json:"version"`
	Files     []BackupEntry `json:"files"`
}

// BackupEntry is one backed-up client config file.
type BackupEntry struct {
	Client string `json:"client"`
	Source string `json:"source"` // absolute path it came from / returns to
	Stored string `json:"stored"` // file name inside the backup dir
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ConfigFiles returns the existing client config files Scan would read,
// deduplicated, without parsing them.
func ConfigFiles() []BackupEntry {
	seen := map[string]bool{}
	var out []BackupEntry
	for _, t := range configTargets() {
		for _, path := range t.candidates() {
			abs, err := filepath.Abs(path)
			if err != nil || seen[abs] {
				continue
			}
			if _, err := os.Stat(abs); err != nil {
				continue
			}
			seen[abs] = true
			out = append(out, BackupEntry{Client: t.Client, Source: abs})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// BackupConfigs copies every discovered client config into dir with a
// manifest. Configs hold API keys, so files are written 0600.
func BackupConfigs(dir string) (BackupManifest, error) {
	files := ConfigFiles()
	if len(files) == 0 {
		return BackupManifest{}, fmt.Errorf("no client config files found to back up")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return BackupManifest{}, err
	}
	man := BackupManifest{CreatedAt: time.Now(), Version: Version}
	for i, f := range files {
		data, err := os.ReadFile(f.Source)
		if err != nil {
			return BackupManifest{}, err
		}
		stored := fmt.Sprintf("%02d-%s-%s", i, f.Client, filepath.Base(f.Source))
		if err := os.WriteFile(filepath.Join(dir, stored), data, 0o600); err != nil {
			return BackupManifest{}, err
		}
		sum := sha256.Sum256(data)
		f.Stored = stored
		f.SHA256 = hex.EncodeToString(sum[:])
		f.Size = int64(len(data))
		man.Files = append(man.Files, f)
	}
	data, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return BackupManifest{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		return BackupManifest{}, err
	}
	return man, nil
}

// LoadBackupManifest reads and verifies a backup directory: every stored
// file must exist and match its recorded SHA-256.
func LoadBackupManifest(dir string) (BackupManifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return BackupManifest{}, err
	}
	var man BackupManifest
	if err := json.Unmarshal(data, &man); err != nil {
		return BackupManifest{}, fmt.Errorf("manifest: %w", err)
	}
	for _, f := range man.Files {
		// Stored names come from the manifest; refuse path escapes.
		if f.Stored != filepath.Base(f.Stored) || strings.Contains(f.Stored, "..") {
			return BackupManifest{}, fmt.Errorf("manifest: unsafe stored name %q", f.Stored)
		}
		stored, err := os.ReadFile(filepath.Join(dir, f.Stored))
		if err != nil {
			return BackupManifest{}, err
		}
		sum := sha256.Sum256(stored)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return BackupManifest{}, fmt.Errorf("backup file %s is corrupt (sha256 mismatch)", f.Stored)
		}
	}
	return man, nil
}

// RestoreConfigs writes a verified backup back to the original paths.
// The current file (if any) is first copied to <path>.mcpscope-bak so a
// restore is itself reversible. dryRun reports without writing.
//
// Manifest Source paths are not trusted: a crafted backup must not turn
// restore into an arbitrary-file write. Sources must live under the user's
// home directory or the current working directory (where client configs
// and .mcp.json actually live); RestoreConfigsForce lifts that guard.
func RestoreConfigs(dir string, dryRun bool) ([]string, error) {
	return restoreConfigs(dir, dryRun, false)
}

// RestoreConfigsForce is RestoreConfigs without the source-path guard.
func RestoreConfigsForce(dir string, dryRun bool) ([]string, error) {
	return restoreConfigs(dir, dryRun, true)
}

func restoreSourceAllowed(source string) bool {
	abs, err := filepath.Abs(source)
	if err != nil {
		return false
	}
	roots := []string{}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, home)
	}
	if cwd, err := os.Getwd(); err == nil {
		roots = append(roots, cwd)
	}
	for _, root := range roots {
		rel, err := filepath.Rel(root, abs)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func restoreConfigs(dir string, dryRun, force bool) ([]string, error) {
	man, err := LoadBackupManifest(dir)
	if err != nil {
		return nil, err
	}
	if !force {
		for _, f := range man.Files {
			if !restoreSourceAllowed(f.Source) {
				return nil, fmt.Errorf("refusing to restore %s: outside home and working directory (use --force if this backup is really yours)", f.Source)
			}
		}
	}
	var restored []string
	for _, f := range man.Files {
		if dryRun {
			restored = append(restored, f.Source)
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, f.Stored))
		if err != nil {
			return restored, err
		}
		if cur, err := os.ReadFile(f.Source); err == nil {
			_ = os.WriteFile(f.Source+".mcpscope-bak", cur, 0o600)
		}
		if err := os.MkdirAll(filepath.Dir(f.Source), 0o755); err != nil {
			return restored, err
		}
		tmp := f.Source + ".mcpscope-tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return restored, err
		}
		if err := os.Rename(tmp, f.Source); err != nil {
			return restored, err
		}
		restored = append(restored, f.Source)
	}
	return restored, nil
}
