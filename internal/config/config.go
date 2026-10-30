// Package config loads and validates the daemon configuration file.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gitlab.com/emperormk01/p2psync/pkg/sync"
)

// Peer is one statically known remote.
type Peer struct {
	Name string `json:"name"`
	ID   string `json:"id"`   // PeerID hex
	Addr string `json:"addr"` // host:port
}

// DiscoveryConfig controls LAN announcement.
type DiscoveryConfig struct {
	Enable bool `json:"enable"`
}

// APIConfig controls the optional REST status API.
type APIConfig struct {
	Enable bool   `json:"enable"`
	Listen string `json:"listen"`
}

// Config is the full daemon configuration.
type Config struct {
	Root             string            `json:"root"`
	Listen           string            `json:"listen"`
	Name             string            `json:"name"`
	ChunkSize        int               `json:"chunk_size"`
	MaxParallel      int               `json:"max_parallel"`
	BandwidthLimit   int64             `json:"bandwidth_limit_bytes_sec"`
	ConflictPolicy   string            `json:"conflict_policy"`
	PreserveConflicts bool             `json:"preserve_conflicts"`
	AllowUnlisted    bool              `json:"allow_unlisted_peers"`
	Watch            bool              `json:"watch"` // near-real-time change detection (inotify)
	Peers            []Peer            `json:"peers"`
	Discovery        DiscoveryConfig   `json:"discovery"`
	API              APIConfig         `json:"api"`
}

// Defaults returns a config with production-safe defaults for root.
func Defaults(root string) *Config {
	return &Config{
		Root:             root,
		Listen:           "0.0.0.0:42100",
		Name:             hostname(),
		ChunkSize:        1 << 20,
		MaxParallel:      4,
		ConflictPolicy:   string(sync.PolicyNewerWins),
		PreserveConflicts: true,
		Discovery:        DiscoveryConfig{Enable: true},
		API:              APIConfig{Enable: false, Listen: "127.0.0.1:42101"},
	}
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "peer"
	}
	return h
}

// Path is the config file location inside the meta dir.
func Path(metaDir string) string { return filepath.Join(metaDir, "config.json") }

// Load reads config from metaDir, falling back to defaults.
func Load(metaDir string) (*Config, error) {
	c := Defaults("")
	if err := readJSON(Path(metaDir), c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, v)
}

// Save writes the config atomically.
func (c *Config) Save(metaDir string) error {
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(c, "", "  ")
	tmp := Path(metaDir) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, Path(metaDir))
}

// Validate enforces bounds and known values.
func (c *Config) Validate() error {
	if c.ChunkSize <= 0 || c.ChunkSize > 8<<20 {
		return fmt.Errorf("config: chunk_size out of range")
	}
	if c.MaxParallel < 1 || c.MaxParallel > 64 {
		return fmt.Errorf("config: max_parallel out of range")
	}
	switch sync.ConflictPolicy(c.ConflictPolicy) {
	case sync.PolicyNewerWins, sync.PolicyRenameLoser, sync.PolicyManual:
	default:
		return fmt.Errorf("config: unknown conflict_policy %q", c.ConflictPolicy)
	}
	if c.Listen == "" {
		return fmt.Errorf("config: listen is required")
	}
	if !strings.Contains(c.Listen, ":") {
		return fmt.Errorf("config: listen must be host:port")
	}
	return nil
}

// FindPeer looks a peer up by name or ID.
func (c *Config) FindPeer(nameOrID string) (*Peer, bool) {
	for i := range c.Peers {
		if c.Peers[i].Name == nameOrID || strings.EqualFold(c.Peers[i].ID, nameOrID) {
			return &c.Peers[i], true
		}
	}
	return nil, false
}
