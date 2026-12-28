package control

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Config is what knotwire-server install remembers, so that updates need no options.
type Config struct {
	Address string `json:"address,omitempty"` // where devices reach the server
	Web     string `json:"web,omitempty"`     // domain of the public admin page
	Site    string `json:"site,omitempty"`    // folder with a homepage for it
}

func configPath(dir string) string { return filepath.Join(dir, "server.json") }

// LoadConfig returns an empty Config for a server that was set up by hand.
func LoadConfig(dir string) (c Config, err error) {
	b, err := os.ReadFile(configPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	return c, err
}

func (c Config) Save(dir string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(configPath(dir), b)
}
