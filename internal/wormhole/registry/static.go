package registry

import (
	"fmt"
	"os"
	"path/filepath"

	"sigs.k8s.io/yaml"

	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
)

type StaticSource struct {
	Sources []staticRawSource `json:"sources" yaml:"sources"`
}

// staticRawSource extends the RawSource with admin only configurations that are
// only available in the static file. Since sigs.k8s.io/yaml decodes via the json
// tags, these fields cannot live directly on the RawSource without also exposing
// them to the route registry.
type staticRawSource struct {
	RawSource

	NoAuth   bool `json:"no_auth" yaml:"no_auth"`
	AllowAll bool `json:"allow_all" yaml:"allow_all"`
}

// loadStaticFile parses a proposed static mappings files, decoding any
// identified sources into the slice. Overlapping sources with the Router
// Registry are the responsibility of the Holepunch admin to plan for.
func loadStaticFile(ll logs.Logger, filename string, reservedHosts ...map[string]struct{}) ([]RawSource, error) {
	if filename == "" {
		return []RawSource{}, nil
	}

	b, err := os.ReadFile(filepath.Clean(filename))
	if err != nil {
		return []RawSource{}, err
	}

	static := StaticSource{}

	err = yaml.Unmarshal(b, &static)
	if err != nil {
		return nil, err
	}

	ll.Info("static configurations found in: " + filename)

	sources := make([]RawSource, 0, len(static.Sources))
	hosts := make(map[string]struct{})

	if len(reservedHosts) > 0 {
		hosts = reservedHosts[0]
	}

	for _, s := range static.Sources {
		rs := s.RawSource
		rs.NoAuth = s.NoAuth
		rs.AllowAll = s.AllowAll

		if reservedSource(rs, hosts) {
			return nil, fmt.Errorf("static source %s: %s uses reserved host %s",
				rs.ID, rs.Source.Raw, rs.Source.URL.Hostname())
		}

		if rs.NoAuth {
			ll.Info("authorization disabled for static source: " + rs.ID)
		}

		if rs.AllowAll {
			ll.Info("all users and groups allowed for static source: " + rs.ID)
		}

		sources = append(sources, rs)
	}

	return sources, nil
}
