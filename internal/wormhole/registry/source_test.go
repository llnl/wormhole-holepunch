package registry

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/llnl/wormhole-holepunch/internal/ctls/keys"
)

// NoAuth is an admin only configuration, it must never be established by any JSON
// payload (route registry response or the JetStream messages derived from it).
func Test_RawSource_NoAuthNotDecodedFromJSON(t *testing.T) {
	tests := map[string]string{
		"snake case":  `"no_auth": true`,
		"field name":  `"NoAuth": true`,
		"lower case":  `"noauth": true`,
		"camel case":  `"noAuth": true`,
		"string":      `"no_auth": "true"`,
		"nested rule": `"rules": {"no_auth": true}`,
	}

	for name, field := range tests {
		t.Run(name, func(t *testing.T) {
			payload := `[{
				"id": "3d6527b5-9013-4255-a7b0-fe02e57756dc",
				"dst": "https://route.example.com",
				"src": "https://demo-src.example.com",
				` + field + `
			}]`

			var got []RawSource

			require.NoError(t, json.Unmarshal([]byte(payload), &got))
			require.Len(t, got, 1)
			assert.False(t, got[0].NoAuth)
		})
	}
}

func Test_RawSource_NoAuthNotEncodedToJSON(t *testing.T) {
	src, err := keys.NormalizeURL("https://noauth.example.com")
	require.NoError(t, err)

	dst, err := keys.NormalizeURL("https://foo.example.com")
	require.NoError(t, err)

	// Mirror PublishSources, which marshals a pointer to the slice.
	sources := []RawSource{{
		ID:          "3d6527b5-9013-4255-a7b0-fe02e57756dc",
		Source:      src,
		Destination: dst,
		NoAuth:      true,
	}}

	b, err := json.Marshal(&sources)
	require.NoError(t, err)

	assert.NotContains(t, string(b), "no_auth")
	assert.NotContains(t, string(b), "NoAuth")

	var got []RawSource

	require.NoError(t, json.Unmarshal(b, &got))
	require.Len(t, got, 1)
	assert.False(t, got[0].NoAuth)
}

func Test_RawSource_AllowAllNotTransferredThroughJSON(t *testing.T) {
	for _, field := range []string{
		`"allow_all": true`,
		`"AllowAll": true`,
		`"allowAll": true`,
		`"allowall": true`,
	} {
		t.Run(field, func(t *testing.T) {
			var source RawSource
			require.NoError(t, json.Unmarshal([]byte("{"+field+"}"), &source))
			assert.False(t, source.AllowAll)
		})
	}

	b, err := json.Marshal(RawSource{AllowAll: true})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "allow_all")
	assert.NotContains(t, string(b), "AllowAll")
}

func Test_reservedSource(t *testing.T) {
	tests := map[string]bool{
		"https://foo.example.com/":    false,
		"https://foo.example.com/app": false,
	}
	hosts := map[string]struct{}{"auth.example.com": {}}

	for src, reserved := range tests {
		t.Run(src, func(t *testing.T) {
			u, err := keys.NormalizeURL(src)
			require.NoError(t, err)

			assert.Equal(t, reserved, reservedSource(RawSource{Source: u}, hosts))
		})
	}

	t.Run("source without URL", func(t *testing.T) {
		assert.False(t, reservedSource(RawSource{}, hosts))
	})

	t.Run("all paths on reserved auth host", func(t *testing.T) {
		for src, reserved := range map[string]bool{
			"https://auth.example.com/oauth2":       true,
			"https://auth.example.com/oauth2/start": true,
			"https://auth.example.com/app":          true,
			"https://auth.example.com:8443/other":   true,
			"https://app.example.com/oauth2":        false,
		} {
			u, err := keys.NormalizeURL(src)
			require.NoError(t, err)
			assert.Equal(t, reserved, reservedSource(RawSource{Source: u}, hosts), src)
		}
	})

	t.Run("mixed case, www and trailing dot", func(t *testing.T) {
		for _, src := range []string{
			"https://Auth.Example.COM/app",
			"https://www.auth.example.com/app",
			"https://auth.example.com./app",
		} {
			u, err := keys.NormalizeURL(src)
			require.NoError(t, err)
			assert.True(t, reservedSource(RawSource{Source: u}, hosts), src)
		}
	})

	t.Run("mixed case configured host", func(t *testing.T) {
		m, err := normalizeHostMap([]string{"https://Auth.Example.com"})
		require.NoError(t, err)

		u, err := keys.NormalizeURL("https://auth.example.com/x")
		require.NoError(t, err)
		assert.True(t, reservedSource(RawSource{Source: u}, m))
	})
}
