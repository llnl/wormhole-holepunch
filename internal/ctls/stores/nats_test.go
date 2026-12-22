package stores

import (
	"errors"
	"testing"

	"github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/llnl/wormhole-holepunch/internal/args"
)

func Test_CleanHostURL(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		rawURL string
		want   string
	}{
		"nats host":     {rawURL: "nats://localhost:4222", want: "localhost:4222"},
		"credentials":   {rawURL: "nats://user:pass@localhost:4222", want: "localhost:4222"},
		"raw host":      {rawURL: "localhost:4222", want: "localhost:4222"},
		"malformed url": {rawURL: "://bad url", want: "invalid-host"},
		"empty":         {rawURL: "", want: ""},
	}

	for name, tt := range tests {
		tt := tt
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, CleanHostURL(tt.rawURL))
		})
	}
}

func Test_natsAuthOptions(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		storage args.Storage
		want    int
	}{
		"already prefixed":       {args.Storage{StorageHost: "nats://localhost:4222", StorageUser: "u", StoragePassword: "p"}, 0},
		"username and password":  {args.Storage{StorageHost: "localhost:4222", StorageUser: "u", StoragePassword: "p@ss/word:1"}, 1},
		"credentials incomplete": {args.Storage{StorageHost: "localhost:4222", StorageUser: "u"}, 0},
		"no credentials":         {args.Storage{StorageHost: "localhost:4222"}, 0},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Len(t, natsAuthOptions(tt.storage), tt.want)
		})
	}
}

func Test_connectNATS(t *testing.T) {
	originalNatsConnect := natsConnect

	t.Cleanup(func() {
		natsConnect = originalNatsConnect
	})

	t.Run("success", func(t *testing.T) {
		attempts := 0

		natsConnect = func(_ string, _ ...nats.Option) (*nats.Conn, error) {
			attempts++
			return &nats.Conn{}, nil
		}

		nc, err := connectNATS("nats://example:4222", "example:4222", ll)

		require.NoError(t, err)
		require.NotNil(t, nc)
		assert.Equal(t, 1, attempts)
	})

	t.Run("failure", func(t *testing.T) {
		attempts := 0

		natsConnect = func(_ string, _ ...nats.Option) (*nats.Conn, error) {
			attempts++
			return nil, errors.New("connection unavailable")
		}

		nc, err := connectNATS("nats://example:4222", "example:4222", ll)

		require.Error(t, err)
		assert.Nil(t, nc)
		assert.Equal(t, 1, attempts)
	})

	t.Run("extra options", func(t *testing.T) {
		var gotHost string
		natsConnect = func(host string, _ ...nats.Option) (*nats.Conn, error) {
			gotHost = host
			return &nats.Conn{}, nil
		}

		_, err := connectNATS("localhost:4222", "localhost:4222", ll, nats.UserInfo("u", "p@ss"))
		require.NoError(t, err)
		assert.Equal(t, "localhost:4222", gotHost, "credentials never enter the URL")
	})
}
