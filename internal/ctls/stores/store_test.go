package stores

import (
	"errors"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/llnl/wormhole-holepunch/internal/args"
	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
)

var ll = logs.InitializeDiscard()

func Test_Connect(t *testing.T) {
	originalNatsConnect := natsConnect
	originalJetStreamNew := jetStreamNew
	originalWaitBetween := waitBetween
	originalMaxRetries := maxRetries

	t.Cleanup(func() {
		natsConnect = originalNatsConnect
		jetStreamNew = originalJetStreamNew
		waitBetween = originalWaitBetween
		maxRetries = originalMaxRetries
	})

	t.Run("returns connection details", func(t *testing.T) {
		opts := &natsserver.Options{
			DontListen: true,
			JetStream:  true,
			StoreDir:   t.TempDir(),
		}
		srv, err := natsserver.NewServer(opts)
		require.NoError(t, err)
		srv.Start()
		require.True(t, srv.ReadyForConnections(5*time.Second))
		t.Cleanup(srv.Shutdown)

		nc, err := nats.Connect("", nats.InProcessServer(srv))
		require.NoError(t, err)
		natsConnect = func(_ string, _ ...nats.Option) (*nats.Conn, error) {
			return nc, nil
		}

		c, err := Connect(args.Storage{StorageHost: "nats://localhost:4222"}, ll)

		require.NoError(t, err)
		require.NotNil(t, c)
		assert.Equal(t, "localhost:4222", c.LogHost)
		assert.Equal(t, nc, c.NC)
		assert.NotNil(t, c.JS)
		c.Close()
	})

	t.Run("returns connection failure", func(t *testing.T) {
		waitBetween = 0
		maxRetries = 1
		natsConnect = func(_ string, _ ...nats.Option) (*nats.Conn, error) {
			return nil, errors.New("connection unavailable")
		}

		c, err := Connect(args.Storage{StorageHost: "nats://localhost:4222"}, ll)

		require.Error(t, err)
		assert.Nil(t, c)
		assert.Contains(t, err.Error(), "error connecting to NATS")
	})

	t.Run("retries until connection succeeds", func(t *testing.T) {
		opts := &natsserver.Options{
			DontListen: true,
			JetStream:  true,
			StoreDir:   t.TempDir(),
		}
		srv, err := natsserver.NewServer(opts)
		require.NoError(t, err)
		srv.Start()
		require.True(t, srv.ReadyForConnections(5*time.Second))
		t.Cleanup(srv.Shutdown)

		nc, err := nats.Connect("", nats.InProcessServer(srv))
		require.NoError(t, err)
		t.Cleanup(nc.Close)

		waitBetween = 0
		maxRetries = 3
		attempts := 0
		natsConnect = func(_ string, _ ...nats.Option) (*nats.Conn, error) {
			attempts++
			if attempts < 3 {
				return nil, errors.New("connection unavailable")
			}

			return nc, nil
		}

		c, err := Connect(args.Storage{StorageHost: "nats://localhost:4222"}, ll)

		require.NoError(t, err)
		require.NotNil(t, c)
		assert.Equal(t, 3, attempts)
		c.Close()
	})

	t.Run("closes connection when JetStream setup fails", func(t *testing.T) {
		opts := &natsserver.Options{
			DontListen: true,
			JetStream:  true,
			StoreDir:   t.TempDir(),
		}
		srv, err := natsserver.NewServer(opts)
		require.NoError(t, err)
		srv.Start()
		require.True(t, srv.ReadyForConnections(5*time.Second))
		t.Cleanup(srv.Shutdown)

		nc, err := nats.Connect("", nats.InProcessServer(srv))
		require.NoError(t, err)
		natsConnect = func(_ string, _ ...nats.Option) (*nats.Conn, error) {
			return nc, nil
		}
		jetStreamNew = func(*nats.Conn, ...jetstream.JetStreamOpt) (jetstream.JetStream, error) {
			return nil, errors.New("JetStream unavailable")
		}

		c, err := Connect(args.Storage{StorageHost: "nats://localhost:4222"}, ll)

		require.ErrorContains(t, err, "error creating JetStream context")
		assert.Nil(t, c)
		assert.True(t, nc.IsClosed())
	})
}

func Test_Client_Close(t *testing.T) {
	t.Run("nil client does not panic", func(t *testing.T) {
		var c *Client
		assert.NotPanics(t, func() { c.Close() })
	})

	t.Run("nil conn does not panic", func(t *testing.T) {
		c := &Client{}
		assert.NotPanics(t, func() { c.Close() })
	})

	t.Run("open conn closes", func(t *testing.T) {
		opts := &natsserver.Options{
			DontListen: true,
			JetStream:  true,
			StoreDir:   t.TempDir(),
		}
		srv, err := natsserver.NewServer(opts)
		require.NoError(t, err)
		srv.Start()
		require.True(t, srv.ReadyForConnections(5*time.Second))
		t.Cleanup(srv.Shutdown)

		nc, err := nats.Connect("", nats.InProcessServer(srv))
		require.NoError(t, err)

		c := &Client{NC: nc}
		c.Close()

		assert.True(t, nc.IsClosed())
		assert.NotPanics(t, c.Close)
	})
}
