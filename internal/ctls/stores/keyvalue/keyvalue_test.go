package keyvalue

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/llnl/wormhole-holepunch/internal/args"
	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
	"github.com/llnl/wormhole-holepunch/test/mocks/mock_logs"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	natsclient "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func inProcessNatsServer(t *testing.T, name, sub string) (*natsclient.Conn, jetstream.JetStream, *natsserver.Server) {
	t.Helper()
	opts := &natsserver.Options{
		DontListen: true,
		JetStream:  true,
		StoreDir:   t.TempDir(),
	}
	srv, err := natsserver.NewServer(opts)
	require.NoError(t, err)
	srv.Start()
	require.True(t, srv.ReadyForConnections(5*time.Second))

	nc, err := nats.Connect("", natsclient.InProcessServer(srv))
	require.NoError(t, err)
	js, err := jetstream.New(nc)
	require.NoError(t, err)
	return nc, js, srv
}

//

func Test_InitializeTokens_supportsPerKeyTTL(t *testing.T) {
	nc, js, srv := inProcessNatsServer(t, "tokens", "")
	t.Cleanup(srv.Shutdown)
	t.Cleanup(nc.Close)

	client := &stores.Client{
		JS:          js,
		LL:          logs.InitializeDiscard(),
		NC:          nc,
		StorageArgs: args.Storage{NatsReplicas: 1},
	}

	store, err := InitializeTokens(t.Context(), client)
	require.NoError(t, err)

	require.NoError(t, store.Create(t.Context(), "k1", "v", WithTTL(time.Minute)))
	require.NoError(t, store.Put(t.Context(), "k2", "v", WithTTL(time.Minute)))
}

func Test_InitializeSessions(t *testing.T) {
	newClient := func(t *testing.T) (*stores.Client, jetstream.JetStream) {
		t.Helper()

		nc, js, srv := inProcessNatsServer(t, "sessions", "")
		t.Cleanup(srv.Shutdown)
		t.Cleanup(nc.Close)

		return &stores.Client{
			JS:          js,
			LL:          logs.InitializeDiscard(),
			NC:          nc,
			StorageArgs: args.Storage{MaxValueSize: 8 << 20},
		}, js
	}

	bucketConfig := func(t *testing.T, js jetstream.JetStream) jetstream.StreamConfig {
		t.Helper()

		stream, err := js.Stream(context.Background(), "KV_"+sessionBucket)
		require.NoError(t, err)

		info, err := stream.Info(context.Background())
		require.NoError(t, err)

		return info.Config
	}

	t.Run("creates a bounded bucket allowing per-key TTLs", func(t *testing.T) {
		c, js := newClient(t)

		_, err := InitializeSessions(context.Background(), c, 5*time.Minute, 1<<20)
		require.NoError(t, err)

		cfg := bucketConfig(t, js)
		assert.Equal(t, 5*time.Minute, cfg.MaxAge)
		assert.Equal(t, int64(1<<20), cfg.MaxBytes)
		assert.Equal(t, int32(1<<20), cfg.MaxMsgSize, "value size is capped to the bucket size")
		assert.Equal(t, jetstream.DiscardNew, cfg.Discard)
		assert.True(t, cfg.AllowMsgTTL, "per-key TTLs are enabled")
		assert.Equal(t, limitMarkerTTL, cfg.SubjectDeleteMarkerTTL)
	})

	t.Run("per-key TTLs survive compare-and-swap updates", func(t *testing.T) {
		c, _ := newClient(t)
		ctx := t.Context()

		kv, err := InitializeSessions(ctx, c, time.Hour, 1<<20)
		require.NoError(t, err)

		require.NoError(t, kv.Create(ctx, "flow.a", "v1", WithTTL(time.Second)))
		require.ErrorIs(t, kv.Create(ctx, "flow.a", "dup", WithTTL(time.Second)), ErrKeyExists)

		var got string
		var rev uint64
		err = kv.Get(ctx, "flow.a", &got, WithRevisionOut(&rev))
		require.NoError(t, err)
		assert.Equal(t, "v1", got)

		require.Error(t, kv.Put(ctx, "flow.a", "stale", WithRevision(rev+1), WithTTL(time.Second)), "revision is enforced")
		require.NoError(t, kv.Put(ctx, "flow.a", "v2", WithRevision(rev), WithTTL(time.Second)))
		require.Error(t, kv.Put(ctx, "flow.a", "replay", WithRevision(rev), WithTTL(time.Second)), "old revision is rejected")
		require.Error(t, kv.Put(ctx, "flow.*", "v", WithRevision(rev), WithTTL(time.Second)), "wildcards are not keys")

		require.NoError(t, kv.Get(ctx, "flow.a", &got))
		assert.Equal(t, "v2", got)

		require.Eventually(t, func() bool {
			return errors.Is(kv.Get(ctx, "flow.a", &got), ErrKeyNotFound)
		}, 5*time.Second, 100*time.Millisecond, "the updated key still expires with its TTL, not the bucket's hour")
	})

	t.Run("applies limits to an existing unbounded bucket", func(t *testing.T) {
		c, js := newClient(t)

		_, err := js.CreateKeyValue(context.Background(), jetstream.KeyValueConfig{
			Bucket:  sessionBucket,
			Storage: jetstream.MemoryStorage,
			History: 1,
		})
		require.NoError(t, err)

		_, err = InitializeSessions(t.Context(), c, time.Minute, 2<<20)
		require.NoError(t, err)

		cfg := bucketConfig(t, js)
		assert.Equal(t, time.Minute, cfg.MaxAge)
		assert.Equal(t, int64(2<<20), cfg.MaxBytes)
	})

	t.Run("fails instead of binding a bucket whose limits cannot be applied", func(t *testing.T) {
		c, js := newClient(t)

		// Storage type is immutable, so the update must be rejected.
		_, err := js.CreateKeyValue(t.Context(), jetstream.KeyValueConfig{
			Bucket:  sessionBucket,
			Storage: jetstream.FileStorage,
			History: 1,
		})
		require.NoError(t, err)

		_, err = InitializeSessions(t.Context(), c, time.Minute, 2<<20)
		require.ErrorContains(t, err, "create or update KV bucket")
	})

	t.Run("rejects invalid limits", func(t *testing.T) {
		c, _ := newClient(t)

		_, err := InitializeSessions(t.Context(), c, 0, 1<<20)
		require.ErrorContains(t, err, "invalid TTL")

		_, err = InitializeSessions(t.Context(), c, time.Minute, 0)
		require.ErrorContains(t, err, "invalid max bytes")
	})
}

func Test_logKVError(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	ll := mock_logs.NewMockLogger(ctrl)
	ctx := t.Context()

	ll.EXPECT().StringArg("error", "storage unavailable").Return(logs.InitializeDiscard().StringArg("error", "storage unavailable"))
	ll.EXPECT().WarnCtx(ctx, "KVStore Put failed", gomock.Any())

	logKVError(ctx, ll, "Put", errors.New("storage unavailable"))
}
