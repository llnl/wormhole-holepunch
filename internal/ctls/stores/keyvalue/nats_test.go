package keyvalue

import (
	"context"
	"testing"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
)

func newTestKVStore(t *testing.T) (*natsKVStore, context.Context) {
	t.Helper()

	conn, js, _ := inProcessNatsServer(t, "test_stream", "test_subject")

	kv, err := js.CreateKeyValue(t.Context(), jetstream.KeyValueConfig{
		Bucket:   "test_bucket",
		Storage:  jetstream.MemoryStorage,
		History:  1,
		Replicas: 1,
	})
	require.NoError(t, err)

	store := &natsKVStore{
		client: &stores.Client{
			JS: js,
			LL: logs.InitializeDiscard(),
			NC: conn,
		},
		kv: kv,
	}

	return store, t.Context()
}

func Test_natsKVStore(t *testing.T) {
	t.Parallel()

	store, ctx := newTestKVStore(t)

	t.Run("Put and Get", func(t *testing.T) {
		in := map[string]any{"name": "alice", "age": float64(42)}
		require.NoError(t, store.Put(ctx, "user.1", in))

		var out map[string]any
		require.NoError(t, store.Get(ctx, "user.1", &out))
		assert.Equal(t, in, out)
	})

	t.Run("Get missing key", func(t *testing.T) {
		var out map[string]any
		assert.Error(t, store.Get(ctx, "does-not-exist", &out))
	})

	t.Run("Get invalid json", func(t *testing.T) {
		_, err := store.kv.Put(ctx, "bad-json", []byte("{not-json"))
		require.NoError(t, err)

		var out map[string]any
		assert.Error(t, store.Get(ctx, "bad-json", &out))
	})

	t.Run("Get revision", func(t *testing.T) {
		type payload struct {
			Name string `json:"name"`
			Age  int    `json:"age"`
		}
		in := payload{Name: "bob", Age: 30}
		require.NoError(t, store.Put(ctx, "user.2", in))

		var out payload
		var rev uint64
		require.NoError(t, store.Get(ctx, "user.2", &out, WithRevisionOut(&rev)))
		assert.Equal(t, in, out)
		assert.Equal(t, uint64(3), rev)
	})

	t.Run("Get revision invalid json", func(t *testing.T) {
		_, err := store.kv.Put(ctx, "bad-json-rev", []byte("{bad-json"))
		require.NoError(t, err)

		var out map[string]any
		var rev uint64
		err = store.Get(ctx, "bad-json-rev", &out, WithRevisionOut(&rev))

		assert.Error(t, err)
		assert.Equal(t, uint64(0), rev)
	})

	t.Run("AllKeys", func(t *testing.T) {
		require.NoError(t, store.Put(ctx, "alpha", map[string]string{"v": "1"}))
		require.NoError(t, store.Put(ctx, "beta", map[string]string{"v": "2"}))
		require.NoError(t, store.Put(ctx, "gamma", map[string]string{"v": "3"}))

		keys, err := store.AllKeys(ctx)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(keys), 3)
		assert.Contains(t, keys, "alpha")
		assert.Contains(t, keys, "beta")
		assert.Contains(t, keys, "gamma")
	})

	t.Run("Delete", func(t *testing.T) {
		require.NoError(t, store.Put(ctx, "delete-me", map[string]string{"v": "x"}))
		require.NoError(t, store.Delete(ctx, "delete-me"))

		var out map[string]any
		assert.Error(t, store.Get(ctx, "delete-me", &out))
	})

	t.Run("Get revision update success", func(t *testing.T) {
		type payload struct {
			Value string `json:"value"`
		}
		require.NoError(t, store.Put(ctx, "item", payload{Value: "first"}))

		var current payload
		var rev uint64
		require.NoError(t, store.Get(ctx, "item", &current, WithRevisionOut(&rev)))
		assert.Equal(t, payload{Value: "first"}, current)

		require.NoError(t, store.Put(ctx, "item", payload{Value: "second"}, WithRevision(rev)))

		var updated payload
		var newRev uint64
		require.NoError(t, store.Get(ctx, "item", &updated, WithRevisionOut(&newRev)))
		assert.Equal(t, payload{Value: "second"}, updated)
		assert.Equal(t, rev+1, newRev)
	})

	t.Run("Put with revision fails on wrong revision", func(t *testing.T) {
		require.NoError(t, store.Put(ctx, "item", map[string]string{"v": "first"}))

		var current map[string]string
		var rev uint64
		require.NoError(t, store.Get(ctx, "item", &current, WithRevisionOut(&rev)))
		assert.Error(t, store.Put(ctx, "item", map[string]string{"v": "second"}, WithRevision(rev+1)))
	})

	t.Run("Put and Put with revision marshal errors", func(t *testing.T) {
		ch := make(chan int)
		assert.Error(t, store.Put(ctx, "bad-value", ch))
		assert.Error(t, store.Put(ctx, "bad-value", ch, WithRevision(1)))
	})
}
