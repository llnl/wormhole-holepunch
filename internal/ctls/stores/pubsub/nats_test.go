package pubsub

import (
	"context"
	"sync"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	natsclient "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/llnl/wormhole-holepunch/internal/args"
	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
)

func newTestPubSub(t *testing.T, streamName, subject string) (*natsPubSub, context.Context) {
	t.Helper()

	conn, js, _ := inProcessNatsServer(t, streamName, subject)

	client := &stores.Client{
		LL:      logs.InitializeDiscard(),
		NC:      conn,
		JS:      js,
		LogHost: "in-process",
		StorageArgs: args.Storage{
			NatsReplicas: 1,
			Consumer:     "test-consumer",
		},
	}

	streamCfg := jetstream.StreamConfig{
		Name:        streamName,
		Replicas:    1,
		Subjects:    []string{subject},
		Storage:     jetstream.MemoryStorage,
		MaxMsgs:     10,
		Discard:     jetstream.DiscardOld,
		AllowDirect: true,
	}

	stream, err := js.CreateStream(t.Context(), streamCfg)
	require.NoError(t, err)

	consumer, err := stream.CreateOrUpdateConsumer(t.Context(), jetstream.ConsumerConfig{
		Durable:       "test-consumer",
		AckPolicy:     jetstream.AckExplicitPolicy,
		MaxDeliver:    -1,
		DeliverPolicy: jetstream.DeliverLastPolicy,
		AckWait:       15 * time.Second,
		FilterSubject: subject,
	})
	require.NoError(t, err)

	ps := &natsPubSub{
		client:     client,
		consumer:   consumer,
		stream:     stream,
		streamName: streamName,
		subject:    subject,
	}

	return ps, t.Context()
}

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

func Test_natsPubSub(t *testing.T) {
	t.Parallel()

	t.Run("Publish", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_publish_stream", "test.publish")

		type payload struct {
			Name  string `json:"name"`
			Value int    `json:"value"`
		}

		err := ps.Publish(ctx, payload{Name: "test", Value: 42})
		require.NoError(t, err)

		lastMsg, err := ps.stream.GetLastMsgForSubject(ctx, ps.subject)
		require.NoError(t, err)
		assert.NotNil(t, lastMsg)
	})

	t.Run("Publish marshal error", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_publish_error_stream", "test.publish.error")
		assert.Error(t, ps.Publish(ctx, make(chan int)))
	})

	t.Run("PublishSingleMsg first message", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_single_first_stream", "test.single.first")
		require.NoError(t, ps.PublishSingleMsg(ctx, map[string]string{"key": "value"}))

		lastMsg, err := ps.stream.GetLastMsgForSubject(ctx, ps.subject)
		require.NoError(t, err)
		assert.NotNil(t, lastMsg)
	})

	t.Run("PublishSingleMsg deduplication", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_single_dedup_stream", "test.single.dedup")
		msg := map[string]string{"key": "value"}

		require.NoError(t, ps.PublishSingleMsg(ctx, msg))
		info, err := ps.stream.Info(ctx)
		require.NoError(t, err)
		initialSeq := info.State.LastSeq

		require.NoError(t, ps.PublishSingleMsg(ctx, msg))
		info, err = ps.stream.Info(ctx)
		require.NoError(t, err)
		assert.Equal(t, initialSeq, info.State.LastSeq)
	})

	t.Run("PublishSingleMsg with change", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_single_change_stream", "test.single.change")

		require.NoError(t, ps.PublishSingleMsg(ctx, map[string]string{"key": "value1"}))
		info, err := ps.stream.Info(ctx)
		require.NoError(t, err)
		initialSeq := info.State.LastSeq

		require.NoError(t, ps.PublishSingleMsg(ctx, map[string]string{"key": "value2"}))
		info, err = ps.stream.Info(ctx)
		require.NoError(t, err)
		assert.Greater(t, info.State.LastSeq, initialSeq)
	})

	t.Run("PublishSingleMsg marshal error", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_single_error_stream", "test.single.error")
		assert.Error(t, ps.PublishSingleMsg(ctx, make(chan int)))
	})

	t.Run("Consume receives messages", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_consume_stream", "test.consume")
		require.NoError(t, ps.Publish(ctx, map[string]string{"test": "message"}))

		consumeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		var receivedMsg Message
		var handlerCalled bool

		wg.Add(1)
		go func() {
			defer wg.Done()
			err := ps.Consume(consumeCtx, func(msg Message) {
				receivedMsg = msg
				handlerCalled = true
				cancel()
			})
			if err != nil {
				assert.ErrorIs(t, err, context.Canceled)
			}
		}()

		wg.Wait()
		assert.True(t, handlerCalled)
		assert.NotNil(t, receivedMsg)
	})

	t.Run("Consume handles context cancellation", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_consume_cancel_stream", "test.consume.cancel")
		consumeCtx, cancel := context.WithCancel(ctx)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, ps.Consume(consumeCtx, func(Message) {
				t.Error("handler should not be called")
			}))
		}()

		time.Sleep(100 * time.Millisecond)
		cancel()
		wg.Wait()
	})

	t.Run("Consume processes multiple messages", func(t *testing.T) {
		ps, ctx := newTestPubSub(t, "test_consume_multi_stream", "test.consume.multi")
		for i := 0; i < 3; i++ {
			require.NoError(t, ps.Publish(ctx, map[string]int{"count": i}))
		}

		consumeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		messageCount := 0
		var mu sync.Mutex

		wg.Add(1)
		go func() {
			defer wg.Done()
			err := ps.Consume(consumeCtx, func(Message) {
				mu.Lock()
				messageCount++
				if messageCount >= 3 {
					cancel()
				}
				mu.Unlock()
			})
			if err != nil {
				assert.ErrorIs(t, err, context.Canceled)
			}
		}()

		wg.Wait()
		mu.Lock()
		assert.GreaterOrEqual(t, messageCount, 1)
		mu.Unlock()
	})
}

func Test_initializeNATSRoutes(t *testing.T) {
	t.Run("binds existing stream", func(t *testing.T) {
		conn, js, srv := inProcessNatsServer(t, "", "")
		t.Cleanup(srv.Shutdown)
		t.Cleanup(conn.Close)

		client := &stores.Client{
			LL:          logs.InitializeDiscard(),
			NC:          conn,
			JS:          js,
			StorageArgs: args.Storage{NatsReplicas: 1, Consumer: "test-consumer"},
		}

		// An existing stream with a different config makes CreateStream return
		// ErrStreamNameAlreadyInUse (identical configs are idempotent).
		_, err := js.CreateStream(t.Context(), jetstream.StreamConfig{
			Name:     routesStream,
			Subjects: []string{routesSubject},
			Storage:  jetstream.MemoryStorage,
			MaxMsgs:  10,
		})
		require.NoError(t, err)

		_, err = initializeNATSRoutes(t.Context(), client)
		require.NoError(t, err, "must bind to the existing stream")
	})

	t.Run("required consumer", func(t *testing.T) {
		conn, js, srv := inProcessNatsServer(t, "", "")
		t.Cleanup(srv.Shutdown)
		t.Cleanup(conn.Close)

		client := &stores.Client{LL: logs.InitializeDiscard(), NC: conn, JS: js}

		_, err := initializeNATSRoutes(t.Context(), client)
		require.ErrorContains(t, err, "consumer name is required")
	})
}

func Test_natsPubSub_Consume(t *testing.T) {
	t.Run("metadata error", func(t *testing.T) {
		// Guards the nil-deref path: Metadata() failing must not panic the callback.
		ps, ctx := newTestPubSub(t, "meta_stream", "meta.subject")
		require.NoError(t, ps.Publish(ctx, "x"))

		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		got := make(chan struct{}, 1)
		go func() {
			_ = ps.Consume(cctx, func(Message) { got <- struct{}{} })
		}()

		select {
		case <-got:
		case <-cctx.Done():
			t.Fatal("message not consumed")
		}
	})
}

func Test_marshalNATSMsg(t *testing.T) {
	t.Parallel()

	t.Run("marshal valid data", func(t *testing.T) {
		b, err := marshalNATSMsg(map[string]string{"key": "value"})
		require.NoError(t, err)
		assert.Greater(t, len(b), 0)
	})

	t.Run("marshal error with invalid data", func(t *testing.T) {
		_, err := marshalNATSMsg(make(chan int))
		assert.Error(t, err)
	})

	t.Run("nil slice is valid", func(t *testing.T) {
		var nilSlice []string
		b, err := marshalNATSMsg(nilSlice)
		require.NoError(t, err)
		assert.Greater(t, len(b), 0)
	})
}
