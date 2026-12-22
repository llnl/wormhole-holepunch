package pubsub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
)

type natsPubSub struct {
	client     *stores.Client
	consumer   jetstream.Consumer
	stream     jetstream.Stream
	streamName string
	subject    string
}

type natsMessage struct {
	msg jetstream.Msg
}

func createOrBindRoutesStream(ctx context.Context, client *stores.Client, ps *natsPubSub) (jetstream.Stream, error) {
	stream, err := client.JS.CreateStream(ctx, jetstream.StreamConfig{
		Name:        ps.streamName,
		Replicas:    client.StorageArgs.NatsReplicas,
		Subjects:    []string{ps.subject},
		Storage:     jetstream.MemoryStorage,
		MaxMsgs:     1,
		Discard:     jetstream.DiscardOld,
		AllowDirect: true,
	})
	if err == nil {
		return stream, nil
	}

	if !errors.Is(err, jetstream.ErrStreamNameAlreadyInUse) {
		combinedErr := fmt.Errorf("failed to create stream %q: %w", ps.streamName, err)
		logPubSubError(ctx, client.LL, "initialize routes", combinedErr)

		return nil, combinedErr
	}

	client.LL.Debugf("stream %s already exists, binding to existing stream", ps.streamName)

	stream, err = client.JS.Stream(ctx, ps.streamName)
	if err != nil {
		combinedErr := fmt.Errorf("failed to bind existing stream %q: %w", ps.streamName, err)
		logPubSubError(ctx, client.LL, "initialize routes", combinedErr)

		return nil, combinedErr
	}

	return stream, nil
}

func createRoutesConsumer(ctx context.Context, client *stores.Client, ps *natsPubSub) (jetstream.Consumer, error) {
	consumer, err := ps.stream.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{
		Durable:       client.StorageArgs.Consumer,
		AckPolicy:     jetstream.AckExplicitPolicy,
		MaxDeliver:    -1,
		DeliverPolicy: jetstream.DeliverLastPolicy,
		AckWait:       15 * time.Second,
		FilterSubject: ps.subject,
	})
	if err != nil {
		combinedErr := fmt.Errorf("error creating consumer: %w", err)
		logPubSubError(ctx, client.LL, "initialize routes", combinedErr)

		return nil, combinedErr
	}

	return consumer, nil
}

func (m natsMessage) Data() []byte {
	return m.msg.Data()
}

func initializeNATSRoutes(ctx context.Context, client *stores.Client) (PubSub, error) {
	if client.StorageArgs.Consumer == "" {
		err := errors.New("consumer name is required for the routes stream")
		logPubSubError(ctx, client.LL, "initialize routes", err)

		return nil, err
	}

	client.LL.Info("establishing routes stream targeting " + client.LogHost)

	ps := &natsPubSub{
		client:     client,
		streamName: routesStream,
		subject:    routesSubject,
	}

	stream, err := createOrBindRoutesStream(ctx, client, ps)
	if err != nil {
		return nil, err
	}

	ps.stream = stream

	consumer, err := createRoutesConsumer(ctx, client, ps)
	if err != nil {
		return nil, err
	}

	ps.consumer = consumer

	return ps, nil
}

func (p *natsPubSub) Publish(ctx context.Context, val any) error {
	ctx, endSpan := p.client.LL.StartSpan(ctx, "Publish")
	defer endSpan()

	newData, err := marshalNATSMsg(val)
	if err != nil {
		logPubSubError(ctx, p.client.LL, "Publish", err)

		return err
	}

	_, err = p.client.JS.Publish(ctx, p.subject, newData)
	if err != nil {
		err = fmt.Errorf("failed to publish message: %w", err)
		logPubSubError(ctx, p.client.LL, "Publish", err)

		return err
	}

	return nil
}

func (p *natsPubSub) PublishSingleMsg(ctx context.Context, val any) error {
	ctx, endSpan := p.client.LL.StartSpan(ctx, "PublishSingleMsg")
	defer endSpan()

	newData, err := marshalNATSMsg(val)
	if err != nil {
		logPubSubError(ctx, p.client.LL, "PublishSingleMsg", err)

		return err
	}

	lastMsg, err := p.stream.GetLastMsgForSubject(ctx, p.subject)
	if err != nil {
		logPubSubError(ctx, p.client.LL, "PublishSingleMsg retrieve last message", err)
	}

	if lastMsg != nil && bytes.Equal(newData, lastMsg.Data) {
		p.client.LL.DebugCtx(ctx, "no source changes, skipping publish")
		return nil
	}

	_, err = p.client.JS.Publish(ctx, p.subject, newData)
	if err != nil {
		combinedErr := fmt.Errorf("failed to publish message: %w", err)
		logPubSubError(ctx, p.client.LL, "PublishSingleMsg", combinedErr)

		return combinedErr
	}

	p.client.LL.DebugCtx(ctx, "published new message in "+p.subject)

	return nil
}

func (p *natsPubSub) Consume(ctx context.Context, handler MessageHandler) error {
	ctx, endSpan := p.client.LL.StartSpan(ctx, "Consume")
	defer endSpan()

	consumeCtx, err := p.consumer.Consume(
		func(msg jetstream.Msg) {
			if metadata, err := msg.Metadata(); err != nil {
				logPubSubError(ctx, p.client.LL, "Consume message metadata", err)
			} else {
				p.client.LL.DebugCtx(ctx, fmt.Sprintf(
					"consumer received message (stream seq: %d, consumer seq: %d, delivered: %d times)",
					metadata.Sequence.Stream,
					metadata.Sequence.Consumer,
					metadata.NumDelivered,
				))
			}

			handler(natsMessage{msg: msg})

			if err := msg.Ack(); err != nil {
				logPubSubError(ctx, p.client.LL, "Consume acknowledge message", err)
			}
		},
		jetstream.ConsumeErrHandler(func(_ jetstream.ConsumeContext, err error) {
			if ctx.Err() != nil {
				return
			}

			logPubSubError(ctx, p.client.LL, "Consume", err)
		}),
	)
	if err != nil {
		err = fmt.Errorf("error starting consumer: %w", err)
		logPubSubError(ctx, p.client.LL, "Consume", err)

		return err
	}
	defer consumeCtx.Stop()

	p.client.LL.InfoCtx(ctx, "subscriber active on subject "+p.subject)
	<-ctx.Done()
	p.client.LL.InfoCtx(ctx, "context canceled, stopping subscriber...")

	return nil
}

func marshalNATSMsg(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte{}, err
	}

	if len(b) == 0 {
		return []byte{}, errors.New("cannot publish an empty message")
	}

	return b, nil
}
