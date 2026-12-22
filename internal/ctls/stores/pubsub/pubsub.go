// Package pubsub provides route publication and consumption backed by NATS JetStream.
package pubsub

import (
	"context"

	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
)

const (
	routesSubject = "holepunch.routes"
	routesStream  = "HOLEPUNCH_ROUTES"
)

// PubSub publishes and consumes route messages.
type PubSub interface {
	// Publish sends val to the configured subject.
	Publish(ctx context.Context, val any) error

	// PublishSingleMsg sends val only when it differs from the latest message.
	PublishSingleMsg(ctx context.Context, val any) error

	// Consume receives configured-subject messages until ctx is canceled.
	Consume(ctx context.Context, handler MessageHandler) error
}

// Message represents a provider-neutral consumed Pub/Sub message.
type Message interface {
	Data() []byte
}

// MessageHandler handles a provider-neutral consumed Pub/Sub message.
// Every message is acknowledged after the handler returns, so delivery is
// at-most-once: a handler must deal with its own failures (including
// malformed payloads) rather than expect redelivery.
type MessageHandler func(Message)

// InitializeRoutes starts or binds the route NATS stream and consumer.
func InitializeRoutes(ctx context.Context, client *stores.Client) (PubSub, error) {
	return initializeNATSRoutes(ctx, client)
}

func logPubSubError(ctx context.Context, ll logs.Logger, operation string, err error) {
	ll.WarnCtx(ctx, "PubSub "+operation+" failed", ll.StringArg("error", err.Error()))
}
