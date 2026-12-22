// Package keyvalue provides provider-neutral KeyValue storage operations.
package keyvalue

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
)

const (
	sessionBucket  = "holepunch_sessions"
	tokenBucket    = "holepunch_tokens"
	minKVTTL       = 100 * time.Millisecond
	limitMarkerTTL = time.Second
)

// KVStore is a provider-neutral key/value store holding JSON-encoded values.
type KVStore interface {
	// AllKeys returns all keys currently managed by the store.
	AllKeys(ctx context.Context) ([]string, error)

	// Create stores val at key only if the key does not already exist.
	Create(ctx context.Context, key string, val any, opts ...Option) error

	// Delete removes key from the store.
	Delete(ctx context.Context, key string) error

	// Get retrieves and unmarshals the value at key.
	Get(ctx context.Context, key string, val any, opts ...Option) error

	// Put stores val at key, replacing an existing value.
	Put(ctx context.Context, key string, val any, opts ...Option) error
}

// InitializeTokens starts or binds the token KeyValue store.
func InitializeTokens(ctx context.Context, client *stores.Client) (KVStore, error) {
	return initializeNATSKV(ctx, client, tokenBucket, client.StorageArgs.TokensTTL)
}

// InitializeSessions starts or binds the bounded OAuth session and flow store.
func InitializeSessions(
	ctx context.Context,
	client *stores.Client,
	ttl time.Duration,
	maxBytes int64,
) (KVStore, error) {
	switch {
	case ttl < minKVTTL:
		return nil, fmt.Errorf("invalid TTL for KV bucket %q: %s; must be >= %s", sessionBucket, ttl, minKVTTL)
	case maxBytes <= 0:
		return nil, fmt.Errorf("invalid max bytes for KV bucket %q: %d; must be positive", sessionBucket, maxBytes)
	}

	client.LL.Info(fmt.Sprintf(
		"establishing key/value %s store targeting %s (ttl=%s, max_bytes=%d)",
		sessionBucket,
		client.LogHost,
		ttl,
		maxBytes,
	))

	maxValueSize := client.StorageArgs.MaxValueSize
	if maxValueSize <= 0 || int64(maxValueSize) > maxBytes {
		maxValueSize = int32(min(maxBytes, math.MaxInt32))
	}

	return initializeNATSSessions(ctx, client, ttl, maxBytes, maxValueSize)
}

func logKVError(ctx context.Context, ll logs.Logger, operation string, err error) {
	ll.WarnCtx(ctx, "KVStore "+operation+" failed", ll.StringArg("error", err.Error()))
}
