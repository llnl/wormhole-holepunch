package keyvalue

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
)

var kvKeyRegexp = regexp.MustCompile(`^[-/_=\.a-zA-Z0-9]+$`)

// ErrKeyExists is returned by Create when the key already exists.
var ErrKeyExists = jetstream.ErrKeyExists

// ErrKeyNotFound is returned by Get when the key does not exist.
var ErrKeyNotFound = jetstream.ErrKeyNotFound

type natsKVStore struct {
	client *stores.Client
	kv     jetstream.KeyValue
}

func initializeNATSKV(ctx context.Context, client *stores.Client, bucket string, ttl time.Duration) (KVStore, error) {
	client.LL.Info(fmt.Sprintf(
		"establishing key/value %s store targeting %s",
		bucket,
		client.LogHost,
	))

	if ttl > 0 && ttl < minKVTTL {
		err := fmt.Errorf(
			"invalid TTL for KV bucket %q: %s; must be 0 or >= %s",
			bucket,
			ttl,
			minKVTTL,
		)
		logKVError(ctx, client.LL, "initialize", err)

		return nil, err
	}

	kv, err := client.JS.CreateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:       bucket,
		Replicas:     client.StorageArgs.NatsReplicas,
		Storage:      jetstream.MemoryStorage,
		MaxValueSize: client.StorageArgs.MaxValueSize,
		History:      1,
		TTL:          ttl,

		// Required so per-key TTLs (WithTTL) are accepted by the server.
		LimitMarkerTTL: limitMarkerTTL,
	})
	if err != nil {
		existing, bindErr := client.JS.KeyValue(ctx, bucket)
		if bindErr != nil {
			combinedErr := fmt.Errorf("create KV bucket %q failed: %w; bind failed: %w", bucket, err, bindErr)
			logKVError(ctx, client.LL, "initialize", combinedErr)

			return nil, combinedErr
		}

		kv = existing
	}

	return &natsKVStore{client: client, kv: kv}, nil
}

func initializeNATSSessions(
	ctx context.Context,
	client *stores.Client,
	ttl time.Duration,
	maxBytes int64,
	maxValueSize int32,
) (KVStore, error) {
	kv, err := client.JS.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:         sessionBucket,
		Replicas:       client.StorageArgs.NatsReplicas,
		Storage:        jetstream.MemoryStorage,
		MaxValueSize:   maxValueSize,
		MaxBytes:       maxBytes,
		History:        1,
		TTL:            ttl,
		LimitMarkerTTL: limitMarkerTTL,
	})
	if err != nil {
		// Never fall back to an existing bucket: it may lack the TTL and size
		// limits that bound session storage.
		combinedErr := fmt.Errorf("create or update KV bucket %q failed: %w", sessionBucket, err)
		logKVError(ctx, client.LL, "initialize sessions", combinedErr)

		return nil, combinedErr
	}

	return &natsKVStore{client: client, kv: kv}, nil
}

func (k *natsKVStore) AllKeys(ctx context.Context) ([]string, error) {
	ctx, endSpan := k.client.LL.StartSpan(ctx, "KVStore_AllKeys")
	defer endSpan()

	kw, err := k.kv.WatchAll(ctx, jetstream.IgnoreDeletes())
	if err != nil {
		logKVError(ctx, k.client.LL, "AllKeys", err)

		return []string{}, err
	}
	defer func() {
		if err := kw.Stop(); err != nil {
			logKVError(ctx, k.client.LL, "AllKeys watch stop", err)
		}
	}()

	keys := make([]string, 0)

	for entry := range kw.Updates() {
		if entry == nil {
			break
		}

		keys = append(keys, entry.Key())
	}

	return keys, nil
}

func (k *natsKVStore) Create(ctx context.Context, key string, val any, opts ...Option) error {
	ctx, endSpan := k.client.LL.StartSpan(ctx, "KVStore_Create")
	defer endSpan()

	b, err := json.Marshal(val)
	if err != nil {
		logKVError(ctx, k.client.LL, "Create", err)

		return err
	}

	config := applyOptions(opts)
	if config.ttl > 0 {
		_, err = k.kv.Create(ctx, key, b, jetstream.KeyTTL(config.ttl))
	} else {
		_, err = k.kv.Create(ctx, key, b)
	}

	if err != nil {
		logKVError(ctx, k.client.LL, "Create", err)
	}

	return err
}

func (k *natsKVStore) Delete(ctx context.Context, key string) error {
	ctx, endSpan := k.client.LL.StartSpan(ctx, "KVStore_Delete")
	defer endSpan()

	err := k.kv.Delete(ctx, key)
	if err != nil {
		logKVError(ctx, k.client.LL, "Delete", err)
	}

	return err
}

func (k *natsKVStore) Get(ctx context.Context, key string, val any, opts ...Option) error {
	ctx, endSpan := k.client.LL.StartSpan(ctx, "KVStore_Get")
	defer endSpan()

	entry, err := k.kv.Get(ctx, key)
	if err != nil {
		logKVError(ctx, k.client.LL, "Get", err)

		return err
	}

	if err := json.Unmarshal(entry.Value(), val); err != nil {
		logKVError(ctx, k.client.LL, "Get", err)

		return err
	}

	config := applyOptions(opts)
	if config.revisionOut != nil {
		*config.revisionOut = entry.Revision()
	}

	return nil
}

func (k *natsKVStore) Put(ctx context.Context, key string, val any, opts ...Option) error {
	ctx, endSpan := k.client.LL.StartSpan(ctx, "KVStore_Put")
	defer endSpan()

	b, err := json.Marshal(val)
	if err != nil {
		logKVError(ctx, k.client.LL, "Put", err)

		return err
	}

	config := applyOptions(opts)
	if config.ttl > 0 {
		if !validNATSKVKey(key) {
			err = jetstream.ErrInvalidKey
			logKVError(ctx, k.client.LL, "Put", err)

			return err
		}

		msg := &nats.Msg{Subject: "$KV." + k.kv.Bucket() + "." + key, Header: nats.Header{}, Data: b}

		publishOpts := []jetstream.PublishOpt{jetstream.WithMsgTTL(config.ttl)}
		if config.revisionSet {
			publishOpts = append(publishOpts, jetstream.WithExpectLastSequencePerSubject(config.revision))
		}

		_, err = k.client.JS.PublishMsg(ctx, msg, publishOpts...)
	} else if config.revisionSet {
		_, err = k.kv.Update(ctx, key, b, config.revision)
	} else {
		_, err = k.kv.Put(ctx, key, b)
	}

	if err != nil {
		logKVError(ctx, k.client.LL, "Put", err)
	}

	return err
}

func validNATSKVKey(key string) bool {
	return kvKeyRegexp.MatchString(key) && !strings.HasPrefix(key, ".") && !strings.HasSuffix(key, ".")
}
