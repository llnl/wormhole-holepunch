package keyvalue

import "time"

type options struct {
	ttl         time.Duration
	revision    uint64
	revisionSet bool
	revisionOut *uint64
}

// Option customizes a KeyValue operation.
type Option func(*options)

// ResolvedOptions contains the effective options for a KeyValue operation.
type ResolvedOptions struct {
	TTL         time.Duration
	Revision    uint64
	RevisionSet bool
	RevisionOut *uint64
}

// ResolveOptions applies options for custom KVStore implementations.
func ResolveOptions(opts ...Option) ResolvedOptions {
	config := applyOptions(opts)

	return ResolvedOptions{
		TTL:         config.ttl,
		Revision:    config.revision,
		RevisionSet: config.revisionSet,
		RevisionOut: config.revisionOut,
	}
}

// WithTTL sets a per-key TTL.
func WithTTL(ttl time.Duration) Option {
	return func(opts *options) {
		opts.ttl = ttl
	}
}

// WithRevision requires a Put operation to match the expected revision.
func WithRevision(revision uint64) Option {
	return func(opts *options) {
		opts.revision = revision
		opts.revisionSet = true
	}
}

// WithRevisionOut captures a key's revision during Get.
func WithRevisionOut(revision *uint64) Option {
	return func(opts *options) {
		opts.revisionOut = revision
	}
}

func applyOptions(opts []Option) options {
	config := options{}

	for _, opt := range opts {
		if opt != nil {
			opt(&config)
		}
	}

	return config
}
