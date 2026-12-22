// Package stores provides the shared NATS and JetStream client used by storage implementations.
package stores

import (
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/llnl/wormhole-holepunch/internal/args"
	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
)

var (
	waitBetween = 5 * time.Second
	maxRetries  = 5 // connect attempts at startup

	maxReconnects = 5 // reconnect attempts after an established connection drops
	sleep         = time.Sleep
	jetStreamNew  = jetstream.New
)

// Client owns the shared NATS and JetStream connection for storage resources.
type Client struct {
	JS          jetstream.JetStream
	LL          logs.Logger
	LogHost     string
	NC          *nats.Conn
	StorageArgs args.Storage
}

// Connect establishes the shared NATS and JetStream client.
func Connect(storageArgs args.Storage, ll logs.Logger) (*Client, error) {
	logHost := CleanHostURL(storageArgs.StorageHost)
	attempts := max(maxRetries, 1)

	var lastErr error

	for attempt := 1; attempt <= attempts; attempt++ {
		nc, err := connectNATS(storageArgs.StorageHost, logHost, ll, natsAuthOptions(storageArgs)...)
		if err == nil {
			js, jsErr := jetStreamNew(nc)
			if jsErr == nil {
				return &Client{
					JS:          js,
					LL:          ll,
					LogHost:     logHost,
					NC:          nc,
					StorageArgs: storageArgs,
				}, nil
			}

			nc.Close()

			err = fmt.Errorf("error creating JetStream context: %w", jsErr)
		}

		lastErr = err
		if attempt < attempts {
			ll.Warnf("NATS connection attempt %d of %d failed: %v", attempt, attempts, err)

			if waitBetween > 0 {
				sleep(waitBetween)
			}
		}
	}

	return nil, fmt.Errorf("error connecting to NATS after %d attempts: %w", attempts, lastErr)
}

// Close shuts down the shared NATS connection.
func (c *Client) Close() {
	if c == nil || c.NC == nil || c.NC.IsClosed() {
		return
	}

	c.NC.Close()
}
