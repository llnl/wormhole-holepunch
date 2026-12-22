package stores

import (
	"net/url"
	"strings"
	"time"

	"github.com/llnl/wormhole-holepunch/internal/args"
	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/nats-io/nats.go"
)

const natsHostPrefix = "nats://"

var (
	natsConnect = nats.Connect
)

// CleanHostURL extracts the host and port from a NATS URL or bare host:port.
func CleanHostURL(rawURL string) string {
	if !strings.Contains(rawURL, "://") {
		rawURL = natsHostPrefix + rawURL
	}

	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return "invalid-host"
	}

	return parsedURL.Host
}

// natsAuthOptions returns connection options carrying the storage credentials.
func natsAuthOptions(storageArgs args.Storage) []nats.Option {
	if strings.HasPrefix(storageArgs.StorageHost, natsHostPrefix) {
		return nil
	}

	if storageArgs.StorageUser != "" && storageArgs.StoragePassword != "" {
		return []nats.Option{nats.UserInfo(storageArgs.StorageUser, storageArgs.StoragePassword)}
	}

	return nil
}

func connectNATS(host, logHost string, ll logs.Logger, extra ...nats.Option) (*nats.Conn, error) {
	opts := append([]nats.Option{
		nats.MaxReconnects(maxReconnects),
		nats.ReconnectWait(waitBetween),
		nats.Timeout(10 * time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			ll.Warnf("NATS disconnected: %v", err)
		}),
		nats.ReconnectHandler(func(_ *nats.Conn) {
			ll.Infof("NATS reconnected to %s", logHost)
		}),
		nats.ClosedHandler(func(nc *nats.Conn) {
			// A nil LastError means Close() was called intentionally.
			if err := nc.LastError(); err != nil {
				ll.Errorf("NATS connection closed: %v", err)
				return
			}

			ll.Infof("NATS connection to %s closed", logHost)
		}),
	}, extra...)

	return natsConnect(host, opts...)
}
