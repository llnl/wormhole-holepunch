package holepunch

import (
	"context"
	"fmt"
	"log"
	"os/signal"
	"syscall"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/llnl/wormhole-holepunch/internal/cacher"
	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores/keyvalue"
	"github.com/llnl/wormhole-holepunch/internal/ctls/stores/pubsub"
	"github.com/llnl/wormhole-holepunch/internal/envoy"
	"github.com/llnl/wormhole-holepunch/internal/oauthmngr"
	"github.com/llnl/wormhole-holepunch/internal/oauthmngr/ledger"
	"github.com/llnl/wormhole-holepunch/internal/oauthmngr/proxyauth"
	"github.com/llnl/wormhole-holepunch/internal/server"
	"github.com/llnl/wormhole-holepunch/internal/server/admin"
	oauthsrv "github.com/llnl/wormhole-holepunch/internal/server/oauthmngr"
	"github.com/llnl/wormhole-holepunch/internal/version"
	"github.com/llnl/wormhole-holepunch/internal/wormhole/registry"
)

func startAuthCmd(ctx context.Context, _ *cli.Command) error {
	ctx, stop, ll := defaultInit(ctx)
	defer stop()

	otelReq, shutdown := loadOTEL(ctx, ll)
	if otelReq {
		defer otelShutdown(ctx, ll, shutdown)
	}

	streamClient, err := stores.Connect(*storageArgs, ll)
	if err != nil {
		return fmt.Errorf("failed to connect to streams: %w", err)
	}

	tokenStore, err := keyvalue.InitializeTokens(ctx, streamClient)
	if err != nil {
		return fmt.Errorf("failed to initialize token store: %w", err)
	}

	routePS, err := pubsub.InitializeRoutes(ctx, streamClient)
	if err != nil {
		return fmt.Errorf("failed to initialize route pubsub: %w", err)
	}

	oauth := loadOauth(ctx, ll, streamClient)
	tokenAuth := loadAuthenticator(tokenStore, ll, oauth)
	routeReg := loadRegistry(ctx, ll, routePS, registry.WithSourceExpander(oauth.ExpandSources))

	ll.Info("starting up holepunch envoy-auth...")

	go manageRegistryRefresh(ctx, routeReg)

	return envoy.StartEnvoyAuth(ctx, ll, routeReg, tokenAuth, *tokenSvcArgs, *webArgs)
}

func startAdminCmd(ctx context.Context, _ *cli.Command) error {
	ctx, stop, ll := defaultInit(ctx)
	defer stop()

	otelReq, shutdown := loadOTEL(ctx, ll)
	if otelReq {
		defer otelShutdown(ctx, ll, shutdown)
	}

	streamClient, err := stores.Connect(*storageArgs, ll)
	if err != nil {
		return fmt.Errorf("failed to connect to streams: %w", err)
	}

	tokenStore, err := keyvalue.InitializeTokens(ctx, streamClient)
	if err != nil {
		return fmt.Errorf("failed to initialize token store: %w", err)
	}

	routePS, err := pubsub.InitializeRoutes(ctx, streamClient)
	if err != nil {
		return fmt.Errorf("failed to initialize route pubsub: %w", err)
	}

	tokenAuth := loadAuthenticator(tokenStore, ll, oauthmngr.Disabled())
	oauth := loadOauth(ctx, ll, streamClient)
	routeReg := loadRegistry(ctx, ll, routePS, registry.WithSourceExpander(oauth.ExpandSources))

	go manageRegistryRefresh(ctx, routeReg)

	return admin.StartServer(ctx, server.Configuration{
		Address: webArgs.ServerAddress,
	}, ll, routeReg, tokenAuth)
}

func startCacherCmd(ctx context.Context, _ *cli.Command) error {
	ctx, stop, ll := defaultInit(ctx)
	defer stop()

	streamClient, err := stores.Connect(*storageArgs, ll)
	if err != nil {
		return fmt.Errorf("failed to connect to streams: %w", err)
	}

	tokenStore, err := keyvalue.InitializeTokens(ctx, streamClient)
	if err != nil {
		return fmt.Errorf("failed to initialize token store: %w", err)
	}

	routePS, err := pubsub.InitializeRoutes(ctx, streamClient)
	if err != nil {
		return fmt.Errorf("failed to initialize route pubsub: %w", err)
	}

	tokenAuth := loadAuthenticator(tokenStore, ll, oauthmngr.Disabled())
	routeReg := loadRegistry(ctx, ll, routePS)

	ll.Info("starting up holepunch cacher...")

	return cacher.StartService(ctx, *cacheArgs, ll, routeReg, tokenAuth)
}

func startOauthmngrCmd(ctx context.Context, _ *cli.Command) error {
	ctx, stop, ll := defaultInit(ctx)
	defer stop()

	otelReq, shutdown := loadOTEL(ctx, ll)
	if otelReq {
		defer otelShutdown(ctx, ll, shutdown)
	}

	streamClient, err := stores.Connect(*storageArgs, ll)
	if err != nil {
		return fmt.Errorf("failed to connect to streams: %w", err)
	}

	sessionStore, err := keyvalue.InitializeSessions(ctx, streamClient, sessionBucketTTL(), oauthArgs.FlowStoreMaxBytes)
	if err != nil {
		return fmt.Errorf("failed to initialize session store: %w", err)
	}

	flowStore, err := ledger.New(
		sessionStore,
		ll,
		oauthArgs.UserAuthURL,
		time.Duration(oauthArgs.NonceTTL)*time.Second,
		time.Duration(oauthArgs.CookieMaxAge)*time.Second,
	)
	if err != nil {
		return fmt.Errorf("failed to initialize ledger: %w", err)
	}

	proxySessionStore, err := proxyauth.ParseSessionStore(oauthArgs.ProxySessionStore)
	if err != nil {
		return err
	}

	ll.Info("starting up holepunch oauthmngr...")

	return oauthsrv.StartServer(ctx, server.Configuration{
		Address: webArgs.ServerAddress,
	}, ll, flowStore, oauthsrv.CallbackConfig{
		AuthDomain:               oauthArgs.UserAuthURL,
		ProxyCookieName:          oauthArgs.ProxyCookieName,
		ProxySessionStore:        proxySessionStore,
		SessionCookieName:        oauthArgs.CookieName,
		SessionCookieMaxAge:      oauthArgs.CookieMaxAge,
		AllowInsecureCookieNames: globalArgs.Development,
		AllowInsecureHTTP:        globalArgs.Development,
	})
}

func startXDSCmd(ctx context.Context, _ *cli.Command) error {
	ctx, stop, ll := defaultInit(ctx)
	defer stop()

	otelReq, shutdown := loadOTEL(ctx, ll)
	if otelReq {
		defer otelShutdown(ctx, ll, shutdown)
	}

	streamClient, err := stores.Connect(*storageArgs, ll)
	if err != nil {
		return fmt.Errorf("failed to connect to streams: %w", err)
	}

	routePS, err := pubsub.InitializeRoutes(ctx, streamClient)
	if err != nil {
		return fmt.Errorf("failed to initialize route pubsub: %w", err)
	}

	oauth := loadOauth(ctx, ll, streamClient)
	routeReg := loadRegistry(ctx, ll, routePS, registry.WithSourceExpander(oauth.ExpandSources))

	ll.Info("starting up holepunch envoy-xds...")

	go manageRegistryRefresh(ctx, routeReg)

	return envoy.RunServer(ctx, ll, routeReg, *tokenSvcArgs, *webArgs, *xdsArgs)
}

//

func defaultInit(ctx context.Context) (context.Context, context.CancelFunc, logs.Logger) {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	ll := loadLogging()

	ll.Info("holepunch version", ll.StringArg("version", version.GetVersion()))

	if globalArgs.Development {
		ll.Warn("running in development mode")
	}

	return ctx, stop, ll
}

func manageRegistryRefresh(ctx context.Context, routeReg registry.Router) {
	err := routeReg.SubscribeToSources(ctx)
	if err != nil {
		log.Fatalf("failed to subscribe to route source: %s", err.Error())
	}
}

func otelShutdown(
	ctx context.Context,
	ll logs.Logger,
	shutdown func(context.Context) error,
) {
	err := shutdown(ctx)
	if err != nil {
		ll.Warn("failed otel shutdown: " + err.Error())
	}
}
