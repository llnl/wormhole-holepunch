# Changelog

## v0.3.0 (December 9, 2026)

### Admin Changes

* Complete oauth flow with sub-domain scoped session cookies
  ([!30](https://github.com/llnl/wormhole-holepunch/pull/30))
* `allow_all` authorization rule for static config
  ([!32](https://github.com/llnl/wormhole-holepunch/pull/32))
* `no_auth` option for static config
  ([!28](https://github.com/llnl/wormhole-holepunch/pull/28))

### Bug & Development Fixes

* General improvements to Envoy snapshot and headers
  ([!27](https://github.com/llnl/wormhole-holepunch/pull/27))
* Migrate to new centralized charts repository
  ([!29](https://github.com/llnl/wormhole-holepunch/pull/29))

## v0.2.3 (October 8, 2026)

### Admin Changes

* Optional `OAUTH_REDIRECT_URL` configuration
  ([!23](https://github.com/llnl/wormhole-holepunch/pull/23))

### Bug & Development Fixes

* Bump google.golang.org/grpc to *v1.83.2*
  ([!25](https://github.com/llnl/wormhole-holepunch/pull/25))
* Bump go.opentelemetry.io/otel to v1.45.0
  ([!24](https://github.com/llnl/wormhole-holepunch/pull/24))

## v0.2.2 (September 16, 2026)

### Bug & Development Fixes

* Utilize correct CommunityID in subtoken workflow
  ([!21](https://github.com/llnl/wormhole-holepunch/pull/21))

## v0.2.1 (September 3, 2026)

### Bug & Development Fixes

* Fix image release tags
  ([!18](https://github.com/llnl/wormhole-holepunch/pull/18))

## v0.2.0 (September 1, 2026)

### Admin Changes

* Introduce new check and allowlist config for redirect verification
  ([!14](https://github.com/llnl/wormhole-holepunch/pull/14))
* Updated storage related arguments and improved underlying interfaces
  ([!16](https://github.com/llnl/wormhole-holepunch/pull/16))

### Bug & Development Fixes

* Fix bug in Makefile and container build process
  ([!15](https://github.com/llnl/wormhole-holepunch/pull/15))
* Leverage Envoy context for supply key request details
  ([!3](https://github.com/llnl/wormhole-holepunch/pull/3))
* Improve Envoy resource header identification and testing
  ([!4](https://github.com/llnl/wormhole-holepunch/pull/4))
* Go version *1.26.7*
  ([!11](https://github.com/llnl/wormhole-holepunch/pull/11))
* GitHub actions
  ([!1](https://github.com/llnl/wormhole-holepunch/pull/1),
  [!8](https://github.com/llnl/wormhole-holepunch/pull/7))
* Introduce `--development` flag and improve local dev environment
  ([!9](https://github.com/llnl/wormhole-holepunch/pull/9))
* Improve `internal/ctls/errs` package and custom header handling
  ([!10](https://github.com/llnl/wormhole-holepunch/pull/10))
* Patch default Envoy to *v1.38.4* and control panel
  ([!12](https://github.com/llnl/wormhole-holepunch/pull/12))
* Bump go.opentelemetry.io/otel *v1.44.0*
  ([!6](https://github.com/llnl/wormhole-holepunch/pull/6))
* Bump Bump google.golang.org/grpc *v1.82.1*
  ([!5](https://github.com/llnl/wormhole-holepunch/pull/5))

## v0.1.0 (July 24, 2026)

* Initial open source release
