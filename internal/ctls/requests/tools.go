package requests

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// RequestDetails is a generalized mapping for either more direct http
// requests or those associated with auth workflows. This structure should
// be used to avoid expanding the need for implementation specific request
// translations. All values should be derived from the proxy supplied
// details. Note that we do not validate the potential user defined values.
type RequestDetails struct {
	// Headers maps a subset of user defined key/value header that have been supplied
	// to the auth service, any header should be validated by the service prior to use.
	Headers map[string]string
	// RouteID is the identifier of the matched route. This should be derived from a
	// trusted value, for example the managed ext_authz context_extensions.
	RouteID string
	// CommunityID is the unique identifier for the community associated with the route.
	CommunityID string
	// Host for the inbound request used for routing/auth decisions. This should be
	// derived from a trusted value, for example the managed x-wormhole-host header.
	Host string
	// Scheme for the inbound request used for routing/auth decisions. This should be
	// derived from a trusted value, for example the managed x-wormhole-scheme header.
	Scheme string
	// Path use specified in request, rely on Envoy/proxy cleanup rules, by default no
	// additional validation preformed.
	Path string
	// ClientIP is the downstream remote address determined by Envoy's HCM
	// (attributes.source.address). It is not currently used for OAuth flow binding.
	ClientIP string
}

//

func IdentifyURL(req *http.Request) string {
	var fullURL string

	if req.TLS != nil {
		fullURL = "https://" + req.Host
	} else {
		fullURL = "http://" + req.Host
	}

	if req.URL.Path == "" {
		return fullURL + req.Header.Get("X-Forwarded-Prefix")
	}

	return fullURL + req.URL.Path
}

func IdentifyPort(u *url.URL) uint32 {
	if port := u.Port(); port != "" {
		if parsedPort, err := strconv.Atoi(port); err == nil {
			return uint32(parsedPort) //nolint: gosec
		}
	}

	switch u.Scheme {
	case "https":
		return 443
	case "http":
		return 80
	default:
		return 0 // Return 0 for unknown schemes
	}
}

func IsLocalhost(u *url.URL) bool {
	hostname := u.Hostname()

	return hostname == "localhost" || hostname == "127.0.0.1" || strings.HasPrefix(hostname, "127.")
}

// HeaderToStringMap converts an http.Header into a map[string]string.
// Headers with no values, or only empty/whitespace values, are ignored.
// If a header has multiple values, the first non-empty one is used. All
// keys are set to lower case.
func HeaderToStringMap(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		for _, v := range vals {
			if v == "" {
				continue
			}

			out[strings.ToLower(k)] = v

			break
		}
	}

	if len(out) == 0 {
		return map[string]string{}
	}

	return out
}

// NormalizePath extracts the clean path prefix from the provided URL. If the URL
// path is empty, it defaults to "/".
func NormalizePath(src *url.URL) string {
	if src.Path == "" {
		return "/"
	}

	// Normalize the path to prevent traversal
	normalized := path.Clean(src.Path)

	// Ensure it starts with /
	if !strings.HasPrefix(normalized, "/") {
		normalized = "/" + normalized
	}

	return normalized
}

// JoinURLPath safely appends routePath to base as URL path segments.
func JoinURLPath(base *url.URL, routePath string) (string, error) {
	if base == nil {
		return "", errors.New("base URL must not be nil")
	}

	if strings.TrimSpace(routePath) == "" {
		return base.String(), nil
	}

	parsed, err := url.Parse(routePath)
	if err != nil {
		return base.String(), fmt.Errorf("failed to parse route path: %w", err)
	}

	if parsed.Scheme != "" || parsed.Host != "" || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return base.String(), errors.New("route path must contain only URL path segments")
	}

	pathSegments := make([]string, 0)

	for segment := range strings.SplitSeq(strings.Trim(parsed.Path, "/"), "/") {
		if segment == "." || segment == ".." || strings.Contains(segment, `\`) {
			return base.String(), errors.New("route path contains an unsafe path segment")
		}

		if segment != "" {
			pathSegments = append(pathSegments, segment)
		}
	}

	if len(pathSegments) == 0 {
		return base.String(), nil
	}

	joined := *base
	joined.Path = strings.TrimRight(joined.Path, "/") + "/" + strings.Join(pathSegments, "/")
	joined.RawPath = ""

	return joined.String(), nil
}
