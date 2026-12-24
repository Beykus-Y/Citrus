package route

import (
	"context"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
)

// mountControlRoutes uses the same handlers for the external controller and
// the in-process SDK. Applying configurations and managing the process remain
// outside the embedded router.
func mountControlRoutes(r chi.Router, embedded bool) {
	r.Get("/logs", getLogs)
	r.Get("/events", getEvents)
	r.Get("/traffic", traffic)
	r.Mount("/proxies", proxyRouter())
	r.Mount("/group", groupRouter())
	if embedded {
		r.Get("/rules", getRules)
		r.Get("/rules/", getRules)
	} else {
		r.Mount("/rules", ruleRouter())
	}
	r.Mount("/connections", connectionRouter())
	r.Mount("/providers/proxies", proxyProviderRouter())
	r.Mount("/providers/rules", ruleProviderRouter())
}

type embeddedRequestKey struct{}

func isEmbeddedRequest(r *http.Request) bool {
	return r.Context().Value(embeddedRequestKey{}) != nil
}

// NewEmbeddedHandler returns an in-process handler, not a listening server.
// No config edits, restart, upgrade, debug or filesystem handlers are mounted.
func NewEmbeddedHandler() http.Handler {
	r := chi.NewRouter()
	mountControlRoutes(r, true)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodGet, http.MethodPut, http.MethodDelete:
			ctx := context.WithValue(req.Context(), embeddedRequestKey{}, true)
			r.ServeHTTP(w, req.WithContext(ctx))
		default:
			http.Error(w, "method not allowed in embedded control", http.StatusMethodNotAllowed)
		}
	})
}
