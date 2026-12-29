package web

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const maxAPIRequestBytes = 1 << 20

type Server struct {
	handler  *Handler
	addr     string
	authFunc func() (user, pass string)
	httpSrv  *http.Server
}

func NewServer(addr string, authFunc func() (string, string), handler *Handler) *Server {
	s := &Server{
		handler:  handler,
		addr:     addr,
		authFunc: authFunc,
	}
	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return handler.lifetime },
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return s.httpSrv.Handler
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated health probe & auth discovery
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/auth/info", func(w http.ResponseWriter, r *http.Request) {
		user, _ := s.credentials()
		writeJSON(w, http.StatusOK, map[string]bool{"auth_required": user != ""})
	})

	// API routes (protected by auth whenever WebUser is non-empty)
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("POST /api/login", s.handler.Login)
	apiMux.HandleFunc("GET /api/status", s.handler.GetStatus)
	apiMux.HandleFunc("GET /api/accounts", s.handler.GetAccounts)
	apiMux.HandleFunc("POST /api/accounts", s.handler.CreateAccount)
	apiMux.HandleFunc("POST /api/accounts/batch", s.handler.BatchCreateAccounts)
	apiMux.HandleFunc("DELETE /api/accounts/{id}", s.handler.DeleteAccount)
	apiMux.HandleFunc("PATCH /api/accounts/{id}", s.handler.UpdateAccount)
	apiMux.HandleFunc("POST /api/accounts/{id}/enroll", s.handler.EnrollAccountMASQUE)
	apiMux.HandleFunc("GET /api/accounts/{id}/ip", s.handler.CheckAccountIP)
	apiMux.HandleFunc("GET /api/settings", s.handler.GetSettings)
	apiMux.HandleFunc("PUT /api/settings", s.handler.UpdateSettings)
	apiMux.HandleFunc("POST /api/engine/restart", s.handler.RestartEngine)
	apiMux.HandleFunc("POST /api/engine/mode", s.handler.SwitchMode)
	apiMux.HandleFunc("GET /api/version", s.handler.GetVersion)
	apiMux.HandleFunc("GET /api/update/status", s.handler.GetUpdateStatus)
	apiMux.HandleFunc("POST /api/update/check", s.handler.CheckUpdate)
	apiMux.HandleFunc("POST /api/update/apply", s.handler.ApplyUpdate)
	apiMux.HandleFunc("POST /api/update/dismiss", s.handler.DismissUpdate)
	apiMux.HandleFunc("GET /api/logs", s.handler.StreamLogs)

	mux.Handle("/api/", s.basicAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxAPIRequestBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBytes)
		apiMux.ServeHTTP(w, r)
	})))

	// Embedded SPA static files
	mux.Handle("/", spaHandler())

	return s.cors(mux)
}

func (s *Server) ListenAndServe() error {
	slog.Info("WebUI server starting", "addr", s.addr)
	return s.httpSrv.ListenAndServe()
}

func (s *Server) Serve(ln net.Listener) error {
	slog.Info("WebUI server starting", "addr", ln.Addr().String())
	return s.httpSrv.Serve(ln)
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.handler.cancel()
	if err := s.httpSrv.Shutdown(ctx); err != nil {
		_ = s.httpSrv.Close()
		return err
	}
	return nil
}

func (s *Server) credentials() (string, string) {
	if s.authFunc == nil {
		return "", ""
	}
	return s.authFunc()
}

func (s *Server) basicAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		expectedUser, expectedPass := s.credentials()
		if expectedUser == "" {
			next.ServeHTTP(w, r)
			return
		}

		user, pass, ok := r.BasicAuth()

		userOK := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(expectedPass)) == 1
		if !ok || !userOK || !passOK {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
