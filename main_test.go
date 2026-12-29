package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/lieyan/warp-proxies/internal/engine"
	"github.com/lieyan/warp-proxies/internal/web"
)

func TestRestartClosesLogStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	eng := engine.New(nil, nil)
	srv := web.NewServer(ln.Addr().String(), nil, web.NewHandler(nil, eng, nil, nil, web.NewLogBuffer(10)))
	app := newApplication(eng, srv, cancel)
	go srv.Serve(ln)

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/api/logs")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	if err := app.prepareForRestart("test"); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("background tasks still running after shutdown")
	}
}
