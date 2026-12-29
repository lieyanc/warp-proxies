package web

import (
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/lieyan/warp-proxies/internal/engine"
	"github.com/lieyan/warp-proxies/internal/store"
)

func BenchmarkStatusAPI(b *testing.B) {
	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	accounts := make([]store.Account, 1000)
	for i := range accounts {
		accounts[i] = store.Account{
			ID: strconv.Itoa(i), Name: "node-" + strconv.Itoa(i),
			Enabled: true, Protocol: store.ProtocolMASQUE,
		}
	}
	if err := st.AddAccount(accounts...); err != nil {
		b.Fatal(err)
	}
	h := NewHandler(st, engine.New(nil, nil), nil, nil, nil)
	req := httptest.NewRequest("GET", "/api/status", nil)
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		h.GetStatus(rec, req)
		if rec.Code != 200 || rec.Body.Len() == 0 {
			b.Fatal("missing status response")
		}
	}
}
