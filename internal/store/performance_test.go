package store

import (
	"strconv"
	"testing"
)

func BenchmarkAccountSummary(b *testing.B) {
	s, err := New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	accounts := make([]Account, 1000)
	for i := range accounts {
		accounts[i] = Account{ID: strconv.Itoa(i), Enabled: true, Protocol: ProtocolMASQUE}
	}
	if err := s.AddAccount(accounts...); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if s.AccountSummary().MASQUE != 1000 {
			b.Fatal("unexpected account summary")
		}
	}
}
