package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGzipNegotiation(t *testing.T) {
	for header, want := range map[string]bool{
		"":                 false,
		"br, deflate":      false,
		"gzip":             true,
		"GZip; q=0.25, br": true,
		"gzip;q=0, *":      false,
		"*, gzip;q=0.00":   false,
		"*;q=1.0":          true,
		"gzip;q=broken":    false,
	} {
		if acceptsGzip(header) != want {
			t.Errorf("Accept-Encoding %q: want gzip=%t", header, want)
		}
	}
}

func TestEmbeddedAssetRepresentations(t *testing.T) {
	if !BundleAvailable() {
		t.Skip("build the embedded frontend first")
	}
	h := spaHandler()
	assets, err := fs.Glob(distFS, "dist/assets/*.gz")
	if err != nil || len(assets) == 0 {
		t.Fatalf("missing precompressed assets: %v", err)
	}
	for _, asset := range assets {
		path := strings.TrimSuffix(strings.TrimPrefix(asset, "dist"), ".gz")
		t.Run(path, func(t *testing.T) {
			get := func(encoding, byteRange string) *httptest.ResponseRecorder {
				req := httptest.NewRequest("GET", path, nil)
				req.Header.Set("Accept-Encoding", encoding)
				req.Header.Set("Range", byteRange)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				return w
			}
			plain := get("gzip;q=0", "")
			compressed := get("br, gzip", "")
			if compressed.Code != http.StatusOK || compressed.Header().Get("Content-Encoding") != "gzip" ||
				compressed.Header().Get("Vary") != "Accept-Encoding" || plain.Header().Get("Content-Encoding") != "" ||
				compressed.Header().Get("Content-Type") != plain.Header().Get("Content-Type") {
				t.Fatalf("invalid asset headers: %v, %v", compressed.Header(), plain.Header())
			}
			gz, err := gzip.NewReader(compressed.Body)
			if err != nil {
				t.Fatal(err)
			}
			defer gz.Close()
			raw, err := io.ReadAll(gz)
			if err != nil || !bytes.Equal(raw, plain.Body.Bytes()) {
				t.Fatalf("gzip content differs from original: %v", err)
			}
			part := get("gzip", "bytes=0-15")
			if part.Code != http.StatusPartialContent || !bytes.Equal(part.Body.Bytes(), raw[:16]) {
				t.Fatal("range request did not serve original bytes")
			}
		})
	}
}
