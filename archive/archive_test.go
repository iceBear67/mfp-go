package archive_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/archive"
)

func TestXSignatureRoundTrip(t *testing.T) {
	id, _ := mfp.RandomIdentity()
	data := []byte(`{"hello":"world"}`)
	now := time.Unix(1_700_000_000, 0)

	hdr := archive.BuildXSignature(id, data, now)
	if strings.Count(hdr, "-") < 2 {
		t.Fatalf("unexpected header form: %s", hdr)
	}
	x, err := archive.ParseXSignature(hdr)
	if err != nil {
		t.Fatal(err)
	}
	known := mfp.NewKeySet(id.Public())
	if err := x.Verify(data, known, now, time.Minute); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Stale timestamp.
	if err := x.Verify(data, known, now.Add(time.Hour), time.Minute); !errors.Is(err, archive.ErrSignatureStale) {
		t.Fatalf("want ErrSignatureStale, got %v", err)
	}
	// Tampered data.
	if err := x.Verify([]byte("tampered"), known, now, time.Minute); !errors.Is(err, archive.ErrSignatureInvalid) {
		t.Fatalf("want ErrSignatureInvalid, got %v", err)
	}
	// Unknown key.
	if err := x.Verify(data, mfp.NewKeySet(), now, time.Minute); !errors.Is(err, archive.ErrSignatureUnknownKey) {
		t.Fatalf("want ErrSignatureUnknownKey, got %v", err)
	}
}

// memStore is a minimal Profile Store for exercising the client.
type memStore struct {
	known *mfp.KeySet
	data  map[string]map[string]archive.Record // uuid -> namespace -> record
	now   time.Time
}

func (m *memStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/player/"), "/")
	uuid := parts[0]
	switch {
	case r.Method == http.MethodGet && len(parts) == 1:
		recs := m.data[uuid]
		if recs == nil {
			recs = map[string]archive.Record{}
		}
		json.NewEncoder(w).Encode(recs)
	case r.Method == http.MethodGet && len(parts) == 2:
		rec, ok := m.data[uuid][parts[1]]
		if !ok {
			io.WriteString(w, "{}")
			return
		}
		json.NewEncoder(w).Encode(rec)
	case r.Method == http.MethodPut && len(parts) == 2:
		body, _ := io.ReadAll(r.Body)
		x, err := archive.VerifyUpload(r.Header.Get("X-Signature"), body, m.known, m.now, time.Minute)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if m.data[uuid] == nil {
			m.data[uuid] = map[string]archive.Record{}
		}
		if len(body) == 0 { // delete
			delete(m.data[uuid], parts[1])
			w.WriteHeader(http.StatusOK)
			return
		}
		m.data[uuid][parts[1]] = archive.Record{
			Data:       string(body),
			Signature:  r.Header.Get("X-Signature"),
			ModifiedAt: x.Time,
		}
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestClientPutGetDelete(t *testing.T) {
	id, _ := mfp.RandomIdentity()
	store := &memStore{
		known: mfp.NewKeySet(id.Public()),
		data:  map[string]map[string]archive.Record{},
		now:   time.Unix(1_700_000_000, 0),
	}
	srv := httptest.NewServer(store)
	defer srv.Close()

	client := &archive.Client{
		BaseURL:  srv.URL,
		Identity: id,
		Now:      func() time.Time { return store.now },
	}
	ctx := context.Background()
	uuid := "4577e3ec-d66c-4c20-904c-18310d9fdec7"
	ns := "mcfp:gateway_profile"
	payload := []byte(`{"server":"survival-1"}`)

	if err := client.Put(ctx, uuid, ns, payload, nil); err != nil {
		t.Fatalf("put: %v", err)
	}
	rec, ok, _, err := client.Get(ctx, uuid, ns)
	if err != nil || !ok {
		t.Fatalf("get: ok=%v err=%v", ok, err)
	}
	if rec.Data != string(payload) {
		t.Fatalf("data mismatch: %q", rec.Data)
	}

	all, _, err := client.GetAll(ctx, uuid)
	if err != nil || len(all) != 1 {
		t.Fatalf("getall: %d err=%v", len(all), err)
	}

	if err := client.Delete(ctx, uuid, ns, nil); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok, _, err := client.Get(ctx, uuid, ns); err != nil || ok {
		t.Fatalf("after delete: ok=%v err=%v", ok, err)
	}
}

func TestClientForbiddenOnBadSignature(t *testing.T) {
	signer, _ := mfp.RandomIdentity()
	stranger, _ := mfp.RandomIdentity()
	store := &memStore{
		known: mfp.NewKeySet(signer.Public()), // stranger is not trusted
		data:  map[string]map[string]archive.Record{},
		now:   time.Unix(1_700_000_000, 0),
	}
	srv := httptest.NewServer(store)
	defer srv.Close()

	client := &archive.Client{BaseURL: srv.URL, Identity: stranger, Now: func() time.Time { return store.now }}
	err := client.Put(context.Background(), "4577e3ec-d66c-4c20-904c-18310d9fdec7", "ns:v", []byte("x"), nil)
	if !errors.Is(err, archive.ErrForbidden) {
		t.Fatalf("want ErrForbidden, got %v", err)
	}
}

func TestValidation(t *testing.T) {
	c := &archive.Client{BaseURL: "http://x"}
	if _, _, err := c.GetAll(context.Background(), "not-a-uuid"); !errors.Is(err, archive.ErrInvalidUUID) {
		t.Fatalf("want ErrInvalidUUID, got %v", err)
	}
	if err := archive.ValidateNamespace("BAD:ns"); !errors.Is(err, archive.ErrInvalidNamespace) {
		t.Fatalf("want ErrInvalidNamespace, got %v", err)
	}
}
