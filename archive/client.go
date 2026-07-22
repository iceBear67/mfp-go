package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/icebear67/mfp-go"
)

// HTTP status errors returned by [Client] write operations.
var (
	// ErrForbidden is returned for HTTP 403 (missing or invalid X-Signature).
	ErrForbidden = errors.New("archive: 403 forbidden")
	// ErrPreconditionFailed is returned for HTTP 412 (If-[Un]modified-Since).
	ErrPreconditionFailed = errors.New("archive: 412 precondition failed")
	// ErrTooLarge is returned for HTTP 413 (payload too large).
	ErrTooLarge = errors.New("archive: 413 payload too large")
	// ErrIdentityRequired is returned when a write is attempted without a
	// signing Identity.
	ErrIdentityRequired = errors.New("archive: Client.Identity required for writes")
)

// UnexpectedStatusError reports an HTTP status the client did not expect.
type UnexpectedStatusError struct {
	StatusCode int
	Status     string
}

func (e *UnexpectedStatusError) Error() string {
	return fmt.Sprintf("archive: unexpected HTTP status %s", e.Status)
}

// Client talks to a Profile Store. BaseURL is required; HTTP defaults to
// [http.DefaultClient]; Identity is required only for writes.
type Client struct {
	// BaseURL is the archive root, e.g. "https://archive.example.com".
	BaseURL string
	// HTTP is the underlying HTTP client. Defaults to http.DefaultClient.
	HTTP *http.Client
	// Identity signs uploads. Required for Put and Delete.
	Identity *mfp.Identity
	// Now overrides the clock used to timestamp signatures. Defaults to time.Now.
	Now func() time.Time
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) playerURL(uuid string) string {
	return strings.TrimRight(c.BaseURL, "/") + "/api/player/" + url.PathEscape(uuid)
}

func (c *Client) namespaceURL(uuid, namespace string) string {
	return c.playerURL(uuid) + "/" + url.PathEscape(namespace)
}

func lastModified(h http.Header) time.Time {
	if v := h.Get("Last-Modified"); v != "" {
		if t, err := http.ParseTime(v); err == nil {
			return t
		}
	}
	return time.Time{}
}

// GetAll fetches every namespace record for a player. It returns an empty map
// when the player has no records. The second result is the Last-Modified time
// (zero if the server did not send one).
func (c *Client) GetAll(ctx context.Context, uuid string) (map[string]Record, time.Time, error) {
	if err := ValidateUUID(uuid); err != nil {
		return nil, time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.playerURL(uuid), nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, statusError(resp)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, time.Time{}, err
	}
	records := map[string]Record{}
	if err := json.Unmarshal(body, &records); err != nil {
		return nil, time.Time{}, fmt.Errorf("archive: decoding response: %w", err)
	}
	return records, lastModified(resp.Header), nil
}

// Get fetches a single namespace record. The bool result reports whether the
// record exists (the server returns {} when it does not).
func (c *Client) Get(ctx context.Context, uuid, namespace string) (*Record, bool, time.Time, error) {
	if err := ValidateUUID(uuid); err != nil {
		return nil, false, time.Time{}, err
	}
	if err := ValidateNamespace(namespace); err != nil {
		return nil, false, time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.namespaceURL(uuid, namespace), nil)
	if err != nil {
		return nil, false, time.Time{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, false, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, time.Time{}, statusError(resp)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, time.Time{}, err
	}
	// An empty JSON object signals "no record".
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(body, &probe); err != nil {
		return nil, false, time.Time{}, fmt.Errorf("archive: decoding response: %w", err)
	}
	if len(probe) == 0 {
		return nil, false, lastModified(resp.Header), nil
	}
	var rec Record
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, false, time.Time{}, fmt.Errorf("archive: decoding record: %w", err)
	}
	return &rec, true, lastModified(resp.Header), nil
}

// PutOptions carries the optional conditional-request preconditions.
type PutOptions struct {
	// IfModifiedSince maps to the If-Modified-Since request header.
	IfModifiedSince *time.Time
	// IfUnmodifiedSince maps to the If-Unmodified-Since request header.
	IfUnmodifiedSince *time.Time
}

// Put uploads data to a namespace, signing it with the client Identity. An
// empty data slice deletes the record (Content-Length 0), as the specification
// defines; prefer [Client.Delete] for clarity.
func (c *Client) Put(ctx context.Context, uuid, namespace string, data []byte, opts *PutOptions) error {
	if err := ValidateUUID(uuid); err != nil {
		return err
	}
	if err := ValidateNamespace(namespace); err != nil {
		return err
	}
	if c.Identity == nil {
		return ErrIdentityRequired
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.namespaceURL(uuid, namespace), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Signature", BuildXSignature(c.Identity, data, c.now()))
	if opts != nil {
		if opts.IfModifiedSince != nil {
			req.Header.Set("If-Modified-Since", opts.IfModifiedSince.UTC().Format(http.TimeFormat))
		}
		if opts.IfUnmodifiedSince != nil {
			req.Header.Set("If-Unmodified-Since", opts.IfUnmodifiedSince.UTC().Format(http.TimeFormat))
		}
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError(resp)
	}
	return nil
}

// Delete removes a namespace record by uploading an empty, signed body.
func (c *Client) Delete(ctx context.Context, uuid, namespace string, opts *PutOptions) error {
	return c.Put(ctx, uuid, namespace, []byte{}, opts)
}

func statusError(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusPreconditionFailed:
		return ErrPreconditionFailed
	case http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	default:
		return &UnexpectedStatusError{StatusCode: resp.StatusCode, Status: resp.Status}
	}
}
