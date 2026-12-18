// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package objstore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// S3 is a bucket of S3, or of what speaks its API, addressed by path:
// https://endpoint/bucket/name. Requests are signed with AWS Signature Version 4.
type S3 struct {
	endpoint *url.URL
	bucket   string
	region   string
	key      string
	secret   string
	client   *http.Client
	now      func() time.Time
}

// NewS3 uses the bucket at endpoint, such as https://fsn1.your-objectstorage.com, with an access
// key and its secret. region is what the provider calls it; many take any, us-east-1 by default.
func NewS3(endpoint, bucket, region, key, secret string) (*S3, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("the endpoint of S3 is not http(s)://host: %q", endpoint)
	}
	if bucket == "" || strings.Contains(bucket, "/") || key == "" || secret == "" {
		return nil, errors.New("S3 needs a bucket, an access key and its secret")
	}
	if region == "" {
		region = "us-east-1"
	}
	u.Path, u.RawPath = strings.TrimSuffix(u.Path, "/"), ""
	return &S3{endpoint: u, bucket: bucket, region: region, key: key, secret: secret, client: newClient(), now: time.Now}, nil
}

// emptyHash is the SHA-256 of nothing.
const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// do sends a signed request. payload is the hex SHA-256 of the body.
func (s *S3) do(ctx context.Context, method, name string, body io.Reader, size int64, payload string, header http.Header) (*http.Response, error) {
	u := *s.endpoint
	u.Path = s.endpoint.Path + "/" + s.bucket + "/" + name
	u.RawPath = s.endpoint.Path + "/" + escape(s.bucket) + "/" + escapePath(name)
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.ContentLength = size
		if size == 0 {
			r.Body = http.NoBody
		}
	}
	for k, v := range header {
		r.Header[k] = v
	}
	s.sign(r, payload, s.now().UTC())
	return s.client.Do(r)
}

// sign adds the headers of Signature Version 4 to a request.
func (s *S3) sign(r *http.Request, payload string, now time.Time) {
	stamp := now.Format("20060102T150405Z")
	day := stamp[:8]
	r.Header.Set("X-Amz-Date", stamp)
	r.Header.Set("X-Amz-Content-Sha256", payload)
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	headers := map[string]string{"host": host}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if lower == "range" || lower == "content-type" || strings.HasPrefix(lower, "x-amz-") {
			headers[lower] = strings.TrimSpace(strings.Join(values, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	slices.Sort(names)
	var canonical strings.Builder
	for _, name := range names {
		canonical.WriteString(name + ":" + headers[name] + "\n")
	}
	signed := strings.Join(names, ";")
	request := strings.Join([]string{r.Method, r.URL.EscapedPath(), canonicalQuery(r.URL.Query()), canonical.String(), signed, payload}, "\n")
	scope := day + "/" + s.region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(request))
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := mac([]byte("AWS4"+s.secret), day)
	k = mac(k, s.region)
	k = mac(k, "s3")
	k = mac(k, "aws4_request")
	signature := hex.EncodeToString(mac(k, toSign))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.key+"/"+scope+",SignedHeaders="+signed+",Signature="+signature)
}

func mac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var parts []string
	for _, k := range keys {
		values := slices.Clone(q[k])
		slices.Sort(values)
		for _, v := range values {
			parts = append(parts, escape(k)+"="+escape(v))
		}
	}
	return strings.Join(parts, "&")
}

// escape encodes all but the letters, digits and -._~, as Signature Version 4 wants.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// escapePath is escape for each part of a path.
func escapePath(name string) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = escape(parts[i])
	}
	return strings.Join(parts, "/")
}

// Put sends an object. body is read twice when it is an io.ReadSeeker, for its hash first;
// otherwise the payload is not signed.
func (s *S3) Put(ctx context.Context, name string, body io.Reader, size int64) error {
	payload := "UNSIGNED-PAYLOAD"
	if rs, ok := body.(io.ReadSeeker); ok {
		h := sha256.New()
		if _, err := io.Copy(h, io.LimitReader(rs, size)); err != nil {
			return err
		}
		if _, err := rs.Seek(0, io.SeekStart); err != nil {
			return err
		}
		payload = hex.EncodeToString(h.Sum(nil))
	}
	resp, err := s.do(ctx, http.MethodPut, name, body, size, payload, http.Header{"Content-Type": {"application/octet-stream"}})
	if err != nil {
		return fmt.Errorf("S3 put %s: %w", name, err)
	}
	if resp.StatusCode != http.StatusOK {
		return failed("S3 put "+name, resp)
	}
	resp.Body.Close()
	return nil
}

// ReadAt reads a range of an object.
func (s *S3) ReadAt(ctx context.Context, name string, p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	resp, err := s.do(ctx, http.MethodGet, name, nil, 0, emptyHash, http.Header{"Range": {fmt.Sprintf("bytes=%d-%d", off, off+int64(len(p))-1)}})
	if err != nil {
		return 0, fmt.Errorf("S3 get %s: %w", name, err)
	}
	return readRange("S3 get "+name, resp, p)
}

// Size gives the size of an object.
func (s *S3) Size(ctx context.Context, name string) (int64, error) {
	resp, err := s.do(ctx, http.MethodHead, name, nil, 0, emptyHash, nil)
	if err != nil {
		return 0, fmt.Errorf("S3 head %s: %w", name, err)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, failed("S3 head "+name, resp)
	}
	resp.Body.Close()
	return resp.ContentLength, nil
}

// Delete removes an object.
func (s *S3) Delete(ctx context.Context, name string) error {
	resp, err := s.do(ctx, http.MethodDelete, name, nil, 0, emptyHash, nil)
	if err != nil {
		return fmt.Errorf("S3 delete %s: %w", name, err)
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return failed("S3 delete "+name, resp)
	}
	resp.Body.Close()
	return nil
}
