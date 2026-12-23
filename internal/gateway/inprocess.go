package gateway

import (
	"bytes"
	"io"
	"net/http"
)

const inProcessURL = "http://localhost"

// inProcess is a transport that calls the server's own handler. Only the
// derived credential and ciphertext cross it, as they would over the network,
// so every check and audit event of /api/v1 applies to hosted requests too.
type inProcess struct {
	server http.Handler
	caller *http.Request
}

func (t inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	in := r.Clone(r.Context())
	in.RequestURI = in.URL.RequestURI()
	if in.Body == nil {
		in.Body = http.NoBody
	}
	// The audit trail must show who called, not this process.
	in.RemoteAddr = t.caller.RemoteAddr
	for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "User-Agent"} {
		if v := t.caller.Header.Values(h); len(v) > 0 {
			in.Header[h] = v
		}
	}

	rec := &recorder{header: http.Header{}}
	t.server.ServeHTTP(rec, in)
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	return &http.Response{
		StatusCode:    rec.status,
		Status:        http.StatusText(rec.status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        rec.header,
		Body:          io.NopCloser(&rec.body),
		ContentLength: int64(rec.body.Len()),
		Request:       r,
	}, nil
}

type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(b)
}
