package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

var testHandler http.Handler

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "drop-test")
	if err != nil {
		panic(err)
	}
	os.Setenv("DATA_DIR", dir)
	os.Setenv("ADMIN_PASSWORD", "adminpw")
	os.Unsetenv("UPLOAD_TOKEN")
	os.Unsetenv("REQUIRE_AUTH")
	loadConfig()
	for _, d := range []string{storePath, metaPath, burnPath} {
		os.MkdirAll(d, 0755)
	}
	testHandler = newMux()
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// setAuth configures upload auth for one test and restores it afterwards.
func setAuth(t *testing.T, token string) {
	t.Helper()
	oldTok, oldReq := cfgUploadToken, cfgRequireAuth
	cfgUploadToken, cfgRequireAuth = token, token != ""
	t.Cleanup(func() { cfgUploadToken, cfgRequireAuth = oldTok, oldReq })
}

type upload struct {
	name    string
	data    []byte
	fields  map[string]string
	headers map[string]string
	cookie  string
}

func doUpload(t *testing.T, u upload) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range u.fields {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", u.name)
	fw.Write(u.data)
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range u.headers {
		req.Header.Set(k, v)
	}
	if u.cookie != "" {
		req.AddCookie(&http.Cookie{Name: "drop_session", Value: u.cookie})
	}
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	return rec
}

func do(method, target string, headers map[string]string, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "drop_session", Value: cookie})
	}
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	return rec
}

// storedName returns "<id>.<ext>" from an upload response URL.
func storedName(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("upload failed: %d %s", rec.Code, rec.Body.String())
	}
	u := strings.TrimSpace(rec.Body.String())
	i := strings.LastIndex(u, filePrefix)
	if i < 0 {
		t.Fatalf("unexpected upload response %q", u)
	}
	return u[i+len(filePrefix):]
}

func loginUpload(t *testing.T, token string) string {
	t.Helper()
	form := url.Values{"action": {"login"}, "token": {token}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == "drop_session" {
			return c.Value
		}
	}
	t.Fatalf("login with token failed: %d", rec.Code)
	return ""
}

func pngBytes(w, h int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{255, 0, 0, 255})
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

func TestUploadAuth(t *testing.T) {
	setAuth(t, "secret")
	txt := upload{name: "a.txt", data: []byte("hello")}

	if rec := doUpload(t, txt); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: got %d, want 401", rec.Code)
	}
	txt.headers = map[string]string{"Authorization": "Bearer wrong"}
	if rec := doUpload(t, txt); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d, want 401", rec.Code)
	}
	txt.headers = map[string]string{"Authorization": "Bearer secret"}
	storedName(t, doUpload(t, txt))
	txt.headers = map[string]string{"X-Upload-Token": "secret"}
	storedName(t, doUpload(t, txt))
	txt.headers = nil
	txt.fields = map[string]string{"token": "secret"}
	storedName(t, doUpload(t, txt))
}

func TestNonMultipartPostRejected(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("foo=bar"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", rec.Code)
	}
}

func TestUploadSizeLimitsReturn413(t *testing.T) {
	setAuth(t, "size-test-token")
	old := cfgMaxFilesizeMiB
	cfgMaxFilesizeMiB = 1
	t.Cleanup(func() { cfgMaxFilesizeMiB = old })
	for _, sizeMiB := range []int{2, 4} {
		rec := doUpload(t, upload{
			name: "large.txt", data: bytes.Repeat([]byte("x"), sizeMiB<<20),
			headers: map[string]string{"X-Upload-Token": cfgUploadToken},
		})
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%d MiB upload: status = %d, want 413", sizeMiB, rec.Code)
		}
	}
}

func TestIndexShowsSessionToken(t *testing.T) {
	setAuth(t, "master")

	anon := do(http.MethodGet, "/", nil, "")
	if strings.Contains(anon.Body.String(), "master") {
		t.Fatal("anonymous index page leaks the upload token")
	}

	app, err := generateAppToken("test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revokeAppToken(app.ID) })
	sess := loginUpload(t, app.Token)
	if body := do(http.MethodGet, "/", nil, sess).Body.String(); !strings.Contains(body, `data-tok="`+app.Token+`"`) {
		t.Fatal("logged-in index page does not show the session's token")
	}

	// Revoking the token ends the session.
	if revoked, err := revokeAppToken(app.ID); err != nil || !revoked {
		t.Fatalf("revoke app token: revoked=%v err=%v", revoked, err)
	}
	if rec := doUpload(t, upload{name: "a.txt", data: []byte("x"), cookie: sess}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session upload: got %d, want 401", rec.Code)
	}
}

func TestConfigTokens(t *testing.T) {
	setAuth(t, "master")
	if rec := do(http.MethodGet, "/?sharex", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous sharex with auth: got %d, want 401", rec.Code)
	}

	app, err := generateAppToken("cfg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revokeAppToken(app.ID) })
	sess := loginUpload(t, app.Token)
	for _, q := range []string{"/?sharex", "/?hupl", "/?hupl&token=other"} {
		rec := do(http.MethodGet, q, nil, sess)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Bearer "+app.Token) {
			t.Fatalf("%s: got %d %s, want config with session token", q, rec.Code, rec.Body.String())
		}
		if !json.Valid(rec.Body.Bytes()) {
			t.Fatalf("%s: invalid JSON", q)
		}
	}

	// Auth off but token configured: anonymous configs must not contain it.
	cfgRequireAuth = false
	if body := do(http.MethodGet, "/?sharex", nil, "").Body.String(); strings.Contains(body, "Authorization") {
		t.Fatalf("anonymous config leaks a token: %s", body)
	}
}

func TestAdminTokenChangesOnWriteFailure(t *testing.T) {
	old := tokenConfigPath
	dir := t.TempDir()
	tokenConfigPath = filepath.Join(dir, "tokens.json")
	app, err := generateAppToken("existing")
	if err != nil {
		tokenConfigPath = old
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tokenConfigPath = filepath.Join(dir, "tokens.json")
		revokeAppToken(app.ID)
		tokenConfigPath = old
	})
	badPath := filepath.Join(dir, "missing", "tokens.json")
	tokenConfigPath = badPath

	session := newSession("admin", "")
	t.Cleanup(func() { sessions.Delete(session) })
	post := func(form url.Values) string {
		req := httptest.NewRequest(http.MethodPost, "/admin", nil)
		req.AddCookie(&http.Cookie{Name: "drop_session", Value: session})
		form.Set("csrf", csrfToken(req))
		req = httptest.NewRequest(http.MethodPost, "/admin", strings.NewReader(form.Encode()))
		req.AddCookie(&http.Cookie{Name: "drop_session", Value: session})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		testHandler.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	initial := len(getAppTokens())
	body := post(url.Values{"action": {"gen_token"}, "token_name": {"unsaved"}})
	if !strings.Contains(body, "Could not save new token") || len(getAppTokens()) != initial {
		t.Fatal("failed generation should report an error and leave tokens unchanged")
	}
	body = post(url.Values{"action": {"revoke_token"}, "token_id": {app.ID}})
	if !strings.Contains(body, "Could not revoke token") {
		t.Fatal("failed revocation should report an error")
	}
	if _, ok := validateUploadToken(app.Token); !ok {
		t.Fatal("failed revocation changed the live token list")
	}
}

func TestDeleteToken(t *testing.T) {
	setAuth(t, "")
	rec := doUpload(t, upload{name: "d.txt", data: []byte("delete me")})
	name := storedName(t, rec)
	tok := rec.Header().Get("X-Delete-Token")
	if tok == "" {
		t.Fatal("no X-Delete-Token header")
	}

	if r := do(http.MethodDelete, "/f/"+name, map[string]string{"X-Delete-Token": "nope"}, ""); r.Code != http.StatusForbidden {
		t.Fatalf("wrong delete token: got %d, want 403", r.Code)
	}
	if r := do(http.MethodDelete, "/f/"+name, nil, ""); r.Code != http.StatusForbidden {
		t.Fatalf("missing delete token: got %d, want 403", r.Code)
	}
	if r := do(http.MethodDelete, "/f/"+name, map[string]string{"X-Delete-Token": tok}, ""); r.Code != http.StatusOK {
		t.Fatalf("delete: got %d, want 200", r.Code)
	}
	if r := do(http.MethodGet, "/f/"+name, nil, ""); r.Code != http.StatusNotFound {
		t.Fatalf("after delete: got %d, want 404", r.Code)
	}
	if _, err := os.Stat(metaFile(name)); !os.IsNotExist(err) {
		t.Fatal("metadata left behind after delete")
	}
}

func TestExpires(t *testing.T) {
	setAuth(t, "")
	if rec := doUpload(t, upload{name: "e.txt", data: []byte("x"), fields: map[string]string{"expires": "soon"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad expires: got %d, want 400", rec.Code)
	}

	rec := doUpload(t, upload{name: "e.txt", data: []byte("x"), fields: map[string]string{"expires": "1h"}})
	name := storedName(t, rec)
	exp, err := time.Parse(time.RFC3339, rec.Header().Get("X-Expires"))
	if err != nil || exp.Sub(time.Now()) > time.Hour+time.Minute {
		t.Fatalf("X-Expires = %q, want about 1h from now", rec.Header().Get("X-Expires"))
	}
	if r := do(http.MethodGet, "/f/"+name, nil, ""); r.Code != http.StatusOK {
		t.Fatalf("before expiry: got %d", r.Code)
	}

	// Move the expiry into the past: the file is gone on next access.
	m := loadMeta(name)
	m.Expires = time.Now().Add(-time.Minute).Unix()
	saveMeta(name, m)
	if r := do(http.MethodGet, "/f/"+name, nil, ""); r.Code != http.StatusNotFound {
		t.Fatalf("after expiry: got %d, want 404", r.Code)
	}
	if _, err := os.Stat(storePath + name); !os.IsNotExist(err) {
		t.Fatal("expired file not removed")
	}
}

func TestPurgeHonorsExpires(t *testing.T) {
	setAuth(t, "")
	name := storedName(t, doUpload(t, upload{name: "p.txt", data: []byte("x"), fields: map[string]string{"expires": "10m"}}))
	m := loadMeta(name)
	m.Expires = time.Now().Add(-time.Second).Unix()
	saveMeta(name, m)
	purgeDecay()
	if _, err := os.Stat(storePath + name); !os.IsNotExist(err) {
		t.Fatal("purgeDecay kept a file past its uploader expiry")
	}
}

func TestBurnAfterReading(t *testing.T) {
	setAuth(t, "")
	name := storedName(t, doUpload(t, upload{name: "b.txt", data: []byte("once"), fields: map[string]string{"burn": "1"}}))

	if r := do(http.MethodHead, "/f/"+name, nil, ""); r.Code != http.StatusOK {
		t.Fatalf("HEAD: got %d", r.Code)
	}
	r := do(http.MethodGet, "/f/"+name, map[string]string{"Range": "bytes=0-0"}, "")
	if r.Code != http.StatusOK || r.Body.String() != "once" {
		t.Fatalf("first GET: got %d %q, want full body", r.Code, r.Body.String())
	}
	if r := do(http.MethodGet, "/f/"+name, nil, ""); r.Code != http.StatusNotFound {
		t.Fatalf("second GET: got %d, want 404", r.Code)
	}
	if entries, _ := os.ReadDir(burnPath); len(entries) != 0 {
		t.Fatalf("burn dir not cleaned: %v", entries)
	}
}

func TestImageChecks(t *testing.T) {
	setAuth(t, "")
	storedName(t, doUpload(t, upload{name: "ok.png", data: pngBytes(4, 4)}))

	// Sniffs as JPEG but does not decode: rejected, not stored raw.
	bad := append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, []byte("not really a jpeg")...)
	if rec := doUpload(t, upload{name: "bad.jpg", data: bad}); rec.Code != http.StatusBadRequest {
		t.Fatalf("undecodable jpeg: got %d, want 400", rec.Code)
	}

	// GIF frame cap.
	old := maxGIFTotalPixels
	maxGIFTotalPixels = 2500
	t.Cleanup(func() { maxGIFTotalPixels = old })
	pal := color.Palette{color.Black, color.White}
	g := &gif.GIF{}
	for i := 0; i < 3; i++ {
		g.Image = append(g.Image, image.NewPaletted(image.Rect(0, 0, 40, 40), pal))
		g.Delay = append(g.Delay, 0)
	}
	var b bytes.Buffer
	gif.EncodeAll(&b, g)
	if n, err := gifTotalPixels(bytes.NewReader(b.Bytes())); err != nil || n < 2500 {
		t.Fatalf("gifTotalPixels = %d, %v", n, err)
	}
	if rec := doUpload(t, upload{name: "anim.gif", data: b.Bytes()}); rec.Code != http.StatusBadRequest {
		t.Fatalf("GIF over frame cap: got %d, want 400", rec.Code)
	}
	maxGIFTotalPixels = 1 << 30
	storedName(t, doUpload(t, upload{name: "anim.gif", data: b.Bytes()}))
}

func stage(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(storePath, stagePrefix+"*")
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(content)
	f.Close()
	t.Cleanup(func() { os.Remove(f.Name()) })
	return f.Name()
}

func TestPublishUniqueNeverOverwrites(t *testing.T) {
	ids := []string{"same", "same", "diff"}
	old := newID
	newID = func(int) string { id := ids[0]; ids = ids[1:]; return id }
	t.Cleanup(func() { newID = old })

	n1, err := publishUnique(stage(t, "first"), 4, "txt", fileMeta{Burn: true})
	if err != nil {
		t.Fatal(err)
	}
	n2, err := publishUnique(stage(t, "second"), 4, "txt", fileMeta{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeStored(n1); removeStored(n2) })
	if n1 != "same.txt" || n2 != "diff.txt" {
		t.Fatalf("got %s, %s; want same.txt, diff.txt", n1, n2)
	}
	if b, _ := os.ReadFile(storePath + n1); string(b) != "first" {
		t.Fatal("existing file was overwritten")
	}
	if !loadMeta(n1).Burn || loadMeta(n2).Burn {
		t.Fatal("metadata was not published with its file")
	}
}

// Staged uploads are never listed or served, and the cleaner removes old ones.
func TestStagedUploadsHidden(t *testing.T) {
	p := stage(t, "partial")
	name := filepath.Base(p)
	for _, f := range readStoreFiles() {
		if f.name == name {
			t.Fatal("staged upload listed as a stored file")
		}
	}
	if rec := do(http.MethodGet, "/f/"+name, nil, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("staged upload served: got %d", rec.Code)
	}
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(p, old, old)
	sweepMeta()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("stale staged upload not swept")
	}
}

func TestSymlinkNotServed(t *testing.T) {
	target := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(target, []byte("secret"), 0644)
	if err := os.Symlink(target, storePath+"link.txt"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(storePath + "link.txt") })
	if rec := do(http.MethodGet, "/f/link.txt", nil, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("symlink served: got %d", rec.Code)
	}
}

// A request that loses a burn race gets a plain 404, not an attachment.
func TestLostBurnRaceIsPlain404(t *testing.T) {
	name := storedName(t, doUpload(t, upload{name: "race.txt", data: []byte("once"), fields: map[string]string{"burn": "1"}}))
	if rec := do(http.MethodGet, "/f/"+name, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("first GET: got %d", rec.Code)
	}
	rec := do(http.MethodGet, "/f/"+name, nil, "")
	if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Disposition") != "" {
		t.Fatalf("second GET: got %d with Content-Disposition %q", rec.Code, rec.Header().Get("Content-Disposition"))
	}
}

func TestGIFFrameCap(t *testing.T) {
	old := maxGIFFrames
	maxGIFFrames = 2
	t.Cleanup(func() { maxGIFFrames = old })
	g := &gif.GIF{}
	for i := 0; i < 3; i++ {
		g.Image = append(g.Image, image.NewPaletted(image.Rect(0, 0, 1, 1), color.Palette{color.Black, color.White}))
		g.Delay = append(g.Delay, 0)
	}
	var b bytes.Buffer
	if err := gif.EncodeAll(&b, g); err != nil {
		t.Fatal(err)
	}
	rec := doUpload(t, upload{name: "many.gif", data: b.Bytes()})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "frames") {
		t.Fatalf("GIF over frame cap: got %d %q, want 400", rec.Code, rec.Body.String())
	}
}

func TestImgSemWaitCanceled(t *testing.T) {
	for i := 0; i < cap(imgSem); i++ {
		imgSem <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < cap(imgSem); i++ {
			<-imgSem
		}
	})
	var b bytes.Buffer
	png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 1, 1)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := writeUploaded(ctx, bytes.NewReader(b.Bytes()), io.Discard, "png"); err != context.Canceled {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestParseErrStatus(t *testing.T) {
	full := fmt.Errorf("multipart: %w", &os.PathError{Op: "write", Path: "/tmp/multipart-1", Err: syscall.ENOSPC})
	for _, c := range []struct {
		err  error
		want int
	}{
		{&http.MaxBytesError{Limit: 1}, http.StatusRequestEntityTooLarge},
		{full, http.StatusServiceUnavailable},
		{errors.New("bad boundary"), http.StatusBadRequest},
	} {
		if got, _ := parseErrStatus(c.err); got != c.want {
			t.Errorf("%v: got %d, want %d", c.err, got, c.want)
		}
	}
}

func TestRandID(t *testing.T) {
	for _, n := range []int{minIDLen, 12, maxIDLen} {
		id := randID(n)
		if len(id) != n || strings.Trim(id, idAlphabet) != "" {
			t.Fatalf("randID(%d) = %q", n, id)
		}
	}
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.7:51234"
	if got := clientIP(r); got != "192.0.2.7" {
		t.Fatalf("clientIP = %q, want port stripped", got)
	}
	r.Header.Set("X-Real-IP", "198.51.100.1")
	if got := clientIP(r); got != "198.51.100.1" {
		t.Fatalf("clientIP = %q, want X-Real-IP", got)
	}
}

// resetUploadRate forgets ip's upload counter now and after the test, so
// rate-limit tests also pass with -count > 1.
func resetUploadRate(t *testing.T, ip string) {
	t.Helper()
	reset := func() {
		uploadRateMu.Lock()
		delete(uploadRates, ip)
		uploadRateMu.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestRateLimitAnonymousOnly(t *testing.T) {
	old := cfgUploadRate
	cfgUploadRate = 2
	t.Cleanup(func() { cfgUploadRate = old })
	resetUploadRate(t, "203.0.113.9")
	ip := map[string]string{"X-Real-IP": "203.0.113.9"}

	setAuth(t, "")
	for i := 0; i < 2; i++ {
		storedName(t, doUpload(t, upload{name: "r.txt", data: []byte("x"), headers: ip}))
	}
	if rec := doUpload(t, upload{name: "r.txt", data: []byte("x"), headers: ip}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("anonymous over limit: got %d, want 429", rec.Code)
	}

	cfgUploadToken, cfgRequireAuth = "tok", true
	authed := map[string]string{"X-Real-IP": "203.0.113.9", "Authorization": "Bearer tok"}
	storedName(t, doUpload(t, upload{name: "r.txt", data: []byte("x"), headers: authed}))
}

func TestParseExpiry(t *testing.T) {
	good := map[string]time.Duration{"10m": 10 * time.Minute, "1h": time.Hour, "7d": 7 * 24 * time.Hour, "1H30M": 90 * time.Minute}
	for in, want := range good {
		if d, err := parseExpiry(in); err != nil || d != want {
			t.Errorf("parseExpiry(%q) = %v, %v; want %v", in, d, err, want)
		}
	}
	for _, in := range []string{"", "1s", "-1h", "abc", "0d", "99999d"} {
		if _, err := parseExpiry(in); err == nil {
			t.Errorf("parseExpiry(%q) succeeded, want error", in)
		}
	}
}

func TestHealthz(t *testing.T) {
	if r := do(http.MethodGet, "/healthz", nil, ""); r.Code != http.StatusOK {
		t.Fatalf("healthz: got %d", r.Code)
	}
}

func TestSaveJSONPermissions(t *testing.T) {
	p := filepath.Join(filepath.Dir(filepath.Clean(storePath)), "perm.json")
	if err := saveJSON(p, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
}

// ── Inline media viewing ──────────────────────────────────────────────────────

// Realistic leading bytes for media containers.
var (
	mp4Magic = append([]byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm', 0, 0, 2, 0,
		'i', 's', 'o', 'm', 'i', 's', 'o', '2', 0, 0, 0, 8, 'f', 'r', 'e', 'e'}, bytes.Repeat([]byte{0x42}, 2048)...)
	webmMagic = append([]byte{0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01, 0x42, 0xF7, 0x81, 0x01,
		0x42, 0xF2, 0x81, 0x04, 0x42, 0xF3, 0x81, 0x08, 0x42, 0x82, 0x84, 'w', 'e', 'b', 'm'}, bytes.Repeat([]byte{0}, 512)...)
	mp3Magic = append([]byte{'I', 'D', '3', 0x04, 0, 0, 0, 0, 0, 0}, append([]byte{0xFF, 0xFB, 0x90, 0x64}, bytes.Repeat([]byte{0}, 512)...)...)
)

const inlineCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'"

// mediaUpload uploads without tripping the anonymous rate limit shared by all tests.
func mediaUpload(t *testing.T, u upload) *httptest.ResponseRecorder {
	t.Helper()
	old := cfgUploadRate
	cfgUploadRate = 0
	t.Cleanup(func() { cfgUploadRate = old })
	return doUpload(t, u)
}

func wantInline(t *testing.T, r *httptest.ResponseRecorder, name, ctype string) {
	t.Helper()
	if r.Code != http.StatusOK && r.Code != http.StatusPartialContent {
		t.Fatalf("%s: got %d", name, r.Code)
	}
	if got := r.Header().Get("Content-Type"); got != ctype {
		t.Errorf("%s: Content-Type = %q, want %q", name, got, ctype)
	}
	if got := r.Header().Get("Content-Disposition"); got != `inline; filename="`+name+`"` {
		t.Errorf("%s: Content-Disposition = %q, want inline with filename", name, got)
	}
	wantCSP := inlineCSP
	switch {
	case strings.HasPrefix(ctype, "image/"):
		wantCSP += "; img-src 'self'; sandbox"
	case strings.HasPrefix(ctype, "video/"), strings.HasPrefix(ctype, "audio/"):
		wantCSP += "; media-src 'self'; sandbox allow-same-origin"
	default:
		wantCSP += "; sandbox"
	}
	if got := r.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("%s: CSP = %q, want %q", name, got, wantCSP)
	}
	if r.Header().Get("X-Content-Type-Options") != "nosniff" || r.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("%s: missing nosniff or X-Frame-Options DENY", name)
	}
}

func wantAttachment(t *testing.T, r *httptest.ResponseRecorder, name string) {
	t.Helper()
	if got := r.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("%s: Content-Type = %q, want application/octet-stream", name, got)
	}
	if got := r.Header().Get("Content-Disposition"); got != `attachment; filename="`+name+`"` {
		t.Errorf("%s: Content-Disposition = %q, want attachment", name, got)
	}
	const wantCSP = "default-src 'none'; frame-ancestors 'none'; sandbox"
	if got := r.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("%s: CSP = %q, want %q", name, got, wantCSP)
	}
	if r.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%s: missing nosniff", name)
	}
}

func TestMediaUploadsAccepted(t *testing.T) {
	setAuth(t, "")
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"clip.mp4", mp4Magic}, {"clip.m4v", mp4Magic}, {"clip.mov", mp4Magic}, {"song.m4a", mp4Magic},
		{"clip.webm", webmMagic}, {"song.mp3", mp3Magic},
		{"untagged.mp3", mp3Magic[10:]},
	} {
		storedName(t, mediaUpload(t, upload{name: c.name, data: c.data}))
	}
	for _, atom := range []string{"moov", "mdat", "wide", "free", "skip"} {
		legacy := []byte("\x00\x00\x00\x08" + atom)
		storedName(t, mediaUpload(t, upload{name: "legacy.mov", data: legacy}))
		if rec := mediaUpload(t, upload{name: "legacy.mp4", data: legacy}); rec.Code != http.StatusBadRequest {
			t.Errorf("legacy atom %s as MP4: got %d, want 400", atom, rec.Code)
		}
	}
	for _, ext := range []string{"mp4", "heic", "flac"} {
		rec := mediaUpload(t, upload{name: "fake." + ext, data: []byte("<html><p>Plain HTML fixture</p></html>")})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("HTML as .%s: got %d, want 400", ext, rec.Code)
		}
	}
	// MIME validation still applies to the new types.
	if rec := mediaUpload(t, upload{name: "fake.webm", data: []byte("plain text, not a video")}); rec.Code != http.StatusBadRequest {
		t.Fatalf("text as .webm: got %d, want 400", rec.Code)
	}
	if rec := mediaUpload(t, upload{name: "fake.mp3", data: []byte("plain text, not audio")}); rec.Code != http.StatusBadRequest {
		t.Fatalf("text as .mp3: got %d, want 400", rec.Code)
	}
}

func TestAdditionalTypesServedInline(t *testing.T) {
	setAuth(t, "")
	for _, tc := range []struct {
		ext, contentType, header string
	}{
		{"ogg", "audio/ogg", "OggS\x00\x02"},
		{"opus", "audio/ogg", "OggS\x00\x02"},
		{"wav", "audio/wav", "RIFF\x24\x00\x00\x00WAVEfmt "},
		{"flac", "audio/flac", "fLaC\x80\x00\x00\x22"},
		{"webp", "image/webp", "RIFF\x0c\x00\x00\x00WEBPVP8 "},
		{"avif", "image/avif", "\x00\x00\x00\x18ftypavif\x00\x00\x00\x00avifmif1"},
	} {
		t.Run(tc.ext, func(t *testing.T) {
			name := storedName(t, mediaUpload(t, upload{name: "sample." + tc.ext, data: []byte(tc.header)}))
			response := do(http.MethodGet, "/f/"+name, nil, "")
			wantInline(t, response, name, tc.contentType)
			if response.Body.String() != tc.header {
				t.Error("stored bytes changed")
			}
			if tc.ext == "webp" || tc.ext == "avif" {
				rows, _, _ := listFiles()
				for _, row := range rows {
					if row.Name == name && row.IsImage {
						t.Errorf("%s is shown as an admin thumbnail", name)
					}
				}
			}
		})
	}
}

func TestFileServingNeverEnablesScripts(t *testing.T) {
	for ext, contentType := range inlineTypes {
		for _, unsafe := range []string{"html", "svg", "xml", "javascript"} {
			if strings.Contains(strings.ToLower(contentType), unsafe) {
				t.Errorf(".%s has active inline type %q", ext, contentType)
			}
		}
	}
	for _, ext := range append(getAllowedExts(), "other") {
		name := "header-check." + ext
		if err := os.WriteFile(storePath+name, []byte("<html>Stored test fixture</html>"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(storePath + name) })
		response := do(http.MethodGet, "/f/"+name, nil, "")
		if contentType, ok := inlineTypes[ext]; ok {
			wantInline(t, response, name, contentType)
		} else {
			wantAttachment(t, response, name)
		}
		if csp := response.Header().Get("Content-Security-Policy"); strings.Contains(strings.ToLower(csp), "allow-scripts") {
			t.Errorf(".%s enables scripts with CSP %q", ext, csp)
		}
	}
}

func TestVideoServedInline(t *testing.T) {
	setAuth(t, "")
	name := storedName(t, mediaUpload(t, upload{name: "v.mp4", data: mp4Magic}))
	wantInline(t, do(http.MethodGet, "/f/"+name, nil, ""), name, "video/mp4")
	wantInline(t, do(http.MethodHead, "/f/"+name, nil, ""), name, "video/mp4")

	// Seeking: range requests return 206 with the requested slice.
	r := do(http.MethodGet, "/f/"+name, map[string]string{"Range": "bytes=4-7"}, "")
	if r.Code != http.StatusPartialContent || r.Body.String() != "ftyp" {
		t.Fatalf("range: got %d %q, want 206 \"ftyp\"", r.Code, r.Body.String())
	}
	if got := r.Header().Get("Content-Range"); got != "bytes 4-7/"+strconv.Itoa(len(mp4Magic)) {
		t.Errorf("Content-Range = %q", got)
	}
	wantInline(t, r, name, "video/mp4")

	for ext, ctype := range map[string]string{"webm": "video/webm", "mp3": "audio/mpeg", "mov": "video/quicktime", "m4a": "audio/mp4"} {
		data := mp4Magic
		switch ext {
		case "webm":
			data = webmMagic
		case "mp3":
			data = mp3Magic
		}
		n := storedName(t, mediaUpload(t, upload{name: "m." + ext, data: data}))
		wantInline(t, do(http.MethodGet, "/f/"+n, nil, ""), n, ctype)
	}
}

func TestTextServedAsPlain(t *testing.T) {
	setAuth(t, "")
	html := []byte("<!DOCTYPE html><html><body><script>alert(1)</script></body></html>")
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"a.txt", html}, {"a.md", append([]byte("# hi\n"), html...)},
		{"a.json", []byte(`{"x":"<script>alert(1)</script>"}`)}, {"a.csv", []byte("a,b\n1,<script>\n")},
		{"a.log", []byte("line one\n")},
	} {
		n := storedName(t, mediaUpload(t, upload{name: c.name, data: c.data}))
		r := do(http.MethodGet, "/f/"+n, nil, "")
		wantInline(t, r, n, "text/plain; charset=utf-8")
		if !bytes.Equal(r.Body.Bytes(), c.data) {
			t.Errorf("%s: body altered", c.name)
		}
	}
}

func TestPNGStillInline(t *testing.T) {
	setAuth(t, "")
	n := storedName(t, mediaUpload(t, upload{name: "i.png", data: pngBytes(4, 4)}))
	wantInline(t, do(http.MethodGet, "/f/"+n, nil, ""), n, "image/png")
}

func TestPDFStillAttachment(t *testing.T) {
	setAuth(t, "")
	n := storedName(t, mediaUpload(t, upload{name: "d.pdf", data: []byte("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<<>>\nendobj\n")}))
	wantAttachment(t, do(http.MethodGet, "/f/"+n, nil, ""), n)
}

func TestBurnVideoIsAttachment(t *testing.T) {
	setAuth(t, "")
	for header, value := range map[string]string{
		"If-Match":            `"absent"`,
		"If-Unmodified-Since": time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat),
		"If-None-Match":       "*",
		"If-Modified-Since":   time.Now().Add(time.Hour).UTC().Format(http.TimeFormat),
	} {
		t.Run(header, func(t *testing.T) {
			n := storedName(t, mediaUpload(t, upload{name: "b.mp4", data: mp4Magic, fields: map[string]string{"burn": "1"}}))
			h := do(http.MethodHead, "/f/"+n, nil, "")
			wantAttachment(t, h, n)
			if got := h.Header().Get("Accept-Ranges"); got != "none" {
				t.Errorf("HEAD Accept-Ranges = %q, want none", got)
			}
			r := do(http.MethodGet, "/f/"+n, map[string]string{"Range": "bytes=0-99", header: value}, "")
			if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), mp4Magic) {
				t.Fatalf("first GET: got %d (%d bytes), want 200 full body", r.Code, r.Body.Len())
			}
			wantAttachment(t, r, n)
			if got := r.Header().Get("Accept-Ranges"); got != "none" {
				t.Errorf("GET Accept-Ranges = %q, want none", got)
			}
			if r := do(http.MethodGet, "/f/"+n, nil, ""); r.Code != http.StatusNotFound {
				t.Fatalf("second GET: got %d, want 404", r.Code)
			}
		})
	}
}

// ── Hardening ─────────────────────────────────────────────────────────────────

func adminLogin(ip, pw string) int {
	form := url.Values{"password": {pw}}
	req := httptest.NewRequest(http.MethodPost, "/admin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Real-IP", ip)
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	return rec.Code
}

func TestLoginRateLimitParallel(t *testing.T) {
	const ip = "203.0.113.50"
	t.Cleanup(func() { clearLoginFail(loginKey{"admin", ip}) })
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if adminLogin(ip, "wrong") != http.StatusTooManyRequests {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := allowed.Load(); n > maxLoginAttempts {
		t.Fatalf("%d parallel attempts got through, want at most %d", n, maxLoginAttempts)
	}
	if code := adminLogin(ip, "adminpw"); code != http.StatusTooManyRequests {
		t.Fatalf("correct password after lockout: got %d, want 429", code)
	}
}

func TestUploadTokenRateLimited(t *testing.T) {
	setAuth(t, "secret")
	const ip = "203.0.113.51"
	t.Cleanup(func() { clearLoginFail(loginKey{"upload", ip}) })
	bad := upload{name: "a.txt", data: []byte("x"), headers: map[string]string{"X-Real-IP": ip, "Authorization": "Bearer wrong"}}
	for i := 0; i < maxLoginAttempts; i++ {
		if rec := doUpload(t, bad); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i, rec.Code)
		}
	}
	good := bad
	good.headers = map[string]string{"X-Real-IP": ip, "Authorization": "Bearer secret"}
	if rec := doUpload(t, good); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("correct token after lockout: got %d, want 429", rec.Code)
	}
	// A locked-out client without a header token is refused before its body
	// is parsed: a malformed multipart body must not produce a parse error.
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("garbage"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	req.Header.Set("X-Real-IP", ip)
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked-out form upload: got %d, want 429", rec.Code)
	}
}

// A valid upload token must not clear the admin password's failure count.
func TestAdminAndUploadLimitsAreSeparate(t *testing.T) {
	setAuth(t, "secret")
	const ip = "203.0.113.54"
	t.Cleanup(func() {
		clearLoginFail(loginKey{"admin", ip})
		clearLoginFail(loginKey{"upload", ip})
	})
	for i := 0; i < maxLoginAttempts; i++ {
		if code := adminLogin(ip, "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i, code)
		}
	}
	good := upload{name: "a.txt", data: []byte("x"), headers: map[string]string{"X-Real-IP": ip, "Authorization": "Bearer secret"}}
	if rec := doUpload(t, good); rec.Code != http.StatusOK {
		t.Fatalf("upload with valid token while admin locked: got %d, want 200", rec.Code)
	}
	if code := adminLogin(ip, "adminpw"); code != http.StatusTooManyRequests {
		t.Fatalf("admin login after valid upload: got %d, want 429", code)
	}
}

func TestUploadTokenSuccessClearsFailures(t *testing.T) {
	setAuth(t, "secret")
	const ip = "203.0.113.52"
	t.Cleanup(func() { clearLoginFail(loginKey{"upload", ip}) })
	for i := 0; i < 3*maxLoginAttempts; i++ {
		tok := "wrong"
		if i%2 == 1 {
			tok = "secret"
		}
		u := upload{name: "a.txt", data: []byte("x"), fields: map[string]string{"token": tok}, headers: map[string]string{"X-Real-IP": ip}}
		if rec := doUpload(t, u); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d locked out although every other upload succeeded", i)
		}
	}
}

func TestAnonymousRateLimitBeforeParse(t *testing.T) {
	setAuth(t, "")
	old := cfgUploadRate
	cfgUploadRate = 1
	t.Cleanup(func() { cfgUploadRate = old })
	const ip = "203.0.113.53"
	resetUploadRate(t, ip)
	storedName(t, doUpload(t, upload{name: "r.txt", data: []byte("x"), headers: map[string]string{"X-Real-IP": ip}}))
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("garbage"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	req.Header.Set("X-Real-IP", ip)
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit upload: got %d, want 429 before the body is parsed", rec.Code)
	}
}

func TestTailLogShowsNewestLines(t *testing.T) {
	old := logPath
	logPath = filepath.Join(t.TempDir(), "uploads.log")
	t.Cleanup(func() { logPath = old })
	if got := tailLog(5); got != "(no log yet)" {
		t.Fatalf("missing log: got %q", got)
	}
	var b strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, "old-%d\n", i)
	}
	// A line longer than bufio.Scanner's 64 KiB limit used to stop the read
	// here, so the panel showed stale entries instead of the newest ones.
	b.WriteString(strings.Repeat("x", 100<<10) + "\n")
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&b, "new-%d\n", i)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(tailLog(200), "\n")
	if len(lines) != 200 || lines[0] != "new-100" || lines[199] != "new-299" {
		t.Fatalf("got %d lines, first %q, last %q", len(lines), lines[0], lines[len(lines)-1])
	}
}

func TestSanitizeLogFieldTruncates(t *testing.T) {
	got := sanitizeLogField(strings.Repeat("é", 300) + "\tx")
	if len(got) > maxLogFieldLen || !utf8.ValidString(got) {
		t.Fatalf("len %d, valid %v", len(got), utf8.ValidString(got))
	}
	if sanitizeLogField("a\tb\nc") != "a b c" {
		t.Fatal("control characters not replaced")
	}
}

func TestCleanOnce(t *testing.T) {
	setAuth(t, "")
	fakeDisk(t, 1<<40, 0) // no disk pressure, whatever the host's disk holds
	name := storedName(t, mediaUpload(t, upload{name: "c.txt", data: []byte("x"), fields: map[string]string{"expires": "10m"}}))
	m := loadMeta(name)
	m.Expires = time.Now().Add(-time.Second).Unix()
	saveMeta(name, m)
	orphan := metaFile("gone.txt")
	if err := os.WriteFile(orphan, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	// Past the grace period that spares uploads still being published.
	past := time.Now().Add(-10 * time.Minute)
	os.Chtimes(orphan, past, past)
	cleanOnce()
	if _, err := os.Stat(storePath + name); !os.IsNotExist(err) {
		t.Fatal("cleanOnce kept an expired file")
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("cleanOnce kept orphan metadata")
	}
}

// fakeDisk makes diskStat report a volume of total bytes holding other plus
// the files currently in storePath.
func fakeDisk(t *testing.T, total, other uint64) {
	t.Helper()
	old := diskStat
	diskStat = func() (uint64, uint64, error) {
		used := other
		for _, f := range readStoreFiles() {
			used += uint64(f.size)
		}
		return total, used, nil
	}
	t.Cleanup(func() { diskStat = old })
}

func clearStore(t *testing.T) {
	t.Helper()
	for _, f := range readStoreFiles() {
		removeStored(f.name)
	}
}

func TestEvictOldest(t *testing.T) {
	setAuth(t, "")
	stage := func() []string {
		clearStore(t)
		var names []string
		for i := 0; i < 4; i++ {
			names = append(names, storedName(t, mediaUpload(t, upload{name: "e.txt", data: bytes.Repeat([]byte("x"), 100)})))
			// Distinct mtimes so the eviction order is defined.
			ts := time.Now().Add(time.Duration(i-10) * time.Hour)
			os.Chtimes(storePath+names[i], ts, ts)
		}
		return names
	}
	wantGone := func(names []string, n int) {
		t.Helper()
		for i, name := range names {
			_, err := os.Stat(storePath + name)
			if gone := os.IsNotExist(err); gone != (i < n) {
				t.Fatalf("file %d (oldest first): gone = %v, want %v", i, gone, i < n)
			}
		}
	}
	t.Cleanup(func() { clearStore(t) })

	// Uploads cause the pressure: 550 other + 400 uploads = 95%. Evict the
	// oldest until under 80%, which takes two files.
	names := stage()
	fakeDisk(t, 1000, 550)
	if n := evictOldest(); n != 2 {
		t.Fatalf("evicted %d files, want 2", n)
	}
	wantGone(names, 2)

	// Other data alone is 3350 of 4000 (84%), so 80% is out of reach: evict
	// only until under 90% (3600), which takes two files.
	names = stage()
	fakeDisk(t, 4000, 3350)
	if n := evictOldest(); n != 2 {
		t.Fatalf("evicted %d files, want 2", n)
	}
	wantGone(names, 2)

	// Other data alone is 95%: deleting every upload cannot help, so keep them.
	names = stage()
	fakeDisk(t, 4000, 3800)
	if n := evictOldest(); n != 0 {
		t.Fatalf("evicted %d files when uploads were not the cause", n)
	}
	wantGone(names, 0)
}

func TestSecretPagesNotCached(t *testing.T) {
	setAuth(t, "master")
	sess := loginUpload(t, "master")
	recs := map[string]*httptest.ResponseRecorder{
		"index":  do(http.MethodGet, "/", nil, sess),
		"sharex": do(http.MethodGet, "/?sharex", nil, sess),
		"hupl":   do(http.MethodGet, "/?hupl", nil, sess),
		"admin":  do(http.MethodGet, "/admin", nil, ""),
		"upload": doUpload(t, upload{name: "n.txt", data: []byte("x"), cookie: sess}),
	}
	for name, rec := range recs {
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: got %d", name, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, cc)
		}
	}
}
