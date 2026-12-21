package rules

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
)

// archive builds a .tar.gz the way the forges do: a pax header at the top, then repo-sha/<path>.
func archive(t *testing.T, files map[string]string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	write := func(name string, body []byte, typ byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: typ}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	write("pax_global_header", []byte("52 comment=abc\n"), tar.TypeReg)
	write("repo-abc123/", nil, tar.TypeDir)
	for name, body := range files {
		write("repo-abc123/"+name, []byte(body), tar.TypeReg)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func kinds(hits []Hit) map[string][]string {
	m := map[string][]string{}
	for _, h := range hits {
		m[h.Kind] = append(m[h.Kind], h.Detail)
	}
	return m
}

func TestScan(t *testing.T) {
	mz := "MZ" + strings.Repeat("\x00", 100)
	got, err := Scan(archive(t, map[string]string{
		"tools/setup.exe":                   "not really",                   // BIN by name
		"bin/payload.dat":                   mz,                             // PE by content
		"tiny.dat":                          "MZ",                           // too small to be PE
		"gradle/wrapper/gradle-wrapper.jar": "zip",                          // known, skipped
		"node_modules/x/y.exe":              "x",                            // vendored, skipped
		"run.sh":                            "curl stratum+tcp://pool:3333", // PAT
		"README.md":                         "how to block xmrig",           // docs: skipped
		"miner.py":                          "start xmrig now",              // PAT
		"blob.js":                           "aGVsbG8xmrigZm9v",             // inside base64: no hit
		".forgejo/workflows/k.yaml":         "on:\n  schedule:\n    - cron: '*/9 * * * *'\n",
		".gitlab-ci.yml":                    "test:\n  script: [go test]\n",
		"docs/hook.txt":                     "https://discord.com/api/webhooks/1/abc",
	}), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	k := kinds(got)
	want := map[string][]string{
		Bin:   {"tools/setup.exe"},
		PE:    {"bin/payload.dat"},
		Flow:  {".forgejo/workflows/k.yaml", ".gitlab-ci.yml"},
		Sched: {".forgejo/workflows/k.yaml (*/9 * * * *)"},
		Pat:   {"docs/hook.txt: discord.com/api/webhooks", "miner.py: xmrig", "run.sh: stratum+tcp://"},
	}
	for kind, w := range want {
		if strings.Join(k[kind], "|") != strings.Join(w, "|") {
			t.Errorf("%s = %q, want %q", kind, k[kind], w)
		}
	}
	if len(k) != len(want) {
		t.Errorf("unexpected kinds: %v", k)
	}
}

func TestScanCaps(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 50; i++ {
		files[strings.Repeat("a", i+1)+".exe"] = "x"
	}
	got, err := Scan(archive(t, files), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(kinds(got)[Bin]); n != DefaultLimits.MaxPerKind {
		t.Errorf("BIN hits = %d, want the cap %d", n, DefaultLimits.MaxPerKind)
	}
}

func TestScanTooBig(t *testing.T) {
	lim := DefaultLimits
	lim.MaxArchive = 4096
	_, err := Scan(archive(t, map[string]string{"big.txt": strings.Repeat("x", 100000)}), lim)
	if !errors.Is(err, ErrTooBig) {
		t.Fatalf("err = %v, want ErrTooBig", err)
	}
}

func TestScanBroken(t *testing.T) {
	if _, err := Scan(strings.NewReader("not gzip"), DefaultLimits); err == nil {
		t.Fatal("a broken archive must be an error")
	}
	buf := archive(t, map[string]string{"a.txt": strings.Repeat("y", 5000)})
	cut := bytes.NewReader(buf.Bytes()[:buf.Len()/2])
	if _, err := Scan(cut, DefaultLimits); err == nil {
		t.Fatal("a cut archive must be an error")
	}
}

func TestStripTop(t *testing.T) {
	for in, want := range map[string]string{
		"repo-1/a/b.txt":      "a/b.txt",
		"pax_global_header":   "",
		"repo-1/../../etc/x":  "x",
		"/abs/path/file":      "path/file",
		"repo-1/./c/../d.txt": "d.txt",
	} {
		if got := stripTop(in); got != want {
			t.Errorf("stripTop(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestScanNoEasyEscape: the exclusions match whole path parts, a NUL byte does not hide a script,
// and the MZ cap does not stop the other checks.
func TestScanNoEasyEscape(t *testing.T) {
	lim := DefaultLimits
	lim.MaxFiles = 1
	got, err := Scan(archive(t, map[string]string{
		"a.txt":                   "first file, uses the MZ budget",
		"myvendor/x.exe":          "x",                     // not vendor/
		"node_modules_evil/y.exe": "y",                     // not node_modules/
		"evil-gradle-wrapper.jar": "z",                     // not gradle/wrapper/
		"run.sh":                  "\x00\x00xmrig -o pool", // NUL in a script
		"zz/late.ps1":             "Invoke-Expression $x",
	}), lim)
	if err != nil {
		t.Fatal(err)
	}
	k := kinds(got)
	if len(k[Bin]) != 3 {
		t.Errorf("BIN = %q, want the three look-alikes", k[Bin])
	}
	if len(k[Pat]) != 2 {
		t.Errorf("PAT = %q, want run.sh and zz/late.ps1", k[Pat])
	}
}
