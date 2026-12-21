// Package rules looks at the files of one repository, read from a .tar.gz of its default branch,
// and says what deserves a look: Windows executables, files with executable or installer
// extensions, text that matches a stealer, miner or exfiltration pattern, CI workflows and the
// schedules (cron) in them.
//
// The archive comes from someone else's repository, so it is hostile input: nothing is written to
// disk, every size is capped, and a broken archive ends the scan of that repository with an
// error, never a panic.
package rules

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Kinds of hit.
const (
	PE    = "PE"    // a Windows executable (starts with MZ)
	Bin   = "BIN"   // a file with an executable, installer or macro extension
	Pat   = "PAT"   // text that matches a suspicious pattern
	Flow  = "WF"    // a CI workflow file
	Sched = "SCHED" // a schedule (cron) in a CI workflow
)

// Hit is one thing found in a repository. Detail is what is shown: a path, or a path and the
// text that matched.
type Hit struct {
	Kind   string
	Detail string
}

// Limits bound the work spent on one repository.
type Limits struct {
	MaxArchive int64 // bytes read from the decompressed archive in total
	MaxFile    int64 // bytes of one file read for the patterns
	MaxFiles   int   // files whose first bytes are read for the MZ check (the other checks see every file)
	MaxPerKind int   // hits kept per kind
}

// DefaultLimits are the ones the old scripts used, with a ceiling on the archive.
var DefaultLimits = Limits{MaxArchive: 1 << 30, MaxFile: 2 << 20, MaxFiles: 3000, MaxPerKind: 20}

// Patterns are matched case-insensitively against text files. The xmrig one needs a border that
// is not a base64 letter, so it does not fire inside an encoded blob.
var Patterns = []string{
	`discord(app)?\.com/api/webhooks`,
	`api\.telegram\.org/bot[0-9]+:`,
	`stratum\+(tcp|ssl)://`,
	`(^|[^a-z0-9+])xmrig([^a-z0-9+=]|$)`,
	`nicehash`,
	`cryptonight`,
	`Invoke-Expression`,
	`IEX *\(`,
	`FromBase64String`,
	`-EncodedCommand`,
	`Add-MpPreference`,
	`DisableRealtimeMonitoring`,
	`Local State.{0,40}encrypted_key`,
	`token ?grabber`,
	`keylogger`,
	`stealer`,
	`certutil.{0,20}-decode`,
	`mshta `,
	`regsvr32 /s`,
	`vssadmin delete`,
	`bitsadmin /transfer`,
	`cobalt ?strike`,
	`meterpreter`,
	`msfvenom`,
	`pastebin\.com/raw`,
}

var (
	patRE   = regexp.MustCompile(`(?im)` + strings.Join(Patterns, "|"))
	binRE   = regexp.MustCompile(`(?i)\.(exe|dll|scr|msi|vbs|vbe|hta|lnk|jar|apk|iso|img|xll|docm|xlsm|pif)$`)
	skipBin = regexp.MustCompile(`(?i)((^|/)gradle/wrapper/gradle-wrapper\.jar$|(^|/)(node_modules|vendor)/)`)
	vendRE  = regexp.MustCompile(`(?i)(^|/)node_modules/`)
	// scriptRE: a file with one of these extensions is read for the patterns even when it has a
	// NUL byte, so a NUL cannot hide a script from them.
	scriptRE = regexp.MustCompile(`(?i)\.(sh|bash|zsh|ps1|psm1|bat|cmd|vbs|js|mjs|ts|py|rb|pl|php|lua|yml|yaml|json|txt|cfg|conf|ini)$`)
	flowRE   = regexp.MustCompile(`^(\.gitlab-ci\.yml|\.(gitea|forgejo|github)/workflows/[^/]+\.ya?ml)$`)
	cronRE   = regexp.MustCompile(`(?m)^\s*-?\s*cron:\s*["']?([^"'\n#]+?)["']?\s*(#.*)?$`)
)

// skipText: files the patterns are not run on (docs and minified bundles name these words
// without being them).
func skipText(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".min.js") || vendRE.MatchString(p)
}

// ErrTooBig is returned when the archive is larger than MaxArchive; the hits found up to then
// are returned with it.
var ErrTooBig = errors.New("archive larger than the limit")

// Scan reads a .tar.gz of a repository and returns its hits, sorted by kind and detail.
func Scan(r io.Reader, lim Limits) ([]Hit, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	defer zr.Close()
	counted := &countingReader{r: zr, left: lim.MaxArchive}
	tr := tar.NewReader(counted)
	s := scanner{lim: lim, seen: map[string]bool{}, per: map[string]int{}}
	files := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if counted.over {
				return s.sorted(), ErrTooBig
			}
			return s.sorted(), fmt.Errorf("archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := stripTop(h.Name)
		if name == "" {
			continue
		}
		files++
		if err := s.file(name, h.Size, tr, files <= lim.MaxFiles); err != nil {
			if counted.over {
				return s.sorted(), ErrTooBig
			}
			return s.sorted(), fmt.Errorf("archive: %w", err)
		}
	}
	return s.sorted(), nil
}

type scanner struct {
	lim  Limits
	hits []Hit
	seen map[string]bool
	per  map[string]int
}

func (s *scanner) add(kind, detail string) {
	k := kind + "\x00" + detail
	if s.seen[k] || s.per[kind] >= s.lim.MaxPerKind {
		return
	}
	s.seen[k] = true
	s.per[kind]++
	s.hits = append(s.hits, Hit{Kind: kind, Detail: detail})
}

func (s *scanner) sorted() []Hit {
	sort.Slice(s.hits, func(i, j int) bool {
		if s.hits[i].Kind != s.hits[j].Kind {
			return s.hits[i].Kind < s.hits[j].Kind
		}
		return s.hits[i].Detail < s.hits[j].Detail
	})
	return s.hits
}

func (s *scanner) file(name string, size int64, r io.Reader, checkMZ bool) error {
	if binRE.MatchString(name) && !skipBin.MatchString(name) {
		s.add(Bin, name)
	}
	isFlow := flowRE.MatchString(name)
	if isFlow {
		s.add(Flow, name)
	}
	n := size
	if n > s.lim.MaxFile {
		n = s.lim.MaxFile
	}
	buf, err := io.ReadAll(io.LimitReader(r, n))
	if err != nil {
		return err
	}
	// under 64 bytes it is too small to be an executable (the old scripts' threshold)
	if checkMZ && size >= 64 && len(buf) >= 2 && buf[0] == 'M' && buf[1] == 'Z' {
		s.add(PE, name)
		return nil
	}
	if binary(buf) && !isFlow && !scriptRE.MatchString(name) {
		return nil // binary data names these words by chance; git grep -I skipped it too
	}
	if isFlow {
		for _, m := range cronRE.FindAllSubmatch(buf, -1) {
			s.add(Sched, name+" ("+strings.TrimSpace(string(m[1]))+")")
		}
	}
	if skipText(name) {
		return nil
	}
	for _, m := range patRE.FindAll(buf, -1) {
		// the border the xmrig pattern needs is not part of what was found
		s.add(Pat, name+": "+strings.ToLower(strings.Trim(string(m), " \t()[]{}'\"|,;=<>`")))
	}
	return nil
}

// binary is git's test: a NUL byte in the first 8000 bytes.
func binary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// stripTop drops the archive's top directory (repo-sha/) and refuses paths that climb out.
func stripTop(name string) string {
	name = strings.TrimPrefix(path.Clean("/"+name), "/")
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return "" // a file at the top is the archive's own (pax_global_header), not the repo's
}

type countingReader struct {
	r    io.Reader
	left int64
	over bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		c.over = true
		return 0, ErrTooBig
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
