package scan

import (
	"archive/zip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Signer is the signing certificate found in the base APK.
type Signer struct {
	Subject     string       `json:"subject"`
	SHA256      string       `json:"sha256"`
	NotBefore   string       `json:"not_before"`
	NotAfter    string       `json:"not_after"`
	Expired     bool         `json:"expired"`
	Scheme      string       `json:"scheme"` // v1, v2 or v3
	OtherCopies []SignerCopy `json:"other_copies,omitempty"`
	SharedWith  []string     `json:"shared_with,omitempty"`
}

// SignerCopy is another scanned copy of the same package, for example from a
// mirror or from a phone.
type SignerCopy struct {
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
	Same   bool   `json:"same"`
}

// readSigner returns the APK signing certificate. It reads the APK Signing
// Block (v2/v3) first, then falls back to the v1 JAR signature.
func readSigner(path string) *Signer {
	if cert, scheme := certFromSigningBlock(path); cert != nil {
		return makeSigner(cert, scheme)
	}
	if cert := certFromV1(path); cert != nil {
		return makeSigner(cert, "v1")
	}
	return nil
}

func makeSigner(cert *x509.Certificate, scheme string) *Signer {
	sum := sha256.Sum256(cert.Raw)
	return &Signer{
		Subject:   cert.Subject.String(),
		SHA256:    hex.EncodeToString(sum[:]),
		NotBefore: cert.NotBefore.UTC().Format("2006-01-02"),
		NotAfter:  cert.NotAfter.UTC().Format("2006-01-02"),
		Expired:   time.Now().After(cert.NotAfter),
		Scheme:    scheme,
	}
}

// certFromV1 reads the certificate from a META-INF/*.RSA, .DSA or .EC file
// (a PKCS#7 signed data block).
func certFromV1(path string) *x509.Certificate {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer zr.Close()
	var names []string
	byName := map[string]*zip.File{}
	for _, zf := range zr.File {
		up := strings.ToUpper(zf.Name)
		if strings.HasPrefix(up, "META-INF/") &&
			(strings.HasSuffix(up, ".RSA") || strings.HasSuffix(up, ".DSA") || strings.HasSuffix(up, ".EC")) {
			names = append(names, zf.Name)
			byName[zf.Name] = zf
		}
	}
	sort.Strings(names)
	for _, name := range names {
		b, err := readZipFile(byName[name], 1<<20)
		if err != nil {
			continue
		}
		if cert, err := certFromPKCS7(b); err == nil {
			return cert
		}
	}
	return nil
}

func certFromPKCS7(der []byte) (*x509.Certificate, error) {
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, err
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, err
	}
	b := sd.Certificates.Bytes
	for len(b) > 0 {
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(b, &raw)
		if err != nil {
			return nil, err
		}
		if cert, err := x509.ParseCertificate(raw.FullBytes); err == nil {
			return cert, nil
		}
		b = rest
	}
	return nil, errors.New("no certificate in signature")
}

// certFromSigningBlock reads the certificate from the APK Signing Block that
// sits just before the ZIP central directory.
func certFromSigningBlock(path string) (*x509.Certificate, string) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 24 {
		return nil, ""
	}
	tailSize := int64(65536 + 22)
	if tailSize > st.Size() {
		tailSize = st.Size()
	}
	tail := make([]byte, tailSize)
	if _, err := f.ReadAt(tail, st.Size()-tailSize); err != nil {
		return nil, ""
	}
	eocd := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) == 0x06054b50 {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil, ""
	}
	cdOff := int64(binary.LittleEndian.Uint32(tail[eocd+16:]))
	if cdOff < 32 || cdOff > st.Size() {
		return nil, ""
	}
	foot := make([]byte, 24)
	if _, err := f.ReadAt(foot, cdOff-24); err != nil {
		return nil, ""
	}
	if string(foot[8:]) != "APK Sig Block 42" {
		return nil, ""
	}
	total := int64(binary.LittleEndian.Uint64(foot[:8])) + 8
	start := cdOff - total
	if start < 0 || total > 64<<20 {
		return nil, ""
	}
	block := make([]byte, total)
	if _, err := f.ReadAt(block, start); err != nil {
		return nil, ""
	}
	// The block has a leading size field, the ID-value pairs, then a trailing
	// size field and the 16-byte magic.
	pos := int64(8)
	end := total - 24
	for pos+12 <= end {
		pairLen := int64(binary.LittleEndian.Uint64(block[pos:]))
		pos += 8
		if pairLen < 4 || pos+pairLen > end {
			break
		}
		id := binary.LittleEndian.Uint32(block[pos:])
		val := block[pos+4 : pos+pairLen]
		pos += pairLen
		scheme := ""
		switch id {
		case 0x7109871a:
			scheme = "v2"
		case 0xf05368c0:
			scheme = "v3"
		default:
			continue
		}
		if der := certFromSigningValue(val); der != nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				return cert, scheme
			}
		}
	}
	return nil, ""
}

// certFromSigningValue pulls the first certificate out of the v2/v3 signer
// value: signers → signer → signed data → certificates → certificate.
func certFromSigningValue(v []byte) []byte {
	signers, _, ok := readU32Bytes(v)
	if !ok {
		return nil
	}
	signer, _, ok := readU32Bytes(signers)
	if !ok {
		return nil
	}
	signedData, _, ok := readU32Bytes(signer)
	if !ok {
		return nil
	}
	// Skip the digests; the certificates come next.
	_, rest, ok := readU32Bytes(signedData)
	if !ok {
		return nil
	}
	certs, _, ok := readU32Bytes(rest)
	if !ok {
		return nil
	}
	for len(certs) > 0 {
		cert, r, ok := readU32Bytes(certs)
		if !ok {
			return nil
		}
		if len(cert) > 0 {
			return cert
		}
		certs = r
	}
	return nil
}

func readU32Bytes(b []byte) (out, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || n > len(b)-4 {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// ── Signer history ─────────────────────────────────────────────────
//
// Signet remembers the signer of each scanned app in a small JSON file.
// It uses the history to compare copies of the same package (for example a
// mirror copy and a phone copy) and to find apps that share a signer.

type signerRecord struct {
	Package string    `json:"package"`
	Source  string    `json:"source"`
	SHA256  string    `json:"sha256"`
	When    time.Time `json:"when"`
}

type signerHistory struct {
	Copies []signerRecord `json:"copies"`
}

// historyPath returns the signer history file. SIGNET_HISTORY overrides the
// default location; tests use it to keep a temp file.
func historyPath() string {
	if p := os.Getenv("SIGNET_HISTORY"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return historyPathIn(dir)
}

// historyPathIn returns the signer history file under a config dir. It uses
// the signet folder. If that file does not exist yet, it falls back to the
// old apkscan folder, so scans recorded before the rename still count.
func historyPathIn(dir string) string {
	p := filepath.Join(dir, "signet", "signers.json")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	old := filepath.Join(dir, "apkscan", "signers.json")
	if _, err := os.Stat(old); err == nil {
		return old
	}
	return p
}

func loadHistory(path string) signerHistory {
	var h signerHistory
	if path == "" {
		return h
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return h
	}
	_ = json.Unmarshal(b, &h)
	return h
}

func saveHistory(path string, h signerHistory) {
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, append(b, '\n'), 0o644)
}

// checkSignerHistory compares this scan against earlier scans. It returns
// other copies of the same package and other packages with the same signer.
func checkSignerHistory(pkg, source, sha string) (copies []SignerCopy, shared []string) {
	if pkg == "" || sha == "" {
		return nil, nil
	}
	h := loadHistory(historyPath())
	seenCopy := map[string]bool{}
	seenPkg := map[string]bool{}
	for _, r := range h.Copies {
		if r.Package == pkg && r.Source != source && !seenCopy[r.Source] {
			seenCopy[r.Source] = true
			copies = append(copies, SignerCopy{Source: r.Source, SHA256: r.SHA256, Same: r.SHA256 == sha})
		}
		if r.SHA256 == sha && r.Package != pkg && r.Package != "" && !seenPkg[r.Package] {
			seenPkg[r.Package] = true
			shared = append(shared, r.Package)
		}
	}
	sort.Slice(copies, func(i, j int) bool { return copies[i].Source < copies[j].Source })
	sort.Strings(shared)
	if len(shared) > 20 {
		shared = shared[:20]
	}
	return copies, shared
}

// recordSignerCopy stores where this copy of the package came from and its
// signer fingerprint. Older records are dropped after 500 entries.
func recordSignerCopy(pkg, source, sha string) {
	if pkg == "" || sha == "" {
		return
	}
	path := historyPath()
	h := loadHistory(path)
	now := time.Now().UTC()
	found := false
	for i := range h.Copies {
		if h.Copies[i].Package == pkg && h.Copies[i].Source == source {
			h.Copies[i].SHA256 = sha
			h.Copies[i].When = now
			found = true
			break
		}
	}
	if !found {
		h.Copies = append(h.Copies, signerRecord{Package: pkg, Source: source, SHA256: sha, When: now})
	}
	if len(h.Copies) > 500 {
		sort.Slice(h.Copies, func(i, j int) bool { return h.Copies[i].When.After(h.Copies[j].When) })
		h.Copies = h.Copies[:500]
	}
	saveHistory(path, h)
}

// signerSourceLabel is the plain name of a copy source.
func signerSourceLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "device":
		return "phone (adb)"
	case "apkpure":
		return "APKPure"
	case "aptoide":
		return "Aptoide"
	case "", "file":
		return "local file"
	}
	return s
}

func isMirrorSource(s string) bool {
	return s == "apkpure" || s == "aptoide"
}

func shortFP(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}
