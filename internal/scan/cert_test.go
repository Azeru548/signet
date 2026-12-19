package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "signet-test-*")
	if err == nil {
		os.Setenv("SIGNET_HISTORY", filepath.Join(dir, "signers.json"))
	}
	code := m.Run()
	if dir != "" {
		os.RemoveAll(dir)
	}
	os.Exit(code)
}

func TestHistoryPathFallsBackToOldFolder(t *testing.T) {
	dir := t.TempDir()
	newPath := filepath.Join(dir, "signet", "signers.json")
	oldPath := filepath.Join(dir, "apkscan", "signers.json")

	// No history yet: use the new path.
	if got := historyPathIn(dir); got != newPath {
		t.Fatalf("with no history, path = %q, want %q", got, newPath)
	}

	// Only the old file exists: read it.
	if err := os.MkdirAll(filepath.Dir(oldPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, []byte(`{"copies":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := historyPathIn(dir); got != oldPath {
		t.Fatalf("with only old history, path = %q, want %q", got, oldPath)
	}

	// The new file exists: it wins over the old one.
	if err := os.MkdirAll(filepath.Dir(newPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newPath, []byte(`{"copies":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := historyPathIn(dir); got != newPath {
		t.Fatalf("with both files, path = %q, want %q", got, newPath)
	}
}

func TestReadSignerRealAPK(t *testing.T) {
	s := readSigner(notesPath(t))
	if s == nil {
		t.Fatal("notes.apk should have a signing certificate")
	}
	if s.Subject == "" || len(s.SHA256) != 64 || s.NotAfter == "" || s.Scheme == "" {
		t.Fatalf("signer = %+v", s)
	}
}

// testCert creates a self-signed certificate for tests.
func testCert(t *testing.T, cn string, notBefore, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Acme Ltd"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, der
}

// testPKCS7 wraps one certificate in a minimal PKCS#7 SignedData block.
func testPKCS7(t *testing.T, certDER []byte) []byte {
	t.Helper()
	sd := struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue
	}{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{Class: 0, Tag: 17, IsCompound: true},
		ContentInfo:      asn1.RawValue{Class: 0, Tag: 16, IsCompound: true},
		Certificates:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: certDER},
	}
	sdBytes, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	ci := struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sdBytes},
	}
	der, err := asn1.Marshal(ci)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestReadSignerFromV1(t *testing.T) {
	notes := notesPath(t)
	manifest := zipEntry(t, notes, "AndroidManifest.xml")
	cert, der := testCert(t, "Acme Test", time.Now().Add(-24*time.Hour), time.Now().Add(48*time.Hour))
	p := filepath.Join(t.TempDir(), "signed.apk")
	writeAPK(t, p, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"META-INF/CERT.RSA":   testPKCS7(t, der),
	})
	s := readSigner(p)
	if s == nil {
		t.Fatal("readSigner returned nil for a signed APK")
	}
	if !strings.Contains(s.Subject, "Acme Test") || !strings.Contains(s.Subject, "Acme Ltd") {
		t.Errorf("subject = %q, want CN and O", s.Subject)
	}
	if len(s.SHA256) != 64 || s.SHA256 != makeSigner(cert, "v1").SHA256 {
		t.Errorf("sha256 = %q, want fingerprint of the certificate", s.SHA256)
	}
	if s.Scheme != "v1" || s.Expired {
		t.Errorf("scheme %q expired %v", s.Scheme, s.Expired)
	}
	if s.NotAfter != cert.NotAfter.UTC().Format("2006-01-02") {
		t.Errorf("not_after = %q", s.NotAfter)
	}
}

func TestReadSignerExpired(t *testing.T) {
	notes := notesPath(t)
	p := filepath.Join(t.TempDir(), "old.apk")
	_, der := testCert(t, "Old Signer", time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	writeAPK(t, p, map[string][]byte{
		"AndroidManifest.xml": zipEntry(t, notes, "AndroidManifest.xml"),
		"META-INF/CERT.RSA":   testPKCS7(t, der),
	})
	s := readSigner(p)
	if s == nil || !s.Expired {
		t.Fatalf("signer = %+v, want expired", s)
	}
}

func putU32(b *[]byte, n int) {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], uint32(n))
	*b = append(*b, tmp[:]...)
}

func TestCertFromSigningValue(t *testing.T) {
	_, der := testCert(t, "Block Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	var certs []byte
	putU32(&certs, len(der))
	certs = append(certs, der...)
	var sd []byte
	putU32(&sd, 0) // digests
	putU32(&sd, len(certs))
	sd = append(sd, certs...)
	putU32(&sd, 0) // attributes
	var signer []byte
	putU32(&signer, len(sd))
	signer = append(signer, sd...)
	putU32(&signer, 0) // signatures
	putU32(&signer, 0) // public key
	// The value is a length-prefixed list of signers; this list has one.
	var signers []byte
	putU32(&signers, len(signer))
	signers = append(signers, signer...)
	var val []byte
	putU32(&val, len(signers))
	val = append(val, signers...)

	got := certFromSigningValue(val)
	if string(got) != string(der) {
		t.Fatalf("certFromSigningValue returned %d bytes, want %d", len(got), len(der))
	}
	if certFromSigningValue([]byte{1, 2, 3}) != nil {
		t.Error("short input should return nil")
	}
}

func TestSignerHistorySharedAndCopies(t *testing.T) {
	t.Setenv("SIGNET_HISTORY", filepath.Join(t.TempDir(), "signers.json"))
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)

	copies, shared := checkSignerHistory("com.alpha", "device", shaA)
	if len(copies) != 0 || len(shared) != 0 {
		t.Fatalf("fresh history: copies %v shared %v", copies, shared)
	}
	recordSignerCopy("com.alpha", "device", shaA)

	// A different package with the same signer is flagged as shared.
	copies, shared = checkSignerHistory("com.beta", "device", shaA)
	if len(copies) != 0 || len(shared) != 1 || shared[0] != "com.alpha" {
		t.Fatalf("shared = %v, copies = %v", shared, copies)
	}
	recordSignerCopy("com.beta", "device", shaA)

	// A mirror copy of com.alpha with another signer is a mismatch.
	copies, _ = checkSignerHistory("com.alpha", "apkpure", shaB)
	if len(copies) != 1 || copies[0].Source != "device" || copies[0].Same || copies[0].SHA256 != shaA {
		t.Fatalf("copies = %+v, want one different device copy", copies)
	}
	recordSignerCopy("com.alpha", "apkpure", shaB)

	// A third copy sees both earlier copies, sorted by source.
	copies, _ = checkSignerHistory("com.alpha", "aptoide", shaA)
	if len(copies) != 2 || copies[0].Source != "apkpure" || copies[1].Source != "device" || copies[0].Same || !copies[1].Same {
		t.Fatalf("copies = %+v", copies)
	}
}

func TestScanFileReadsSourceSidecar(t *testing.T) {
	t.Setenv("SIGNET_HISTORY", filepath.Join(t.TempDir(), "signers.json"))
	notes := notesPath(t)
	manifest := zipEntry(t, notes, "AndroidManifest.xml")
	dir := t.TempDir()
	_, derA := testCert(t, "Phone Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	_, derB := testCert(t, "Mirror Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	phone := filepath.Join(dir, "phone.apk")
	writeAPK(t, phone, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"META-INF/CERT.RSA":   testPKCS7(t, derA),
	})
	if err := os.WriteFile(phone+".source", []byte("device\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanFile(phone); err != nil {
		t.Fatal(err)
	}

	mirror := filepath.Join(dir, "mirror.apk")
	writeAPK(t, mirror, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"META-INF/CERT.RSA":   testPKCS7(t, derB),
	})
	if err := os.WriteFile(mirror+".source", []byte("apkpure\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanFile(mirror)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(rep, "Mirror copy has a different signer") {
		t.Fatalf("sidecar source was ignored; findings: %+v", rep.Findings)
	}
}

func TestScanComparesMirrorAndPhoneSigner(t *testing.T) {
	t.Setenv("SIGNET_HISTORY", filepath.Join(t.TempDir(), "signers.json"))
	notes := notesPath(t)
	manifest := zipEntry(t, notes, "AndroidManifest.xml")
	dir := t.TempDir()
	_, derA := testCert(t, "Phone Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	_, derB := testCert(t, "Mirror Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	phone := filepath.Join(dir, "phone.apk")
	writeAPK(t, phone, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"META-INF/CERT.RSA":   testPKCS7(t, derA),
	})
	rep, err := ScanFileFrom(phone, "device")
	if err != nil {
		t.Fatalf("phone scan: %v", err)
	}
	if rep.Signer == nil || !strings.Contains(rep.Signer.Subject, "Phone Signer") {
		t.Fatalf("phone signer = %+v", rep.Signer)
	}
	if hasFinding(rep, "different signer") {
		t.Errorf("first copy must not report a mismatch")
	}

	mirror := filepath.Join(dir, "mirror.apk")
	writeAPK(t, mirror, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"META-INF/CERT.RSA":   testPKCS7(t, derB),
	})
	rep, err = ScanFileFrom(mirror, "apkpure")
	if err != nil {
		t.Fatalf("mirror scan: %v", err)
	}
	f := findingByTitle(rep, "Mirror copy has a different signer")
	if f == nil {
		t.Fatalf("missing mismatch finding: %+v", rep.Findings)
	}
	if f.Severity != "high" {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if len(rep.Signer.OtherCopies) != 1 || rep.Signer.OtherCopies[0].Source != "device" || rep.Signer.OtherCopies[0].Same {
		t.Errorf("other copies = %+v", rep.Signer.OtherCopies)
	}

	// The same build from a mirror matches the phone copy and adds no finding.
	phoneSame := filepath.Join(dir, "phone-same.apk")
	t.Setenv("SIGNET_HISTORY", filepath.Join(t.TempDir(), "signers2.json"))
	writeAPK(t, phoneSame, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"META-INF/CERT.RSA":   testPKCS7(t, derA),
	})
	if _, err := ScanFileFrom(phoneSame, "device"); err != nil {
		t.Fatal(err)
	}
	same := filepath.Join(dir, "mirror-same.apk")
	writeAPK(t, same, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"META-INF/CERT.RSA":   testPKCS7(t, derA),
	})
	rep, err = ScanFileFrom(same, "apkpure")
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(rep, "different signer") || hasFinding(rep, "Merge") {
		t.Errorf("same signer copies must not report a mismatch: %+v", rep.Findings)
	}
	if len(rep.Signer.OtherCopies) != 1 || !rep.Signer.OtherCopies[0].Same {
		t.Errorf("other copies = %+v, want one matching phone copy", rep.Signer.OtherCopies)
	}
}
