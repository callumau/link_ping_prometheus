//go:build !windows

package httpserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func genCertPEM(t *testing.T, cn string, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// TestCertReloadDetectsAtomicRenameWithSameMtimeAndSize pins the inode
// fingerprint: an atomic rename replacement (the standard certbot/cert-manager
// delivery) can preserve both mtime and byte length, so (mtime, size) alone
// would keep serving the old certificate forever.
func TestCertReloadDetectsAtomicRenameWithSameMtimeAndSize(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.crt"), filepath.Join(dir, "cert.key")

	cert1, key1 := genCertPEM(t, "cert-one", 101)
	var cert2, key2 []byte
	for i := 0; i < 100; i++ {
		c, k := genCertPEM(t, "cert-two", 202)
		if len(c) == len(cert1) && len(k) == len(key1) {
			cert2, key2 = c, k
			break
		}
	}
	if cert2 == nil {
		t.Fatalf("could not generate equal-size replacement pair: cert len %d key len %d", len(cert1), len(key1))
	}
	if err := os.WriteFile(certPath, cert1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key1, 0o600); err != nil {
		t.Fatal(err)
	}
	oldCertInfo, err := os.Lstat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	oldKeyInfo, err := os.Lstat(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	reloader, err := newMetricsCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("newMetricsCertReloader: %v", err)
	}
	check := func(wantSerial int64, wantCN string) {
		t.Helper()
		cert, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatalf("parse leaf: %v", err)
		}
		if leaf.SerialNumber.Int64() != wantSerial || leaf.Subject.CommonName != wantCN {
			t.Fatalf("served serial %d cn %q, want %d/%q", leaf.SerialNumber.Int64(), leaf.Subject.CommonName, wantSerial, wantCN)
		}
	}
	check(101, "cert-one")

	tmpCert := filepath.Join(dir, "new.crt")
	tmpKey := filepath.Join(dir, "new.key")
	if err := os.WriteFile(tmpCert, cert2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpKey, key2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmpCert, oldCertInfo.ModTime(), oldCertInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmpKey, oldKeyInfo.ModTime(), oldKeyInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		t.Fatal(err)
	}
	newCertInfo, err := os.Lstat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	newKeyInfo, err := os.Lstat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if newCertInfo.Size() != oldCertInfo.Size() || !newCertInfo.ModTime().Equal(oldCertInfo.ModTime()) ||
		newKeyInfo.Size() != oldKeyInfo.Size() || !newKeyInfo.ModTime().Equal(oldKeyInfo.ModTime()) {
		t.Fatalf("replacement did not preserve mtime+size: cert %d/%v -> %d/%v key %d/%v -> %d/%v",
			oldCertInfo.Size(), oldCertInfo.ModTime(), newCertInfo.Size(), newCertInfo.ModTime(),
			oldKeyInfo.Size(), oldKeyInfo.ModTime(), newKeyInfo.Size(), newKeyInfo.ModTime())
	}
	oldDev, oldIno := fileIdentity(oldCertInfo)
	newDev, newIno := fileIdentity(newCertInfo)
	if oldDev == newDev && oldIno == newIno {
		t.Fatal("replacement kept the same inode; test cannot exercise the inode fingerprint")
	}
	check(202, "cert-two")
}
