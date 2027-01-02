package httpserver

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"link_ping_prometheus/internal/filetrust"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"time"
)

// certReloadRetryCooldown is how long a failed fingerprint is skipped before the
// pair is read again: an in-place repair preserving (mtime, size) must become
// observable, while a broken pair costs one read per cooldown. A var for tests.
var certReloadRetryCooldown = 30 * time.Second

// metricsCertReloader serves the metrics TLS pair from a cache re-read when either
// file's (mtime, size) changes, so a renewal needs no restart. Installed as
// TLSConfig.GetCertificate.
type metricsCertReloader struct {
	certPath, keyPath string

	reloadMu sync.Mutex // serializes an actual renewal
	mu       sync.Mutex // guards the cached snapshot
	// cert is the pair currently served, seeded at construction.
	cert *tls.Certificate
	// loaded is the fingerprint in cert; attempted/attemptedAt record the last
	// failed reload, retried only after certReloadRetryCooldown.
	loaded, attempted certFingerprint
	attemptedAt       time.Time
	// statFailed latches the stat-error warning the same way.
	statFailed bool
}

// maxTLSFileSize bounds a metrics TLS file (a PEM pair is a few KiB).
const maxTLSFileSize = 1 << 20

// LoadPair reads and validates the TLS pair with the same provenance rule as the
// targets file: the key must not be group/world-readable.
func LoadPair(certPath, keyPath string) (tls.Certificate, error) {
	certPEM, err := readTrustedPairFile(certPath, false)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("certificate: %w", err)
	}
	keyPEM, err := readTrustedPairFile(keyPath, true)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	return cert, nil
}

func readTrustedPairFile(path string, secret bool) ([]byte, error) {
	opts := filetrust.TrustOptions{DenyForeignWrite: true, DenyForeignRead: secret}
	data, fi, err := filetrust.ReadFileWith(path, maxTLSFileSize, opts)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		perm := fi.Mode().Perm()
		if perm&0o022 != 0 || (secret && perm&0o044 != 0) {
			return nil, fmt.Errorf("TLS file %q mode %04o exposes the pair: another local user could read the private key or replace it", path, perm)
		}
	}
	return data, nil
}

// certFingerprint identifies a pair by (mtime, size): what a renewal touches,
// where hashing would cost a full read per handshake.
type certFingerprint struct {
	certMod, keyMod   time.Time
	certSize, keySize int64
	certDev, certIno  uint64
	keyDev, keyIno    uint64
}

// fingerprintCertPair uses Lstat, not Stat: a planted symlink must be
// fingerprinted as itself, or a rotation behind it would never reload.
func fingerprintCertPair(certPath, keyPath string) (certFingerprint, error) {
	certInfo, err := os.Lstat(certPath)
	if err != nil {
		return certFingerprint{}, err
	}
	keyInfo, err := os.Lstat(keyPath)
	if err != nil {
		return certFingerprint{}, err
	}
	certDev, certIno := fileIdentity(certInfo)
	keyDev, keyIno := fileIdentity(keyInfo)
	return certFingerprint{
		certMod: certInfo.ModTime(), certSize: certInfo.Size(),
		certDev: certDev, certIno: certIno,
		keyMod: keyInfo.ModTime(), keySize: keyInfo.Size(),
		keyDev: keyDev, keyIno: keyIno,
	}, nil
}

// newMetricsCertReloader loads the pair once and seeds the cache; a pair that will
// not load is a startup error.
func newMetricsCertReloader(certPath, keyPath string) (*metricsCertReloader, error) {
	// Stat BEFORE loading, so a rotation mid-load mismatches on the next handshake
	// instead of freezing the older certificate under the newer fingerprint.
	fp, err := fingerprintCertPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	cert, err := LoadPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &metricsCertReloader{certPath: certPath, keyPath: keyPath, cert: &cert, loaded: fp, attempted: fp}, nil
}

// isFreshLocked reports whether fp is the loaded pair or a recent failure; the
// caller holds r.mu.
func (r *metricsCertReloader) isFreshLocked(fp certFingerprint) (*tls.Certificate, bool) {
	if fp == r.loaded || (fp == r.attempted && time.Since(r.attemptedAt) < certReloadRetryCooldown) {
		return r.cert, true
	}
	return r.cert, false
}

// cachedIfFresh returns the cached certificate when fp is fresh.
func (r *metricsCertReloader) cachedIfFresh(fp certFingerprint) (*tls.Certificate, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.isFreshLocked(fp)
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *metricsCertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	// Fingerprint outside every lock: this is two Lstat calls per handshake.
	fp, err := fingerprintCertPair(r.certPath, r.keyPath)
	if err != nil {
		// Keep the cached pair through transient rename/stat gaps.
		r.mu.Lock()
		cached := r.cert
		first := !r.statFailed
		r.statFailed = true
		r.mu.Unlock()
		if first {
			slog.Warn("Metrics TLS certificate files are not statable; keeping the previously loaded certificate",
				"cert", r.certPath, "key", r.keyPath, "err", err)
		}
		return cached, nil
	}
	r.mu.Lock()
	r.statFailed = false
	fresh, ok := r.isFreshLocked(fp)
	r.mu.Unlock()
	if ok {
		return fresh, nil
	}

	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	// Re-stat under reloadMu: a concurrent handshake may have just reloaded.
	fp, err = fingerprintCertPair(r.certPath, r.keyPath)
	if err != nil {
		r.mu.Lock()
		cached := r.cert
		r.mu.Unlock()
		return cached, nil
	}
	if cert, ok := r.cachedIfFresh(fp); ok {
		return cert, nil
	}

	cert, err := LoadPair(r.certPath, r.keyPath)
	now := time.Now()
	r.mu.Lock()
	r.attempted, r.attemptedAt = fp, now
	if err != nil {
		cached := r.cert
		r.mu.Unlock()
		// A half-written renewal: keep the working cert and say so once.
		slog.Warn("Metrics TLS certificate reload failed; keeping the previously loaded certificate",
			"cert", r.certPath, "key", r.keyPath, "err", err)
		return cached, nil
	}
	r.cert, r.loaded = &cert, fp
	r.mu.Unlock()

	// Log the served leaf so a substitution is distinguishable from a renewal.
	cn, serial := "", ""
	if len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			cn, serial = leaf.Subject.CommonName, leaf.SerialNumber.String()
		}
	}
	slog.Info("Metrics TLS certificate reloaded", "cert", r.certPath, "key", r.keyPath, "cn", cn, "serial", serial)
	return &cert, nil
}
