package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fujiezee/knotwire/internal/limit"
	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/relay"
)

const maxBody = 16 << 10

var validName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Certificate loads the server's self-signed certificate, creating it on first use.
// Clients pin its fingerprint, which travels inside the join key.
func Certificate(dir string) (cert tls.Certificate, fingerprint [sha256.Size]byte, err error) {
	path := filepath.Join(dir, "server.pem")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if b, err = newCertificate(); err == nil {
			err = WriteFile(path, b)
		}
	}
	if err != nil {
		return cert, fingerprint, err
	}
	cert, err = tls.X509KeyPair(b, b)
	if err != nil {
		return cert, fingerprint, err
	}
	return cert, sha256.Sum256(cert.Certificate[0]), nil
}

func newCertificate() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "knotwire-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...), nil
}

// handler serves one account.
func handler(s *Store, account string, m *meter) (http.Handler, *admin) {
	probes := &probes{waiting: map[string]*waiting{}}
	admin := &admin{store: s, account: account, meter: m, probes: probes, sessions: map[string]session{}, attempts: limit.New[string](s.now)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+proto.PathJoin, func(w http.ResponseWriter, r *http.Request) {
		var req proto.JoinRequest
		if !read(w, r, &req) {
			return
		}
		if _, err := proto.ParsePublicKey(req.PublicKey); err != nil || !validName.MatchString(req.Name) {
			http.Error(w, "invalid name or public key", http.StatusBadRequest)
			return
		}
		resp, err := s.Join(req)
		if err == nil {
			log.Printf("%s joined %s as %s", req.Name, account, resp.Address)
		}
		reply(w, resp, err)
	})
	mux.HandleFunc("POST "+proto.PathSync, func(w http.ResponseWriter, r *http.Request) {
		var req proto.SyncRequest
		if !read(w, r, &req) {
			return
		}
		if len(req.Endpoints) > proto.MaxEndpoints {
			http.Error(w, "too many endpoints", http.StatusBadRequest)
			return
		}
		if len(req.Offers) > proto.MaxRoutes {
			http.Error(w, "too many networks offered", http.StatusBadRequest)
			return
		}
		if len(req.Results) > proto.MaxProbes {
			http.Error(w, "too many results", http.StatusBadRequest)
			return
		}
		resp, err := s.Sync(bearer(r), req)
		if err == nil {
			resp.Probes = probes.exchange(hash(bearer(r)), req.Results)
		}
		reply(w, resp, err)
	})
	mux.HandleFunc("GET "+proto.PathSync, func(w http.ResponseWriter, r *http.Request) {
		resp, err := s.Peers(bearer(r))
		reply(w, resp, err)
	})
	mux.HandleFunc("POST "+proto.PathCheck, func(w http.ResponseWriter, r *http.Request) { probes.check(s, w, r) })
	mux.Handle(proto.PathAdmin, admin)
	packets := relay.NewServer(func(r *http.Request) (relay.Key, error) {
		text, err := s.Authenticate(bearer(r))
		if err != nil {
			return relay.Key{}, err
		}
		b, err := proto.ParsePublicKey(text)
		if err != nil {
			return relay.Key{}, err
		}
		return relay.Key(b), nil
	})
	packets.Meter = m
	mux.Handle("GET "+relay.Path, packets)
	return mux, admin
}

func bearer(r *http.Request) string {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(v); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any, err error) {
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	case errors.Is(err, ErrBadJoinKey), errors.Is(err, ErrNotFound):
		http.Error(w, err.Error(), http.StatusUnauthorized)
	case errors.Is(err, ErrExpired), errors.Is(err, ErrSuspended):
		http.Error(w, err.Error(), http.StatusForbidden)
	case errors.Is(err, ErrConflict), errors.Is(err, ErrFull), errors.Is(err, ErrDevices):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, errBusy):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	default:
		log.Printf("request failed: %v", err)
		http.Error(w, "server error", http.StatusInternalServerError)
	}
}

// NewHTTPServer returns a server with limits suitable for an open port.
func NewHTTPServer(dir string, cert tls.Certificate) *http.Server {
	return &http.Server{
		Handler:           Handler(dir),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    8 << 10,
	}
}
