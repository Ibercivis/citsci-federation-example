package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Config is what the example reads from its environment. Every default is
// the value for the Conformance Suite's Broker and the generic client
// `candidate-confidential`, which are development constants.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// BaseURL is where a Person goes back to after signing out. The Broker
	// compares it as a string, so it is sent exactly as given.
	BaseURL     string
	RedirectURI string
	// CAFile is a bundle of certificate authorities for the Broker's TLS,
	// read in place of the system's. Go on macOS ignores SSL_CERT_FILE, so
	// the example reads the file itself.
	CAFile string
}

func getenv(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func ConfigFromEnv() Config {
	base := getenv("EXAMPLE_BASE_URL", "http://localhost:3050")
	return Config{
		Issuer:       getenv("EXAMPLE_ISSUER", "https://broker.localtest.me:8443/realms/citsci"),
		ClientID:     getenv("EXAMPLE_CLIENT_ID", "candidate-confidential"),
		ClientSecret: getenv("EXAMPLE_CLIENT_SECRET", "candidate-confidential-development-secret"),
		BaseURL:      base,
		RedirectURI:  getenv("EXAMPLE_REDIRECT_URI", strings.TrimRight(base, "/")+"/callback"),
		CAFile:       os.Getenv("EXAMPLE_CA_FILE"),
	}
}

// ListenAddress is the host and port of the base URL.
func (c Config) ListenAddress() (string, error) {
	base, err := url.Parse(c.BaseURL)
	if err != nil {
		return "", fmt.Errorf("EXAMPLE_BASE_URL %q: %w", c.BaseURL, err)
	}
	if base.Port() == "" {
		return "", fmt.Errorf("EXAMPLE_BASE_URL %q names no port", c.BaseURL)
	}
	if strings.TrimSuffix(base.Path, "/") != "" {
		return "", fmt.Errorf("EXAMPLE_BASE_URL %q has a path: the example serves only the root", c.BaseURL)
	}
	return base.Host, nil
}

// HTTPClient is the client the example reaches the Broker with.
func (c Config) HTTPClient() (*http.Client, error) {
	if c.CAFile == "" {
		return &http.Client{Timeout: 10 * time.Second}, nil
	}
	pem, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("EXAMPLE_CA_FILE: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("EXAMPLE_CA_FILE %s holds no certificate", c.CAFile)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &http.Client{Timeout: 10 * time.Second, Transport: transport}, nil
}
