// Command example is a web application that signs in with an Ibercivis
// account, through go-oidc and x/oauth2. It exists to show that a stack
// outside the Ibercivis applications can pass the Conformance Suite of
// Ibercivis/citsci-federation. README.md says how to run it.
package main

import (
	"context"
	"log"
	"net/http"
	"time"
)

func main() {
	config := ConfigFromEnv()
	address, err := config.ListenAddress()
	if err != nil {
		log.Fatal(err)
	}
	client, err := config.HTTPClient()
	if err != nil {
		log.Fatal(err)
	}
	app, err := NewApp(context.Background(), config, client, time.Now)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              address,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("serving %s as %s", config.BaseURL, config.ClientID)
	log.Fatal(server.ListenAndServe())
}
