package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"os"
	"time"

	"github.com/william6789123/tacmail/internal/node"
	"github.com/william6789123/tacmail/internal/provisioning"
	"github.com/william6789123/tacmail/internal/storage"
	"github.com/william6789123/tacmail/internal/transport"
	"github.com/william6789123/tacmail/internal/web"
	"golang.org/x/crypto/ssh/terminal"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	pin := os.Getenv("TACMAIL_LOCAL_PIN")
	if pin == "" {
		return errors.New("set TACMAIL_LOCAL_PIN to a 6-12 digit local PIN")
	}
	dsn := os.Getenv("TACMAIL_DB_DSN")
	if dsn == "" {
		dsn = "file:tacmail.db"
	}
	bundlePath := os.Getenv("TACMAIL_BUNDLE_PATH")
	if bundlePath == "" {
		bundlePath = "tacmail.resil"
	}
	relayListenAddress := os.Getenv("TACMAIL_RELAY_LISTEN")
	relayCertificatePath := os.Getenv("TACMAIL_RELAY_TLS_CERT")
	relayKeyPath := os.Getenv("TACMAIL_RELAY_TLS_KEY")
	relayTLSMode := transport.TLSMode(os.Getenv("TACMAIL_RELAY_TLS_MODE"))
	var relayTLS *tls.Config
	if relayCertificatePath != "" || relayKeyPath != "" {
		if relayCertificatePath == "" || relayKeyPath == "" {
			return errors.New("set both TACMAIL_RELAY_TLS_CERT and TACMAIL_RELAY_TLS_KEY")
		}
		certificate, err := tls.LoadX509KeyPair(relayCertificatePath, relayKeyPath)
		if err != nil {
			return err
		}
		relayTLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := storage.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("close local database: %v", err)
		}
	}()

	privateRelay, err := node.NewManager(node.RuntimeConfig{
		Store:              store,
		SMTPListenAddress:  relayListenAddress,
		SMTPServerTLS:      relayTLS,
		SMTPIngressTLSMode: relayTLSMode,
		RequireSMTPIngress: true,
	})
	if err != nil {
		return err
	}
	// #nosec G304 G703 -- this encrypted bundle path is selected by the local operator, not remote input.
	if encrypted, readErr := os.ReadFile(bundlePath); readErr == nil {
		if _, err := log.Writer().Write([]byte("Enter identity bundle PIN: ")); err != nil {
			return err
		}
		bundlePIN, err := terminal.ReadPassword(int(os.Stdin.Fd()))
		_, _ = log.Writer().Write([]byte("\n"))
		if err != nil {
			return errors.New("read identity bundle PIN from terminal")
		}
		bundle, err := provisioning.OpenBundle(encrypted, bundlePIN)
		if err != nil {
			return errors.New("identity bundle could not be authenticated or validated")
		}
		if err := privateRelay.Activate(bundle); err != nil {
			provisioning.ClearBundleSecrets(&bundle)
			return err
		}
		provisioning.ClearBundleSecrets(&bundle)
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}

	ui, err := web.New(web.Config{
		PIN:              pin,
		Store:            store,
		PrivateRelay:     privateRelay,
		ProvisioningPath: bundlePath,
	})
	if err != nil {
		return err
	}
	log.Print("local interface listening on http://127.0.0.1:8080")
	serviceContext, stopServices := context.WithCancel(context.Background())
	defer stopServices()

	cleanupErrors := make(chan error, 1)
	go func() {
		cleanupErrors <- store.RunDeadDropCleanup(serviceContext, time.Minute)
	}()
	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- ui.ListenAndServe("127.0.0.1:8080")
	}()
	runtimeErrors := make(chan error, 1)
	go func() {
		runtimeErrors <- privateRelay.Run(serviceContext)
	}()

	select {
	case serverErr := <-serverErrors:
		stopServices()
		return errors.Join(serverErr, <-cleanupErrors)
	case cleanupErr := <-cleanupErrors:
		if cleanupErr == nil {
			return errors.New("dead drop cleanup worker stopped unexpectedly")
		}
		return cleanupErr
	case runtimeErr := <-runtimeErrors:
		stopServices()
		if runtimeErr == nil {
			return errors.New("private relay runtime stopped unexpectedly")
		}
		return errors.Join(runtimeErr, <-cleanupErrors)
	}
}
