package main

import (
	"context"
	"errors"
	"log"
	"os"
	"time"

	"github.com/william6789123/tacmail/internal/storage"
	"github.com/william6789123/tacmail/internal/web"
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

	ui, err := web.New(web.Config{PIN: pin, Store: store, ProvisioningPath: bundlePath})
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

	select {
	case serverErr := <-serverErrors:
		stopServices()
		return errors.Join(serverErr, <-cleanupErrors)
	case cleanupErr := <-cleanupErrors:
		if cleanupErr == nil {
			return errors.New("dead drop cleanup worker stopped unexpectedly")
		}
		return cleanupErr
	}
}
