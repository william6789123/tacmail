package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/provisioning"
	"golang.org/x/crypto/ssh/terminal"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin *os.File, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "create" {
		return errors.New("usage: provision create --node-id ID --cert FILE --key FILE --ca FILE --crl FILE --trust-store FILE --mixnet FILE --uplinks FILE --out FILE")
	}
	flags := flag.NewFlagSet("create", flag.ContinueOnError)
	flags.SetOutput(stderr)
	nodeID := flags.String("node-id", "", "provisioned node identifier")
	certPath := flags.String("cert", "", "user certificate PEM")
	keyPath := flags.String("key", "", "user private key PEM")
	caPath := flags.String("ca", "", "root and intermediate CA PEM bundle")
	crlPath := flags.String("crl", "", "offline CRL PEM bundle")
	trustPath := flags.String("trust-store", "", "JSON array of trusted hybrid peers")
	mixnetPath := flags.String("mixnet", "", "JSON Mixnet directory")
	uplinksPath := flags.String("uplinks", "", "JSON uplink array")
	minSuite := flags.String("min-suite", string(crypto.SuiteV2HybridPQC), "minimum accepted cipher suite")
	generatePQC := flags.Bool("generate-pqc", true, "generate a hybrid PQC identity")
	coverMode := flags.String("cover-mode", "standard", "default cover mode: standard or narrowband")
	outputPath := flags.String("out", "", "destination .resil file")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if !*generatePQC {
		return errors.New("--generate-pqc is required for a version 2 identity bundle")
	}
	for name, value := range map[string]string{
		"node-id": *nodeID, "cert": *certPath, "key": *keyPath, "ca": *caPath,
		"crl": *crlPath, "trust-store": *trustPath, "mixnet": *mixnetPath,
		"uplinks": *uplinksPath, "out": *outputPath,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}

	cert, err := readInput(*certPath)
	if err != nil {
		return err
	}
	key, err := readInput(*keyPath)
	if err != nil {
		return err
	}
	defer zero(key)
	ca, err := readInput(*caPath)
	if err != nil {
		return err
	}
	crl, err := readInput(*crlPath)
	if err != nil {
		return err
	}
	var trustStore []provisioning.TrustEntry
	if err := readJSON(*trustPath, &trustStore); err != nil {
		return fmt.Errorf("read trust store: %w", err)
	}
	var directory provisioning.MixnetDirectory
	if err := readJSON(*mixnetPath, &directory); err != nil {
		return fmt.Errorf("read Mixnet directory: %w", err)
	}
	var uplinks []provisioning.Uplink
	if err := readJSON(*uplinksPath, &uplinks); err != nil {
		return fmt.Errorf("read uplink directory: %w", err)
	}

	identity, _, fingerprint, err := provisioning.GeneratePQCIdentity()
	if err != nil {
		return err
	}
	defer clearPQCIdentity(&identity)
	mixnetPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Mixnet X25519 identity: %w", err)
	}
	mixnetPrivateBytes := mixnetPrivate.Bytes()
	defer zero(mixnetPrivateBytes)
	localNodeFound := false
	for index := range directory.Nodes {
		if directory.Nodes[index].NodeID == *nodeID {
			directory.Nodes[index].X25519PublicB64 = base64.StdEncoding.EncodeToString(mixnetPrivate.PublicKey().Bytes())
			localNodeFound = true
		}
	}
	if !localNodeFound {
		return errors.New("Mixnet directory must include the provisioned node_id")
	}
	bundle := provisioning.BundleV2{
		Version: provisioning.BundleVersion,
		NodeID:  *nodeID,
		Classical: provisioning.ClassicalBundle{
			UserCertPEM: string(cert), UserKeyPEM: string(key),
			CABundlePEM: string(ca), InitialCRLPEM: string(crl),
		},
		PQCIdentity:      identity,
		MixnetPrivateB64: base64.StdEncoding.EncodeToString(mixnetPrivateBytes),
		TrustStore:       trustStore,
		MixnetDirectory:  directory,
		Policy: provisioning.BundlePolicy{
			MinCipherSuite: *minSuite,
			AllowedSuites: []string{
				string(crypto.SuiteV1ClassicalSMIME),
				string(crypto.SuiteV2HybridPQC),
			},
			ClockSkewSeconds:        120,
			DefaultCoverTrafficMode: *coverMode,
		},
		Uplinks: uplinks,
	}

	if _, err := fmt.Fprint(stdout, "PIN (6-12 digits): "); err != nil {
		return fmt.Errorf("write PIN prompt: %w", err)
	}
	pin, err := terminal.ReadPassword(int(stdin.Fd()))
	_, _ = fmt.Fprintln(stdout)
	if err != nil {
		return fmt.Errorf("read PIN from terminal: %w", err)
	}
	encrypted, err := provisioning.SealBundle(bundle, pin)
	clearPQCIdentity(&bundle.PQCIdentity)
	bundle.Classical.UserKeyPEM = ""
	bundle.MixnetPrivateB64 = ""
	if err != nil {
		return err
	}
	if err := writeNewPrivateFile(*outputPath, encrypted); err != nil {
		return err
	}
	hash := sha256.Sum256(encrypted)
	if _, err := fmt.Fprintf(
		stdout,
		"Bundle SHA-256: %s\nPQC public fingerprint: %s\nMixnet X25519 public key: %s\n",
		hex.EncodeToString(hash[:]),
		fingerprint,
		base64.StdEncoding.EncodeToString(mixnetPrivate.PublicKey().Bytes()),
	); err != nil {
		return fmt.Errorf("write provision result: %w", err)
	}
	return nil
}

func readInput(path string) ([]byte, error) {
	// #nosec G304 -- paths are explicit local operator inputs, not remote data.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read input %q: %w", path, err)
	}
	return data, nil
}

func readJSON(path string, target any) error {
	data, err := readInput(path)
	if err != nil {
		return err
	}
	defer zero(data)
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("JSON file contains trailing data")
	}
	return nil
}

func writeNewPrivateFile(path string, data []byte) error {
	// #nosec G304 -- the destination path is explicitly selected by the local operator.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create bundle file: %w", err)
	}
	removePartial := func() {
		_ = file.Close()
		_ = os.Remove(path)
	}
	if err := file.Chmod(0600); err != nil {
		removePartial()
		return fmt.Errorf("set bundle file permissions: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		removePartial()
		return fmt.Errorf("write bundle file: %w", err)
	}
	if err := file.Sync(); err != nil {
		removePartial()
		return fmt.Errorf("sync bundle file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close bundle file: %w", err)
	}
	return nil
}

func clearPQCIdentity(identity *provisioning.PQCIdentity) {
	identity.X25519PrivateB64 = ""
	identity.MLKEM768SeedB64 = ""
	identity.Ed25519PrivateB64 = ""
	identity.MLDSA65SeedB64 = ""
}

func zero(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
