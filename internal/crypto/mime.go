package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/smallstep/pkcs7"
)

const (
	pqcSignatureMediaType         = "application/vnd.resil.pqc-sig"
	pkcs7SignatureMediaType       = "application/pkcs7-signature"
	pqcSignatureMagic             = "RSL-PQSIG2"
	maxBroadcastMIMEBytes         = 16 << 20
	broadcastPartContentType      = "text/plain; charset=utf-8"
	broadcastPartTransferEncoding = "8bit"
)

func BuildBroadcastMIME(message []byte, signature BroadcastSignature) (string, []byte, error) {
	if err := validateBroadcastMessage(message); err != nil {
		return "", nil, err
	}
	switch signature.CipherSuiteID {
	case SuiteV1ClassicalSMIME, SuiteV2HybridPQC:
	default:
		return "", nil, fmt.Errorf("%w: %q", ErrUnknownSuite, signature.CipherSuiteID)
	}
	if len(signature.PKCS7Signature) == 0 {
		return "", nil, ErrInvalidSignature
	}
	canonicalMessage := canonicalBroadcastMessage(message)
	signedContentType, signedBody, err := buildMultipartSigned(canonicalMessage, signature.PKCS7Signature)
	if err != nil {
		return "", nil, err
	}
	if signature.CipherSuiteID == SuiteV1ClassicalSMIME {
		return signedContentType, signedBody, nil
	}
	if signature.CipherSuiteID != SuiteV2HybridPQC {
		return "", nil, ErrUnknownSuite
	}
	if len(signature.Ed25519Signature) != 64 || len(signature.MLDSASignature) != mldsa65.SignatureSize {
		return "", nil, ErrInvalidSignature
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	signedPartHeader := make(textproto.MIMEHeader)
	signedPartHeader.Set("Content-Type", signedContentType)
	part, err := writer.CreatePart(signedPartHeader)
	if err != nil {
		return "", nil, fmt.Errorf("create signed MIME part: %w", err)
	}
	if _, err := part.Write(signedBody); err != nil {
		return "", nil, fmt.Errorf("write signed MIME part: %w", err)
	}

	pqcHeader := make(textproto.MIMEHeader)
	pqcHeader.Set("Content-Type", pqcSignatureMediaType)
	pqcHeader.Set("Content-Transfer-Encoding", "base64")
	pqcPart, err := writer.CreatePart(pqcHeader)
	if err != nil {
		return "", nil, fmt.Errorf("create PQC signature part: %w", err)
	}
	var hybridSignature bytes.Buffer
	if err := writeHybridSignature(&hybridSignature, signature); err != nil {
		return "", nil, err
	}
	if err := writeBase64MIME(pqcPart, hybridSignature.Bytes()); err != nil {
		return "", nil, fmt.Errorf("encode PQC signature attachment: %w", err)
	}
	if err := writer.Close(); err != nil {
		return "", nil, fmt.Errorf("finish broadcast MIME: %w", err)
	}

	contentType := mime.FormatMediaType("multipart/mixed", map[string]string{
		"boundary": writer.Boundary(),
	})
	return contentType, body.Bytes(), nil
}

func ParseBroadcastMIME(contentType string, body []byte) ([]byte, BroadcastSignature, error) {
	if len(body) > maxBroadcastMIMEBytes {
		return nil, BroadcastSignature{}, fmt.Errorf("%w: MIME input exceeds size limit", ErrTamperedContent)
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, BroadcastSignature{}, fmt.Errorf("%w: invalid MIME content type", ErrTamperedContent)
	}

	switch strings.ToLower(mediaType) {
	case "multipart/signed":
		message, encodedSignature, fingerprint, err := parseMultipartSigned(contentType, body)
		if err != nil {
			return nil, BroadcastSignature{}, err
		}
		return message, BroadcastSignature{
			CipherSuiteID:     SuiteV1ClassicalSMIME,
			SignerFingerprint: fingerprint,
			PKCS7Signature:    encodedSignature,
		}, nil
	case "multipart/mixed":
		boundary := params["boundary"]
		if boundary == "" {
			return nil, BroadcastSignature{}, ErrTamperedContent
		}
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		signedPart, err := reader.NextPart()
		if err != nil {
			return nil, BroadcastSignature{}, fmt.Errorf("%w: missing signed MIME part", ErrTamperedContent)
		}
		signedContentType := signedPart.Header.Get("Content-Type")
		signedBody, err := readMIMEPart(signedPart, maxBroadcastMIMEBytes)
		if err != nil {
			return nil, BroadcastSignature{}, err
		}
		message, encodedSignature, _, err := parseMultipartSigned(signedContentType, signedBody)
		if err != nil {
			return nil, BroadcastSignature{}, err
		}

		pqcPart, err := reader.NextPart()
		if err != nil {
			return nil, BroadcastSignature{}, fmt.Errorf("%w: missing PQC signature attachment", ErrTamperedContent)
		}
		pqcMediaType, _, err := mime.ParseMediaType(pqcPart.Header.Get("Content-Type"))
		if err != nil || !strings.EqualFold(pqcMediaType, pqcSignatureMediaType) {
			return nil, BroadcastSignature{}, fmt.Errorf("%w: invalid PQC signature media type", ErrTamperedContent)
		}
		attachment, err := readEncodedMIMEPart(pqcPart, 2*mldsa65.SignatureSize+256)
		if err != nil {
			return nil, BroadcastSignature{}, err
		}
		if _, err := reader.NextPart(); !errors.Is(err, io.EOF) {
			return nil, BroadcastSignature{}, fmt.Errorf("%w: unexpected MIME part", ErrTamperedContent)
		}

		signature, err := parseHybridSignature(attachment)
		if err != nil {
			return nil, BroadcastSignature{}, err
		}
		signature.PKCS7Signature = encodedSignature
		return message, signature, nil
	default:
		return nil, BroadcastSignature{}, fmt.Errorf("%w: unsupported MIME media type %q", ErrTamperedContent, mediaType)
	}
}

func buildMultipartSigned(message, signature []byte) (string, []byte, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	contentHeader := make(textproto.MIMEHeader)
	contentHeader.Set("Content-Type", broadcastPartContentType)
	contentHeader.Set("Content-Transfer-Encoding", broadcastPartTransferEncoding)
	contentPart, err := writer.CreatePart(contentHeader)
	if err != nil {
		return "", nil, fmt.Errorf("create clear-signed content part: %w", err)
	}
	if _, err := contentPart.Write(message); err != nil {
		return "", nil, fmt.Errorf("write clear-signed content: %w", err)
	}

	signatureHeader := make(textproto.MIMEHeader)
	signatureHeader.Set("Content-Type", pkcs7SignatureMediaType+`; name="smime.p7s"`)
	signatureHeader.Set("Content-Transfer-Encoding", "base64")
	signatureHeader.Set("Content-Disposition", `attachment; filename="smime.p7s"`)
	signaturePart, err := writer.CreatePart(signatureHeader)
	if err != nil {
		return "", nil, fmt.Errorf("create PKCS#7 signature part: %w", err)
	}
	if err := writeBase64MIME(signaturePart, signature); err != nil {
		return "", nil, fmt.Errorf("encode PKCS#7 signature: %w", err)
	}
	if err := writer.Close(); err != nil {
		return "", nil, fmt.Errorf("finish multipart/signed: %w", err)
	}

	contentType := mime.FormatMediaType("multipart/signed", map[string]string{
		"boundary": writer.Boundary(),
		"micalg":   "sha-256",
		"protocol": pkcs7SignatureMediaType,
	})
	return contentType, body.Bytes(), nil
}

func parseMultipartSigned(contentType string, body []byte) ([]byte, []byte, Fingerprint, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "multipart/signed") ||
		!strings.EqualFold(params["protocol"], pkcs7SignatureMediaType) ||
		!strings.EqualFold(params["micalg"], "sha-256") ||
		params["boundary"] == "" {
		return nil, nil, Fingerprint{}, fmt.Errorf("%w: invalid multipart/signed parameters", ErrTamperedContent)
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	contentPart, err := reader.NextPart()
	if err != nil {
		return nil, nil, Fingerprint{}, fmt.Errorf("%w: missing clear-signed part", ErrTamperedContent)
	}
	content, err := readMIMEPart(contentPart, maxBroadcastMIMEBytes)
	if err != nil {
		return nil, nil, Fingerprint{}, err
	}
	if !utf8.Valid(content) {
		return nil, nil, Fingerprint{}, ErrTamperedContent
	}
	partMediaType, partParams, err := mime.ParseMediaType(contentPart.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(partMediaType, "text/plain") ||
		!strings.EqualFold(partParams["charset"], "utf-8") ||
		!strings.EqualFold(contentPart.Header.Get("Content-Transfer-Encoding"), broadcastPartTransferEncoding) {
		return nil, nil, Fingerprint{}, fmt.Errorf("%w: unsupported clear-signed content part", ErrTamperedContent)
	}
	content = canonicalBroadcastMessage(content)
	signaturePart, err := reader.NextPart()
	if err != nil {
		return nil, nil, Fingerprint{}, fmt.Errorf("%w: missing PKCS#7 signature part", ErrTamperedContent)
	}
	parsedSignatureType, _, err := mime.ParseMediaType(signaturePart.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(parsedSignatureType, pkcs7SignatureMediaType) {
		return nil, nil, Fingerprint{}, fmt.Errorf("%w: invalid PKCS#7 signature media type", ErrTamperedContent)
	}
	encodedSignature, err := readEncodedMIMEPart(signaturePart, maxBroadcastMIMEBytes)
	if err != nil {
		return nil, nil, Fingerprint{}, err
	}
	if _, err := reader.NextPart(); !errors.Is(err, io.EOF) {
		return nil, nil, Fingerprint{}, fmt.Errorf("%w: multipart/signed must have exactly two parts", ErrTamperedContent)
	}
	parsed, err := pkcs7.Parse(encodedSignature)
	if err != nil || parsed.GetOnlySigner() == nil || len(parsed.Content) != 0 {
		return nil, nil, Fingerprint{}, fmt.Errorf("%w: invalid PKCS#7 signer", ErrTamperedContent)
	}
	fingerprint, err := CertificateFingerprint(parsed.GetOnlySigner())
	if err != nil {
		return nil, nil, Fingerprint{}, err
	}
	return content, encodedSignature, fingerprint, nil
}

func classicalSignedEntity(message []byte) []byte {
	entity := []byte(
		"Content-Transfer-Encoding: 8bit\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n\r\n",
	)
	return append(entity, canonicalBroadcastMessage(message)...)
}

func canonicalBroadcastMessage(message []byte) []byte {
	canonical := make([]byte, 0, len(message)+8)
	for i := 0; i < len(message); i++ {
		switch message[i] {
		case '\r':
			canonical = append(canonical, '\r', '\n')
			if i+1 < len(message) && message[i+1] == '\n' {
				i++
			}
		case '\n':
			canonical = append(canonical, '\r', '\n')
		default:
			canonical = append(canonical, message[i])
		}
	}
	return canonical
}

func validateBroadcastMessage(message []byte) error {
	if len(message) > maxBroadcastMIMEBytes || !utf8.Valid(message) {
		return ErrInvalidMessage
	}
	return nil
}

func writeHybridSignature(writer io.Writer, signature BroadcastSignature) error {
	if len(signature.Ed25519Signature) != 64 ||
		len(signature.MLDSASignature) != mldsa65.SignatureSize ||
		len(signature.MLDSASignature) > 65535 {
		return ErrInvalidSignature
	}
	if _, err := io.WriteString(writer, pqcSignatureMagic); err != nil {
		return err
	}
	if _, err := writer.Write(signature.SignerFingerprint[:]); err != nil {
		return err
	}
	if _, err := writer.Write(signature.Ed25519Signature); err != nil {
		return err
	}
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(signature.MLDSASignature)))
	if _, err := writer.Write(length[:]); err != nil {
		return err
	}
	_, err := writer.Write(signature.MLDSASignature)
	return err
}

func parseHybridSignature(encoded []byte) (BroadcastSignature, error) {
	minimum := len(pqcSignatureMagic) + 32 + 64 + 2
	if len(encoded) < minimum || string(encoded[:len(pqcSignatureMagic)]) != pqcSignatureMagic {
		return BroadcastSignature{}, fmt.Errorf("%w: invalid PQC signature attachment", ErrTamperedContent)
	}
	offset := len(pqcSignatureMagic)
	fingerprint, err := FingerprintFromBytes(encoded[offset : offset+32])
	if err != nil {
		return BroadcastSignature{}, err
	}
	offset += 32
	edSignature := append([]byte(nil), encoded[offset:offset+64]...)
	offset += 64
	signatureLength := int(binary.BigEndian.Uint16(encoded[offset : offset+2]))
	offset += 2
	if signatureLength != mldsa65.SignatureSize || len(encoded)-offset != signatureLength {
		return BroadcastSignature{}, fmt.Errorf("%w: invalid ML-DSA signature length", ErrTamperedContent)
	}
	return BroadcastSignature{
		CipherSuiteID:     SuiteV2HybridPQC,
		SignerFingerprint: fingerprint,
		Ed25519Signature:  edSignature,
		MLDSASignature:    append([]byte(nil), encoded[offset:]...),
	}, nil
}

func readEncodedMIMEPart(part *multipart.Part, maxBytes int64) ([]byte, error) {
	if !strings.EqualFold(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding")), "base64") {
		return nil, fmt.Errorf("%w: signature part must use base64 transfer encoding", ErrTamperedContent)
	}
	maxEncodedBytes := 2*maxBytes + 16
	encoded, err := io.ReadAll(io.LimitReader(part, maxEncodedBytes+1))
	if err != nil || int64(len(encoded)) > maxEncodedBytes {
		return nil, fmt.Errorf("%w: invalid or oversized signature part", ErrTamperedContent)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	if err != nil || int64(len(decoded)) > maxBytes {
		return nil, fmt.Errorf("%w: invalid or oversized signature part", ErrTamperedContent)
	}
	return decoded, nil
}

func writeBase64MIME(writer io.Writer, data []byte) error {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(data)))
	base64.StdEncoding.Encode(encoded, data)
	for start := 0; start < len(encoded); start += 76 {
		if start > 0 {
			if _, err := io.WriteString(writer, "\r\n"); err != nil {
				return err
			}
		}
		end := start + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		if _, err := writer.Write(encoded[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func readMIMEPart(part *multipart.Part, maxBytes int64) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(part, maxBytes+1))
	if err != nil || int64(len(content)) > maxBytes {
		return nil, fmt.Errorf("%w: invalid or oversized MIME part", ErrTamperedContent)
	}
	return content, nil
}
