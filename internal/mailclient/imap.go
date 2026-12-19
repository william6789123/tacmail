package mailclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/textproto"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

var ErrIMAPPollFailed = errors.New("mailclient: one or more IMAP accounts could not be polled")

const (
	defaultMaxIMAPMessageBytes int64 = 20 << 20
	defaultMaxIMAPHeaderBytes  int64 = 64 << 10
)

type IMAPSyncStore interface {
	GetIMAPLastUID(context.Context, string, string) (uint32, error)
	SetIMAPLastUID(context.Context, string, string, uint32) error
}

type IMAPPollerOptions struct {
	PollInterval    time.Duration
	MaxMessageBytes int64
	MaxHeaderBytes  int64
	OnError         func(error)
	OnSuccess       func()
}

type IMAPPoller struct {
	accounts []Account
	store    IMAPSyncStore
	handler  MailProcessor
	options  IMAPPollerOptions
	pollMu   sync.Mutex
}

func NewIMAPPoller(
	accounts []Account,
	store IMAPSyncStore,
	handler MailProcessor,
	options IMAPPollerOptions,
) (*IMAPPoller, error) {
	if len(accounts) == 0 || store == nil || handler == nil {
		return nil, errors.New("mailclient: IMAP accounts, sync state, and Processor are required")
	}
	if options.PollInterval <= 0 {
		options.PollInterval = 30 * time.Second
	}
	if options.MaxMessageBytes <= 0 {
		options.MaxMessageBytes = defaultMaxIMAPMessageBytes
	}
	if options.MaxHeaderBytes <= 0 {
		options.MaxHeaderBytes = defaultMaxIMAPHeaderBytes
	}
	copied := make([]Account, len(accounts))
	seen := make(map[string]struct{}, len(accounts))
	for index, account := range accounts {
		if err := validateAccount(account); err != nil {
			return nil, fmt.Errorf("%w: invalid IMAP account", ErrInvalidAccount)
		}
		if _, ok := seen[account.ID]; ok {
			return nil, ErrInvalidAccount
		}
		seen[account.ID] = struct{}{}
		if account.IMAPMailbox == "" {
			account.IMAPMailbox = "INBOX"
		}
		if account.IMAPTLSConfig != nil {
			account.IMAPTLSConfig = account.IMAPTLSConfig.Clone()
		}
		copied[index] = account
	}
	return &IMAPPoller{
		accounts: copied,
		store:    store,
		handler:  handler,
		options:  options,
	}, nil
}

func (p *IMAPPoller) Run(ctx context.Context) error {
	if p == nil || ctx == nil {
		return errors.New("mailclient: IMAP poller and context are required")
	}
	ticker := time.NewTicker(p.options.PollInterval)
	defer ticker.Stop()
	for {
		if err := p.PollOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if p.options.OnError == nil {
				return err
			}
			p.options.OnError(err)
		} else if p.options.OnSuccess != nil {
			p.options.OnSuccess()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (p *IMAPPoller) PollOnce(ctx context.Context) error {
	if p == nil || ctx == nil {
		return errors.New("mailclient: IMAP poller and context are required")
	}
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	failed := false
	for _, account := range p.accounts {
		if err := p.pollAccount(ctx, account); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed = true
		}
	}
	if failed {
		return ErrIMAPPollFailed
	}
	return nil
}

func (p *IMAPPoller) pollAccount(ctx context.Context, account Account) error {
	accountContext, cancel := context.WithTimeout(ctx, account.DialTimeout)
	defer cancel()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if account.IMAPTLSConfig != nil {
		tlsConfig = account.IMAPTLSConfig.Clone()
		if tlsConfig.MinVersion < tls.VersionTLS12 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}
	host, _, err := net.SplitHostPort(account.IMAPHostPort)
	if err != nil {
		return ErrIMAPPollFailed
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}
	client, err := imapclient.DialTLS(account.IMAPHostPort, &imapclient.Options{
		TLSConfig: tlsConfig,
		Dialer:    &net.Dialer{Timeout: account.DialTimeout},
	})
	if err != nil {
		return ErrIMAPPollFailed
	}
	stopClose := context.AfterFunc(accountContext, func() {
		_ = client.Close()
	})
	defer func() {
		stopClose()
		_ = client.Close()
	}()
	if err := client.Login(account.Username, account.Password).Wait(); err != nil {
		return ErrIMAPPollFailed
	}
	selected, err := client.Select(account.IMAPMailbox, &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return ErrIMAPPollFailed
	}
	lastUID, err := p.store.GetIMAPLastUID(accountContext, account.ID, account.IMAPMailbox)
	if err != nil {
		return err
	}
	if selected.UIDNext <= 1 || lastUID >= uint32(selected.UIDNext-1) {
		return nil
	}
	startUID := imap.UID(lastUID) + 1
	endUID := selected.UIDNext - 1
	var uidSet imap.UIDSet
	uidSet.AddRange(startUID, endUID)
	searchData, err := client.UIDSearch(&imap.SearchCriteria{
		UID: []imap.UIDSet{uidSet},
	}, nil).Wait()
	if err != nil {
		return ErrIMAPPollFailed
	}
	uids := searchData.AllUIDs()
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })

	headerSection := &imap.FetchItemBodySection{
		Specifier:    imap.PartSpecifierHeader,
		HeaderFields: []string{ChannelHeader, TrackHeader, "Content-Type"},
		Peek:         true,
	}
	for _, uid := range uids {
		if uid <= imap.UID(lastUID) {
			continue
		}
		headers, messageSize, err := fetchSection(client, uid, headerSection, p.options.MaxHeaderBytes)
		if err != nil {
			return ErrIMAPPollFailed
		}
		parsedHeader, parseErr := parseFetchedHeader(headers)
		channelCandidate := IsChannelMessage(parsedHeader)
		if parseErr != nil && (looksLikeChannelHeader(headers) ||
			int64(len(headers)) >= p.options.MaxHeaderBytes) {
			channelCandidate = true
		}
		if !channelCandidate {
			if err := p.store.SetIMAPLastUID(accountContext, account.ID, account.IMAPMailbox, uint32(uid)); err != nil {
				return err
			}
			lastUID = uint32(uid)
			continue
		}
		if messageSize > p.options.MaxMessageBytes {
			if err := p.handler.QuarantineMail(
				accountContext,
				account.ID,
				account.IMAPMailbox,
				headers,
				errors.New("IMAP message exceeds configured size limit; only bounded channel headers were retrieved"),
			); err != nil {
				return fmt.Errorf("%w: oversized message quarantine failed", ErrIMAPPollFailed)
			}
			if err := p.store.SetIMAPLastUID(accountContext, account.ID, account.IMAPMailbox, uint32(uid)); err != nil {
				return err
			}
			lastUID = uint32(uid)
			continue
		}

		fullSection := &imap.FetchItemBodySection{Peek: true}
		raw, _, err := fetchSection(client, uid, fullSection, 0)
		if err != nil {
			return ErrIMAPPollFailed
		}
		if raw == nil {
			if err := p.store.SetIMAPLastUID(accountContext, account.ID, account.IMAPMailbox, uint32(uid)); err != nil {
				return err
			}
			lastUID = uint32(uid)
			continue
		}
		if len(raw) > 0 {
			if err := p.handler.ProcessMail(accountContext, account.ID, account.IMAPMailbox, raw); err != nil {
				return fmt.Errorf("%w: message Processor failed", ErrIMAPPollFailed)
			}
		}
		if err := p.store.SetIMAPLastUID(accountContext, account.ID, account.IMAPMailbox, uint32(uid)); err != nil {
			return err
		}
		lastUID = uint32(uid)
	}
	return nil
}

func fetchSection(
	client *imapclient.Client,
	uid imap.UID,
	section *imap.FetchItemBodySection,
	maxBytes int64,
) ([]byte, int64, error) {
	sectionCopy := *section
	if maxBytes > 0 {
		sectionCopy.Partial = &imap.SectionPartial{Size: maxBytes}
	}
	options := &imap.FetchOptions{
		UID:         true,
		RFC822Size:  true,
		BodySection: []*imap.FetchItemBodySection{&sectionCopy},
	}
	messages, err := client.Fetch(imap.UIDSetNum(uid), options).Collect()
	if err != nil {
		return nil, 0, err
	}
	if len(messages) == 0 {
		return nil, 0, nil
	}
	body := messages[0].FindBodySection(&sectionCopy)
	if body == nil || len(body) == 0 {
		return nil, 0, errors.New("IMAP FETCH omitted the requested message section")
	}
	return append([]byte(nil), body...), messages[0].RFC822Size, nil
}

func parseFetchedHeader(raw []byte) (mail.Header, error) {
	reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	header, err := reader.ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	return mail.Header(header), nil
}

func looksLikeChannelHeader(raw []byte) bool {
	header := strings.ToLower(string(raw))
	return strings.Contains(header, strings.ToLower(ChannelHeader)+":") ||
		strings.Contains(header, "content-type: multipart/signed") ||
		strings.Contains(header, "content-type: application/pkcs7-mime") ||
		strings.Contains(header, "content-type: application/x-pkcs7-mime")
}
