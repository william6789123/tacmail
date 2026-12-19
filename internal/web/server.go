package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/william6789123/tacmail/internal/mailclient"
	"github.com/william6789123/tacmail/internal/provisioning"
	"github.com/william6789123/tacmail/internal/storage"
)

const (
	sessionCookieName = "tacmail_session"
	sessionMaxAge     = 8 * time.Hour
	loginLockDuration = 5 * time.Minute
	messageLimit      = 500
)

var (
	ErrInvalidConfig = errors.New("web: invalid local UI configuration")
	ErrNonLoopback   = errors.New("web: only loopback addresses are allowed")

	sessionTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

//go:embed templates/*.html static/*
var embeddedFiles embed.FS

type DashboardStore interface {
	ListBroadcasts(context.Context, int) ([]storage.Message, error)
	CountOutbox(context.Context) (int, error)
	CountQuarantine(context.Context) (int, error)
}

type PrivateRelayRuntime interface {
	Active() bool
	Recipients() []string
	ForwardFailures() uint64
	Activate(provisioning.BundleV2) error
	QueueG2G(context.Context, string, []byte) (string, error)
}

type Config struct {
	Store            *storage.Store
	PrivateRelay     PrivateRelayRuntime
	Mailboxes        MailboxRuntime
	SessionTTL       time.Duration
	ProvisioningPath string
}

type Server struct {
	store            *storage.Store
	privateRelay     PrivateRelayRuntime
	mailboxes        MailboxRuntime
	provisioningPath string
	sessionTTL       time.Duration
	templates        *template.Template
	static           http.Handler

	mu                sync.Mutex
	sessions          map[string]session
	failedLoginCount  int
	loginBlockedUntil time.Time
	mailConfigError   bool
	mailChannelPolicy mailclient.ChannelPolicy
	mailAccounts      []mailclient.Account
}

type session struct {
	csrfToken     string
	expiresAt     time.Time
	authenticated bool
}

type pageData struct {
	Title           string
	Active          string
	CSRFToken       string
	Error           string
	Announcements   []announcement
	QueueCount      int
	QuarantineCount int
	SetupComplete   bool
	SetupEnabled    bool
	BundleActive    bool
	G2GEnabled      bool
	Recipients      []string
	MessageID       string
	ForwardFailures uint64
	MailReady       bool
	MailAccounts    []mailboxAccountView
	MailStatus      mailclient.WorkerStatus
	MailQueuedCount int
	MailSentCount   int
	MailFailedCount int
	MailTestID      string
	MailTestStatus  string
	ChannelPolicy   mailclient.ChannelPolicy
	G2GUsesMailbox  bool
	MailConfigError bool
}

type announcement struct {
	CreatedAt string
	Body      string
	Inactive  bool
	Status    string
}

type MailboxRuntime interface {
	ConfigureMailboxes([]mailclient.Account, mailclient.ChannelPolicy) error
	QueueMailboxTest(context.Context, string) (string, error)
	QueueG2GMail(context.Context, string, []byte, mailclient.PrivateTunnelProtection) (string, error)
	PollMailbox(context.Context) error
	MailboxWorkerStatus() mailclient.WorkerStatus
	SupportsCMSMail() bool
}

type mailboxAccountView struct {
	ID           string
	EmailAddress string
	SMTPHostPort string
	SMTPMode     string
	IMAPHostPort string
	IMAPMailbox  string
	Username     string
	DialTimeout  int
	DailyQuota   int
}

func New(config Config) (*Server, error) {
	if config.Store == nil {
		return nil, ErrInvalidConfig
	}
	if config.SessionTTL == 0 {
		config.SessionTTL = 30 * time.Minute
	}
	if config.SessionTTL < time.Minute || config.SessionTTL > sessionMaxAge {
		return nil, ErrInvalidConfig
	}

	parsedTemplates, err := template.ParseFS(embeddedFiles, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("web: parse embedded templates: %w", err)
	}
	staticFiles, err := fs.Sub(embeddedFiles, "static")
	if err != nil {
		return nil, fmt.Errorf("web: load embedded static files: %w", err)
	}

	return &Server{
		store:            config.Store,
		privateRelay:     config.PrivateRelay,
		mailboxes:        config.Mailboxes,
		provisioningPath: config.ProvisioningPath,
		sessionTTL:       config.SessionTTL,
		templates:        parsedTemplates,
		static:           http.StripPrefix("/static/", http.FileServer(http.FS(staticFiles))),
		sessions:         make(map[string]session),
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if !isLoopbackHost(r.Host) {
		http.Error(w, "此介面僅接受本機連線。", http.StatusForbidden)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/static/") {
		s.static.ServeHTTP(w, r)
		return
	}

	switch r.URL.Path {
	case "/":
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case "/login":
		s.login(w, r)
	case "/register":
		s.register(w, r)
	case "/logout":
		s.logout(w, r)
	case "/broadcasts":
		s.broadcasts(w, r)
	case "/g2g":
		s.g2g(w, r)
	case "/g2g/send":
		s.sendG2G(w, r)
	case "/status":
		s.status(w, r)
	case "/setup":
		s.setup(w, r)
	case "/mailboxes":
		s.mailboxesPage(w, r)
	case "/mailboxes/save":
		s.saveMailboxes(w, r)
	case "/mailboxes/test":
		s.sendMailboxTest(w, r)
	case "/mailboxes/poll":
		s.pollMailbox(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) ListenAndServe(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("web: invalid listen address: %w", err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return ErrNonLoopback
	}
	server := &http.Server{
		Addr:              address,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	err = server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, err := s.store.GetLocalOperator(r.Context()); errors.Is(err, storage.ErrLocalOperatorNotFound) {
			http.Redirect(w, r, "/register", http.StatusSeeOther)
			return
		} else if err != nil {
			s.internalError(w, "read local account", err)
			return
		}
		if current, ok := s.getSession(r); ok && current.authenticated {
			http.Redirect(w, r, "/broadcasts", http.StatusSeeOther)
			return
		}
		current, cookie, err := s.ensureSession(r)
		if err != nil {
			s.internalError(w, "create login session", err)
			return
		}
		if cookie != nil {
			http.SetCookie(w, cookie)
		}
		s.render(w, "login", pageData{Title: "本機登入", CSRFToken: current.csrfToken})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "登入資料格式無效。", http.StatusBadRequest)
			return
		}
		current, ok := s.getSession(r)
		if !ok || current.authenticated || !s.validCSRF(r, current) || !sameOrigin(r) {
			http.Error(w, "登入請求已拒絕。", http.StatusForbidden)
			return
		}
		if s.isLoginBlocked() {
			http.Error(w, "登入暫時受限，請稍後重試。", http.StatusTooManyRequests)
			return
		}
		operator, operatorErr := s.store.GetLocalOperator(r.Context())
		valid := false
		var configKey []byte
		if operatorErr == nil {
			passwordValid := verifyLocalPassword(operator, r.Form.Get("password"))
			usernameValid := subtle.ConstantTimeCompare(
				[]byte(operator.Username),
				[]byte(r.Form.Get("username")),
			) == 1
			valid = passwordValid && usernameValid
			if valid {
				configKey = deriveMailboxConfigKey(operator, r.Form.Get("password"))
			}
			clearLocalOperator(&operator)
		}
		if !valid {
			clear(configKey)
			blocked := s.recordFailedLogin()
			status := http.StatusUnauthorized
			message := "帳號或密碼不正確。"
			if blocked {
				status = http.StatusTooManyRequests
				message = "登入失敗次數過多，已鎖定 5 分鐘。"
			}
			s.renderStatus(w, "login", pageData{
				Title:     "本機登入",
				Error:     message,
				CSRFToken: current.csrfToken,
			}, status)
			return
		}
		s.unlockMailboxConfig(r.Context(), configKey)
		clear(configKey)
		s.resetFailedLogins()
		s.deleteSession(r)
		_, cookie, err := s.createSession(true)
		if err != nil {
			s.internalError(w, "create authenticated session", err)
			return
		}
		http.SetCookie(w, cookie)
		destination := "/broadcasts"
		if s.provisioningPath != "" && !s.bundleExists() {
			destination = "/setup"
		} else {
			destination = "/mailboxes"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, err := s.store.GetLocalOperator(r.Context()); err == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		} else if !errors.Is(err, storage.ErrLocalOperatorNotFound) {
			s.internalError(w, "read local account", err)
			return
		}
		current, cookie, err := s.ensureSession(r)
		if err != nil {
			s.internalError(w, "create registration session", err)
			return
		}
		if cookie != nil {
			http.SetCookie(w, cookie)
		}
		s.render(w, "register", pageData{
			Title:     "建立本機管理員",
			CSRFToken: current.csrfToken,
		})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "建立帳號的資料格式無效。", http.StatusBadRequest)
			return
		}
		current, ok := s.getSession(r)
		if !ok || current.authenticated || !s.validCSRF(r, current) || !sameOrigin(r) {
			http.Error(w, "建立帳號的請求已拒絕。", http.StatusForbidden)
			return
		}
		if _, err := s.store.GetLocalOperator(r.Context()); err == nil {
			http.Error(w, "本機管理員帳號已建立。", http.StatusConflict)
			return
		} else if !errors.Is(err, storage.ErrLocalOperatorNotFound) {
			s.internalError(w, "check initial account state", err)
			return
		}
		username := r.Form.Get("username")
		password := r.Form.Get("password")
		if !validUsername(username) || !validLocalPassword(password) ||
			password != r.Form.Get("password_confirm") {
			s.renderStatus(w, "register", pageData{
				Title:     "建立本機管理員",
				CSRFToken: current.csrfToken,
				Error:     "帳號格式無效、密碼不足 12 個字元，或兩次密碼不一致。",
			}, http.StatusBadRequest)
			return
		}
		if err := createLocalOperator(r.Context(), s.store, username, password); err != nil {
			if errors.Is(err, storage.ErrLocalOperatorExists) {
				http.Error(w, "本機管理員帳號已建立。", http.StatusConflict)
				return
			}
			s.internalError(w, "create local account", err)
			return
		}
		s.deleteSession(r)
		_, cookie, err := s.createSession(true)
		if err != nil {
			s.internalError(w, "create authenticated session", err)
			return
		}
		http.SetCookie(w, cookie)
		destination := "/mailboxes"
		if s.provisioningPath != "" && !s.bundleExists() {
			destination = "/setup"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if err := parseCSRFForm(w, r); err != nil {
		http.Error(w, "登出請求格式無效。", http.StatusBadRequest)
		return
	}
	if !s.validCSRF(r, current) || !sameOrigin(r) {
		http.Error(w, "登出請求已拒絕。", http.StatusForbidden)
		return
	}
	s.deleteSession(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) broadcasts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	messages, err := s.store.ListBroadcasts(r.Context(), messageLimit)
	if err != nil {
		s.internalError(w, "read verified broadcasts", err)
		return
	}
	now := time.Now()
	items := make([]announcement, 0, len(messages))
	for _, message := range messages {
		envelope := message.Envelope
		if strings.HasPrefix(envelope.ThreadID, "mail-test:") {
			continue
		}
		item := announcement{
			CreatedAt: envelope.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
			Body:      string(envelope.Body),
		}
		switch {
		case message.SupersededBy != nil:
			item.Inactive = true
			item.Status = "已被取代"
		case !envelope.ExpiresAt.After(now):
			item.Inactive = true
			item.Status = "已過期"
		default:
			item.Status = "簽章已驗證"
		}
		items = append(items, item)
	}
	s.render(w, "broadcasts", pageData{
		Title:         "官方政策公告",
		Active:        "broadcasts",
		CSRFToken:     current.csrfToken,
		Announcements: items,
	})
}

func (s *Server) g2g(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	policy := s.channelPolicy()
	s.render(w, "g2g", pageData{
		Title:          "政府匿名通聯",
		Active:         "g2g",
		CSRFToken:      current.csrfToken,
		G2GEnabled:     s.g2gEnabled(),
		Recipients:     s.privateRelayRecipients(),
		ChannelPolicy:  policy,
		G2GUsesMailbox: policy.G2GDelivery == mailclient.G2GDeliveryMailbox,
	})
}

func (s *Server) sendG2G(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "送出請求格式無效。", http.StatusBadRequest)
		return
	}
	if !s.validCSRF(r, current) || !sameOrigin(r) {
		http.Error(w, "送出請求已拒絕。", http.StatusForbidden)
		return
	}
	if !s.g2gEnabled() {
		http.Error(w, "身分尚未啟用；訊息未送出、未排隊且未保存。", http.StatusServiceUnavailable)
		return
	}
	recipient := r.Form.Get("recipient")
	body := []byte(r.Form.Get("message"))
	policy := s.channelPolicy()
	if len(body) == 0 || len(body) > 2048 || !containsString(s.privateRelayRecipients(), recipient) {
		clear(body)
		s.renderStatus(w, "g2g", pageData{
			Title:          "政府匿名通聯",
			Active:         "g2g",
			CSRFToken:      current.csrfToken,
			G2GEnabled:     true,
			Recipients:     s.privateRelayRecipients(),
			ChannelPolicy:  policy,
			G2GUsesMailbox: policy.G2GDelivery == mailclient.G2GDeliveryMailbox,
			Error:          "請選擇有效收件單位並輸入不超過 2048 位元組的訊息。",
		}, http.StatusBadRequest)
		return
	}
	var messageID string
	var err error
	if policy.G2GDelivery == mailclient.G2GDeliveryMailbox {
		if s.mailboxes == nil {
			err = errors.New("mailbox G2G delivery is unavailable")
		} else {
			messageID, err = s.mailboxes.QueueG2GMail(
				r.Context(),
				recipient,
				body,
				policy.G2GProtection,
			)
		}
	} else {
		messageID, err = s.privateRelay.QueueG2G(r.Context(), recipient, body)
	}
	clear(body)
	if err != nil {
		s.renderStatus(w, "g2g", pageData{
			Title:          "政府匿名通聯",
			Active:         "g2g",
			CSRFToken:      current.csrfToken,
			G2GEnabled:     true,
			Recipients:     s.privateRelayRecipients(),
			ChannelPolicy:  policy,
			G2GUsesMailbox: policy.G2GDelivery == mailclient.G2GDeliveryMailbox,
			Error:          "目前無法安全排入傳送佇列；訊息未送出。",
		}, http.StatusServiceUnavailable)
		return
	}
	s.render(w, "g2g", pageData{
		Title:          "政府匿名通聯",
		Active:         "g2g",
		CSRFToken:      current.csrfToken,
		G2GEnabled:     true,
		Recipients:     s.privateRelayRecipients(),
		ChannelPolicy:  policy,
		G2GUsesMailbox: policy.G2GDelivery == mailclient.G2GDeliveryMailbox,
		MessageID:      messageID,
	})
}

func (s *Server) g2gEnabled() bool {
	return s.privateRelay != nil && s.privateRelay.Active()
}

func (s *Server) privateRelayRecipients() []string {
	if !s.g2gEnabled() {
		return nil
	}
	return s.privateRelay.Recipients()
}

func (s *Server) forwardFailureCount() uint64 {
	if !s.g2gEnabled() {
		return 0
	}
	return s.privateRelay.ForwardFailures()
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	queueCount, err := s.store.CountOutbox(r.Context())
	if err != nil {
		s.internalError(w, "count queued items", err)
		return
	}
	quarantineCount, err := s.store.CountQuarantine(r.Context())
	if err != nil {
		s.internalError(w, "count quarantined items", err)
		return
	}
	s.render(w, "status", pageData{
		Title:           "通道與隔離區",
		Active:          "status",
		CSRFToken:       current.csrfToken,
		QueueCount:      queueCount,
		QuarantineCount: quarantineCount,
		ForwardFailures: s.forwardFailureCount(),
		G2GEnabled:      s.g2gEnabled(),
	})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	if s.provisioningPath == "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		current, ok := s.requireSession(w, r)
		if !ok {
			return
		}
		s.render(w, "setup", pageData{
			Title:         "首次啟用",
			Active:        "setup",
			CSRFToken:     current.csrfToken,
			SetupComplete: s.bundleExists(),
			BundleActive:  s.g2gEnabled(),
		})
	case http.MethodPost:
		current, ok := s.requireSession(w, r)
		if !ok {
			return
		}
		existingBundle := s.bundleExists()
		if existingBundle {
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "解鎖資料格式無效。", http.StatusBadRequest)
				return
			}
		} else {
			r.Body = http.MaxBytesReader(w, r.Body, 21<<20)
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				http.Error(w, "上傳資料無效或超過大小限制。", http.StatusBadRequest)
				return
			}
			if r.MultipartForm != nil {
				defer r.MultipartForm.RemoveAll()
			}
		}
		if !s.validCSRF(r, current) || !sameOrigin(r) {
			http.Error(w, "身分包請求已拒絕。", http.StatusForbidden)
			return
		}
		if existingBundle {
			s.unlockStoredBundle(w, r, current)
			return
		}
		file, _, err := r.FormFile("bundle")
		if err != nil {
			http.Error(w, "請選擇 .resil 身分包。", http.StatusBadRequest)
			return
		}
		defer file.Close()
		encrypted, err := io.ReadAll(io.LimitReader(file, (20<<20)+1))
		if err != nil {
			s.internalError(w, "read uploaded identity bundle", err)
			return
		}
		if len(encrypted) > 20<<20 {
			http.Error(w, "身分包超過大小限制。", http.StatusRequestEntityTooLarge)
			return
		}
		pin := []byte(r.FormValue("pin"))
		bundle, err := provisioning.OpenBundle(encrypted, append([]byte(nil), pin...))
		clear(pin)
		if err != nil {
			http.Error(w, "身分包驗證失敗或無法安全儲存。檔案未匯入。", http.StatusBadRequest)
			return
		}
		defer provisioning.ClearBundleSecrets(&bundle)
		if err := provisioning.ImportBundleFile(
			s.provisioningPath,
			encrypted,
			append([]byte(nil), r.FormValue("pin")...),
		); err != nil {
			http.Error(w, "身分包驗證失敗或無法安全儲存。檔案未匯入。", http.StatusBadRequest)
			return
		}
		if s.privateRelay != nil {
			if err := s.privateRelay.Activate(bundle); err != nil {
				if removeErr := os.Remove(s.provisioningPath); removeErr != nil {
					s.internalError(w, "remove inactive imported bundle", removeErr)
					return
				}
				s.renderStatus(w, "setup", pageData{
					Title:         "首次啟用",
					Active:        "setup",
					CSRFToken:     current.csrfToken,
					SetupComplete: false,
					Error:         "身分包已驗證，但本機執行設定未通過檢查；檔案未保留，服務未啟用。",
				}, http.StatusBadRequest)
				return
			}
		}
		if err := s.activateCachedMailboxes(); err != nil {
			log.Print("web: saved mailbox configuration could not be activated")
		}
		s.render(w, "setup", pageData{
			Title:         "首次啟用",
			Active:        "setup",
			CSRFToken:     current.csrfToken,
			SetupComplete: true,
			G2GEnabled:    s.g2gEnabled(),
			BundleActive:  s.g2gEnabled(),
		})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

func (s *Server) unlockStoredBundle(w http.ResponseWriter, r *http.Request, current session) {
	if s.g2gEnabled() {
		http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
		return
	}
	// #nosec G304 G703 -- this path is set by local node configuration, not remote input.
	encrypted, err := os.ReadFile(s.provisioningPath)
	if err != nil {
		s.internalError(w, "read stored encrypted identity bundle", err)
		return
	}
	if len(encrypted) > 20<<20 {
		http.Error(w, "身分包超過大小限制。", http.StatusRequestEntityTooLarge)
		return
	}
	pin := []byte(r.FormValue("pin"))
	bundle, err := provisioning.OpenBundle(encrypted, pin)
	clear(pin)
	if err != nil {
		s.renderStatus(w, "setup", pageData{
			Title:         "首次啟用",
			Active:        "setup",
			CSRFToken:     current.csrfToken,
			SetupComplete: true,
			BundleActive:  false,
			Error:         "身分包 PIN 錯誤或檔案驗證失敗；節點未啟用。",
		}, http.StatusBadRequest)
		return
	}
	defer provisioning.ClearBundleSecrets(&bundle)
	if s.privateRelay == nil {
		s.renderStatus(w, "setup", pageData{
			Title:         "首次啟用",
			Active:        "setup",
			CSRFToken:     current.csrfToken,
			SetupComplete: true,
			Error:         "本機節點 runtime 尚未設定；身分包未啟用。",
		}, http.StatusServiceUnavailable)
		return
	}
	if err := s.privateRelay.Activate(bundle); err != nil {
		s.renderStatus(w, "setup", pageData{
			Title:         "首次啟用",
			Active:        "setup",
			CSRFToken:     current.csrfToken,
			SetupComplete: true,
			Error:         "身分包有效，但本機 runtime 無法啟用；檔案仍安全保留。",
		}, http.StatusBadRequest)
		return
	}
	if err := s.activateCachedMailboxes(); err != nil {
		log.Print("web: saved mailbox configuration could not be activated")
	}
	s.render(w, "setup", pageData{
		Title:         "首次啟用",
		Active:        "setup",
		CSRFToken:     current.csrfToken,
		SetupComplete: true,
		G2GEnabled:    s.g2gEnabled(),
		BundleActive:  s.g2gEnabled(),
	})
}

func (s *Server) bundleExists() bool {
	if s.provisioningPath == "" {
		return false
	}
	info, err := os.Lstat(s.provisioningPath)
	return err == nil && info.Mode().IsRegular()
}

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (session, bool) {
	current, ok := s.getSession(r)
	if !ok || !current.authenticated {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return session{}, false
	}
	return current, true
}

func (s *Server) ensureSession(r *http.Request) (session, *http.Cookie, error) {
	if current, ok := s.getSession(r); ok {
		return current, nil, nil
	}
	current, cookie, err := s.createSession(false)
	if err != nil {
		return session{}, nil, err
	}
	return current, cookie, nil
}

func (s *Server) createSession(authenticated bool) (session, *http.Cookie, error) {
	sessionID, err := randomToken()
	if err != nil {
		return session{}, nil, err
	}
	csrfToken, err := randomToken()
	if err != nil {
		return session{}, nil, err
	}
	now := time.Now()
	current := session{
		csrfToken:     csrfToken,
		expiresAt:     now.Add(s.sessionTTL),
		authenticated: authenticated,
	}
	s.mu.Lock()
	s.sessions[sessionID] = current
	s.mu.Unlock()
	return current, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Expires:  current.expiresAt,
	}, nil
}

func (s *Server) getSession(r *http.Request) (session, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || !sessionTokenPattern.MatchString(cookie.Value) {
		return session{}, false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[cookie.Value]
	if !ok {
		return session{}, false
	}
	if !current.expiresAt.After(now) {
		delete(s.sessions, cookie.Value)
		return session{}, false
	}
	current.expiresAt = now.Add(s.sessionTTL)
	s.sessions[cookie.Value] = current
	return current, true
}

func (s *Server) deleteSession(r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return
	}
	s.mu.Lock()
	delete(s.sessions, cookie.Value)
	s.mu.Unlock()
}

func (s *Server) validCSRF(r *http.Request, current session) bool {
	token := r.Form.Get("csrf")
	if !sessionTokenPattern.MatchString(token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(current.csrfToken), []byte(token)) == 1
}

func (s *Server) isLoginBlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.loginBlockedUntil)
}

func (s *Server) recordFailedLogin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failedLoginCount++
	if s.failedLoginCount < 5 {
		return false
	}
	s.failedLoginCount = 0
	s.loginBlockedUntil = time.Now().Add(loginLockDuration)
	return true
}

func (s *Server) resetFailedLogins() {
	s.mu.Lock()
	s.failedLoginCount = 0
	s.loginBlockedUntil = time.Time{}
	s.mu.Unlock()
}

func (s *Server) render(w http.ResponseWriter, name string, data pageData) {
	s.renderStatus(w, name, data, http.StatusOK)
}

func (s *Server) renderStatus(w http.ResponseWriter, name string, data pageData, status int) {
	data.SetupEnabled = s.provisioningPath != ""
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := s.templates.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("web: render %s page: %v", name, err)
	}
}

func (s *Server) internalError(w http.ResponseWriter, operation string, err error) {
	log.Printf("web: %s: %q", operation, err.Error())
	http.Error(w, "目前無法讀取資料，請稍後重試。", http.StatusInternalServerError)
}

func randomToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func sameOrigin(r *http.Request) bool {
	value := r.Header.Get("Origin")
	if value == "null" {
		return strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "same-origin") && isLoopbackHost(r.Host)
	}
	if value == "" {
		value = r.Header.Get("Referer")
	}
	origin, err := url.Parse(value)
	if err != nil || origin.Host == "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return strings.EqualFold(origin.Scheme, scheme) &&
		strings.EqualFold(origin.Host, r.Host) &&
		isLoopbackHost(origin.Hostname())
}

func isLoopbackHost(host string) bool {
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseCSRFForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	return r.ParseForm()
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func methodNotAllowed(w http.ResponseWriter, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	http.Error(w, "不支援此請求方法。", http.StatusMethodNotAllowed)
}
