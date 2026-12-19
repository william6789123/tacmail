package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/mailclient"
	"github.com/william6789123/tacmail/internal/storage"
)

var mailTestIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func (s *Server) mailboxesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	accounts, _ := s.cachedMailboxConfig()
	policy := s.channelPolicy()
	outboxCounts, err := s.store.CountMailOutbox(r.Context())
	if err != nil {
		s.internalError(w, "count mailbox outbox", err)
		return
	}
	data := pageData{
		Title:           "信箱通道控制中心",
		Active:          "mailboxes",
		CSRFToken:       current.csrfToken,
		MailReady:       s.mailboxRuntimeReady(),
		MailAccounts:    accountViews(accounts),
		MailStatus:      s.mailboxStatus(),
		MailQueuedCount: outboxCounts.Queued + outboxCounts.Retrying,
		MailSentCount:   outboxCounts.Sent,
		MailFailedCount: outboxCounts.Failed,
		ChannelPolicy:   policy,
		MailConfigError: s.mailConfigurationError(),
	}
	testID := r.URL.Query().Get("test")
	if mailTestIDPattern.MatchString(testID) {
		data.MailTestID = testID
		data.MailTestStatus = s.mailTestStatus(r.Context(), framing.UUID(testID))
	}
	s.render(w, "mailboxes", data)
}

func (s *Server) saveMailboxes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "信箱設定格式無效或超過大小限制。", http.StatusBadRequest)
		return
	}
	if !s.validCSRF(r, current) || !sameOrigin(r) {
		http.Error(w, "信箱設定請求已拒絕。", http.StatusForbidden)
		return
	}
	if !s.mailboxRuntimeReady() {
		http.Error(w, "請先匯入並啟用有效的 .resil v2 身分包。", http.StatusServiceUnavailable)
		return
	}
	operator, err := s.store.GetLocalOperator(r.Context())
	if err != nil {
		s.internalError(w, "read local account for mailbox update", err)
		return
	}
	defer clearLocalOperator(&operator)
	password := r.Form.Get("current_password")
	if !verifyLocalPassword(operator, password) {
		s.renderMailboxesError(w, r, current, "本機密碼不正確；信箱設定未變更。", http.StatusUnauthorized)
		return
	}

	configKey := deriveMailboxConfigKey(operator, password)
	defer clear(configKey)
	existing := make(map[string]mailboxAccountRecord)
	defer clearMailboxRecordMap(existing)
	encrypted, found, err := s.store.GetLocalSetting(r.Context(), mailboxConfigSettingKey)
	if err != nil {
		s.internalError(w, "read encrypted mailbox configuration", err)
		return
	}
	if found {
		plaintext, decryptErr := decryptMailboxConfig(configKey, encrypted)
		clear(encrypted)
		if decryptErr != nil {
			s.renderMailboxesError(w, r, current, "既有信箱設定無法解鎖；設定未變更。", http.StatusConflict)
			return
		}
		previous, decodeErr := decodeMailboxConfig(plaintext)
		clear(plaintext)
		if decodeErr != nil {
			s.renderMailboxesError(w, r, current, "既有信箱設定格式無效；設定未變更。", http.StatusConflict)
			return
		}
		for _, account := range previous.Accounts {
			existing[account.ID] = account
		}
	}

	accounts, err := s.parseMailboxForm(r, existing)
	if err != nil {
		s.renderMailboxesError(w, r, current, err.Error(), http.StatusBadRequest)
		return
	}
	policy := mailclient.ChannelPolicy{
		G2GDelivery:    mailclient.G2GDeliveryMode(r.Form.Get("g2g_delivery_mode")),
		G2GProtection:  mailclient.PrivateTunnelProtection(r.Form.Get("g2g_protection")),
		BroadcastSMIME: mailclient.BroadcastSMIMEFormat(r.Form.Get("broadcast_smime")),
	}
	if err := policy.Validate(); err != nil {
		clearMailAccountPasswords(accounts)
		s.renderMailboxesError(w, r, current, "所選通道方案不受目前身分包政策支援。", http.StatusBadRequest)
		return
	}
	usesMailbox := policy.G2GDelivery == mailclient.G2GDeliveryMailbox
	if usesMailbox && r.Form.Get("confirm_metadata_exposure") != "on" {
		clearMailAccountPasswords(accounts)
		s.renderMailboxesError(w, r, current, "選擇外部信箱前，必須確認服務商可看見真實收發信箱與傳輸 metadata。", http.StatusBadRequest)
		return
	}
	if usesMailbox && policy.G2GProtection == mailclient.PrivateTunnelCMS &&
		!s.mailboxesSupportsCMS() {
		clearMailAccountPasswords(accounts)
		s.renderMailboxesError(w, r, current, "此節點的身分憑證不支援 CMS/S/MIME 解密；請選擇 Hybrid-only 或 Mixnet。", http.StatusBadRequest)
		return
	}
	config := mailboxConfig{
		Accounts:           accountRecords(accounts),
		AllowPrivateTunnel: usesMailbox,
		ChannelPolicy:      policy,
	}
	plaintext, err := encodeMailboxConfig(config)
	clearMailboxRecordPasswords(config.Accounts)
	if err != nil {
		clearMailAccountPasswords(accounts)
		s.internalError(w, "encode mailbox configuration", err)
		return
	}
	encrypted, err = encryptMailboxConfig(configKey, plaintext)
	clear(plaintext)
	if err != nil {
		clearMailAccountPasswords(accounts)
		s.internalError(w, "encrypt mailbox configuration", err)
		return
	}
	if err := s.store.SetLocalSetting(r.Context(), mailboxConfigSettingKey, encrypted); err != nil {
		clear(encrypted)
		clearMailAccountPasswords(accounts)
		s.internalError(w, "save encrypted mailbox configuration", err)
		return
	}
	clear(encrypted)
	if err := s.mailboxes.ConfigureMailboxes(accounts, policy); err != nil {
		clearMailAccountPasswords(accounts)
		s.setMailConfigurationError(true)
		s.renderMailboxesError(w, r, current, "信箱設定已加密保存，但背景服務無法啟動。請檢查欄位並重新儲存。", http.StatusBadRequest)
		return
	}
	s.setCachedMailboxConfig(accounts, policy)
	clearMailAccountPasswords(accounts)
	http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
}

func (s *Server) sendMailboxTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if err := parseCSRFForm(w, r); err != nil {
		http.Error(w, "測試郵件請求格式無效。", http.StatusBadRequest)
		return
	}
	if !s.validCSRF(r, current) || !sameOrigin(r) {
		http.Error(w, "測試郵件請求已拒絕。", http.StatusForbidden)
		return
	}
	if !s.mailboxRuntimeReady() || s.mailboxes == nil {
		http.Error(w, "信箱服務尚未啟用，沒有建立測試郵件。", http.StatusServiceUnavailable)
		return
	}
	messageID, err := s.mailboxes.QueueMailboxTest(r.Context(), r.Form.Get("account_id"))
	if err != nil {
		s.renderMailboxesError(w, r, current, "無法建立已簽章的自我測試郵件；沒有寄送內容。", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/mailboxes?test="+url.QueryEscape(messageID), http.StatusSeeOther)
}

func (s *Server) pollMailbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	current, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if err := parseCSRFForm(w, r); err != nil {
		http.Error(w, "收件輪詢請求格式無效。", http.StatusBadRequest)
		return
	}
	if !s.validCSRF(r, current) || !sameOrigin(r) {
		http.Error(w, "收件輪詢請求已拒絕。", http.StatusForbidden)
		return
	}
	if s.mailboxes == nil || !s.mailboxRuntimeReady() {
		http.Error(w, "信箱服務尚未啟用。", http.StatusServiceUnavailable)
		return
	}
	if err := s.mailboxes.PollMailbox(r.Context()); err != nil {
		s.renderMailboxesError(w, r, current, "收件輪詢失敗；請確認 IMAP TLS、帳號密碼與網路後重試。", http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
}

func (s *Server) renderMailboxesError(
	w http.ResponseWriter,
	r *http.Request,
	current session,
	message string,
	status int,
) {
	accounts, _ := s.cachedMailboxConfig()
	policy := s.channelPolicy()
	outboxCounts, err := s.store.CountMailOutbox(r.Context())
	if err != nil {
		s.internalError(w, "count mailbox outbox", err)
		return
	}
	s.renderStatus(w, "mailboxes", pageData{
		Title:           "信箱通道控制中心",
		Active:          "mailboxes",
		CSRFToken:       current.csrfToken,
		Error:           message,
		MailReady:       s.mailboxRuntimeReady(),
		MailAccounts:    accountViews(accounts),
		MailStatus:      s.mailboxStatus(),
		MailQueuedCount: outboxCounts.Queued + outboxCounts.Retrying,
		MailSentCount:   outboxCounts.Sent,
		MailFailedCount: outboxCounts.Failed,
		ChannelPolicy:   policy,
		MailConfigError: s.mailConfigurationError(),
	}, status)
}

func (s *Server) parseMailboxForm(r *http.Request, existing map[string]mailboxAccountRecord) ([]mailclient.Account, error) {
	fields := [][]string{
		r.Form["account_id"],
		r.Form["email_address"],
		r.Form["smtp_host_port"],
		r.Form["smtp_mode"],
		r.Form["imap_host_port"],
		r.Form["imap_mailbox"],
		r.Form["username"],
		r.Form["password"],
		r.Form["dial_timeout_seconds"],
		r.Form["daily_quota_limit"],
	}
	count := len(fields[0])
	if count < 1 || count > 5 {
		return nil, errors.New("請設定 1 至 5 個依序排列的信箱帳號。")
	}
	for _, field := range fields {
		if len(field) != count {
			return nil, errors.New("信箱設定欄位數量不一致，請重新整理頁面。")
		}
	}
	accounts := make([]mailclient.Account, count)
	for index := 0; index < count; index++ {
		dialTimeout, dialErr := strconv.Atoi(fields[8][index])
		quota, quotaErr := strconv.Atoi(fields[9][index])
		if dialErr != nil || quotaErr != nil || dialTimeout < 1 || dialTimeout > 300 ||
			quota < 1 || quota > 1_000_000 {
			clearMailAccountPasswords(accounts)
			return nil, errors.New("連線逾時須為 1 至 300 秒，每日配額須為正整數。")
		}
		mode := mailclient.TLSMode(fields[3][index])
		switch mode {
		case mailclient.TLSImplicit, mailclient.TLSStartTLS:
		default:
			clearMailAccountPasswords(accounts)
			return nil, errors.New("SMTP 加密方式只能選擇 465 Implicit TLS 或 587 STARTTLS。")
		}
		password := fields[7][index]
		if password == "" {
			previous, ok := existing[fields[0][index]]
			if !ok {
				clearMailAccountPasswords(accounts)
				return nil, errors.New("新增信箱帳號時必須輸入 App Password。")
			}
			password = previous.Password
		}
		mailbox := fields[5][index]
		if mailbox == "" {
			mailbox = "INBOX"
		}
		accounts[index] = mailclient.Account{
			ID:              fields[0][index],
			EmailAddress:    fields[1][index],
			SMTPHostPort:    fields[2][index],
			SMTPMode:        mode,
			IMAPHostPort:    fields[4][index],
			IMAPMailbox:     mailbox,
			Username:        fields[6][index],
			Password:        password,
			DialTimeout:     time.Duration(dialTimeout) * time.Second,
			DailyQuotaLimit: quota,
		}
	}
	if _, err := mailclient.NewMultiAccountManager(accounts, nil, mailclient.ManagerOptions{
		DailyQuotaStore: s.store,
	}); err != nil {
		clearMailAccountPasswords(accounts)
		return nil, errors.New("信箱欄位無效；請檢查 Email、SMTP/IMAP 位址與 TLS 設定。")
	}
	return accounts, nil
}

func (s *Server) mailTestStatus(ctx context.Context, messageID framing.UUID) string {
	message, messageErr := s.store.GetMessage(ctx, messageID)
	if messageErr == nil {
		isTest := strings.HasPrefix(message.Envelope.ThreadID, "mail-test:")
		clear(message.Envelope.Body)
		if isTest {
			return "已收件，並通過 Hybrid 簽章與信封驗證。"
		}
	} else if !errors.Is(messageErr, storage.ErrNotFound) {
		return "暫時無法讀取測試狀態。"
	}
	status, channel, err := s.store.GetOutboxDeliveryState(ctx, messageID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return "尚未在本機收件匣驗證；可按「立即檢查收件」。"
		}
		return "暫時無法讀取測試狀態。"
	}
	if channel != "mail" {
		return "測試郵件狀態未知。"
	}
	switch status {
	case storage.OutboxQueued, storage.OutboxRetrying:
		return "已加入寄件佇列，背景工作者會重試。"
	case storage.OutboxSent:
		return "SMTP 已接受郵件，等待 IMAP 收件與驗簽。"
	case storage.OutboxFailed:
		return "寄送失敗，請檢查帳號狀態與配額。"
	default:
		return "測試郵件狀態未知。"
	}
}

func accountViews(accounts []mailclient.Account) []mailboxAccountView {
	views := make([]mailboxAccountView, 0, len(accounts))
	for _, account := range accounts {
		views = append(views, mailboxAccountView{
			ID:           account.ID,
			EmailAddress: account.EmailAddress,
			SMTPHostPort: account.SMTPHostPort,
			SMTPMode:     string(account.SMTPMode),
			IMAPHostPort: account.IMAPHostPort,
			IMAPMailbox:  account.IMAPMailbox,
			Username:     account.Username,
			DialTimeout:  int(account.DialTimeout / time.Second),
			DailyQuota:   account.DailyQuotaLimit,
		})
	}
	return views
}

func accountRecords(accounts []mailclient.Account) []mailboxAccountRecord {
	records := make([]mailboxAccountRecord, 0, len(accounts))
	for _, account := range accounts {
		records = append(records, mailboxAccountRecord{
			ID:              account.ID,
			EmailAddress:    account.EmailAddress,
			SMTPHostPort:    account.SMTPHostPort,
			SMTPMode:        string(account.SMTPMode),
			IMAPHostPort:    account.IMAPHostPort,
			IMAPMailbox:     account.IMAPMailbox,
			Username:        account.Username,
			Password:        account.Password,
			DialTimeoutSecs: int(account.DialTimeout / time.Second),
			DailyQuotaLimit: account.DailyQuotaLimit,
		})
	}
	return records
}

func accountsFromRecords(records []mailboxAccountRecord) ([]mailclient.Account, error) {
	accounts := make([]mailclient.Account, len(records))
	for index, record := range records {
		mode := mailclient.TLSMode(record.SMTPMode)
		if mode != mailclient.TLSImplicit && mode != mailclient.TLSStartTLS {
			clearMailAccountPasswords(accounts)
			return nil, errors.New("invalid mailbox TLS mode")
		}
		accounts[index] = mailclient.Account{
			ID:              record.ID,
			EmailAddress:    record.EmailAddress,
			SMTPHostPort:    record.SMTPHostPort,
			SMTPMode:        mode,
			IMAPHostPort:    record.IMAPHostPort,
			IMAPMailbox:     record.IMAPMailbox,
			Username:        record.Username,
			Password:        record.Password,
			DialTimeout:     time.Duration(record.DialTimeoutSecs) * time.Second,
			DailyQuotaLimit: record.DailyQuotaLimit,
		}
	}
	return accounts, nil
}

func clearMailAccountPasswords(accounts []mailclient.Account) {
	for index := range accounts {
		accounts[index].Password = ""
	}
}

func clearMailboxRecordPasswords(accounts []mailboxAccountRecord) {
	for index := range accounts {
		accounts[index].Password = ""
	}
}

func (s *Server) cachedMailboxConfig() ([]mailclient.Account, mailclient.ChannelPolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accounts := append([]mailclient.Account(nil), s.mailAccounts...)
	return accounts, s.mailChannelPolicy
}

func (s *Server) channelPolicy() mailclient.ChannelPolicy {
	_, policy := s.cachedMailboxConfig()
	if policy == (mailclient.ChannelPolicy{}) {
		return mailclient.DefaultChannelPolicy()
	}
	return policy
}

func (s *Server) setCachedMailboxConfig(accounts []mailclient.Account, policy mailclient.ChannelPolicy) {
	s.mu.Lock()
	s.mailAccounts = append([]mailclient.Account(nil), accounts...)
	s.mailChannelPolicy = policy
	s.mailConfigError = false
	s.mu.Unlock()
}

func (s *Server) setMailConfigurationError(failed bool) {
	s.mu.Lock()
	s.mailConfigError = failed
	s.mu.Unlock()
}

func (s *Server) mailConfigurationError() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mailConfigError
}

func (s *Server) mailboxRuntimeReady() bool {
	return s.privateRelay != nil && s.privateRelay.Active() && s.mailboxes != nil
}

func (s *Server) mailboxesSupportsCMS() bool {
	return s.mailboxes != nil && s.mailboxes.SupportsCMSMail()
}

func (s *Server) mailboxStatus() mailclient.WorkerStatus {
	if s.mailboxes == nil {
		return mailclient.WorkerStatus{}
	}
	return s.mailboxes.MailboxWorkerStatus()
}

func (s *Server) unlockMailboxConfig(ctx context.Context, key []byte) {
	ciphertext, found, err := s.store.GetLocalSetting(ctx, mailboxConfigSettingKey)
	if err != nil {
		s.setMailConfigurationError(true)
		return
	}
	if !found {
		return
	}
	plaintext, err := decryptMailboxConfig(key, ciphertext)
	clear(ciphertext)
	if err != nil {
		s.setMailConfigurationError(true)
		return
	}
	config, err := decodeMailboxConfig(plaintext)
	clear(plaintext)
	if err != nil {
		s.setMailConfigurationError(true)
		return
	}
	accounts, err := accountsFromRecords(config.Accounts)
	clearMailboxRecordPasswords(config.Accounts)
	if err != nil {
		s.setMailConfigurationError(true)
		return
	}
	if _, err := mailclient.NewMultiAccountManager(accounts, nil, mailclient.ManagerOptions{
		DailyQuotaStore:    s.store,
		AllowPrivateTunnel: config.ChannelPolicy.G2GDelivery == mailclient.G2GDeliveryMailbox,
	}); err != nil {
		clearMailAccountPasswords(accounts)
		s.setMailConfigurationError(true)
		return
	}
	s.setCachedMailboxConfig(accounts, config.ChannelPolicy)
	if s.mailboxRuntimeReady() {
		if err := s.mailboxes.ConfigureMailboxes(accounts, config.ChannelPolicy); err != nil {
			s.setMailConfigurationError(true)
		}
	}
	clearMailAccountPasswords(accounts)
}

func (s *Server) activateCachedMailboxes() error {
	if !s.mailboxRuntimeReady() || s.mailboxes == nil {
		return nil
	}
	accounts, policy := s.cachedMailboxConfig()
	if len(accounts) == 0 {
		return nil
	}
	err := s.mailboxes.ConfigureMailboxes(accounts, policy)
	clearMailAccountPasswords(accounts)
	s.setMailConfigurationError(err != nil)
	if err != nil {
		return fmt.Errorf("activate saved mailbox configuration: %w", err)
	}
	return nil
}
