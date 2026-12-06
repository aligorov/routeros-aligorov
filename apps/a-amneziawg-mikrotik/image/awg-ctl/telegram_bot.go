package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"html"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tgGroupAnonymousBotID int64 = 1087968824
	tgAdminCacheTTL             = 60 * time.Second
	tgSessionTTL                = 10 * time.Minute
	tgBotPollTimeoutSec         = 25
)

type TGBotDeps struct {
	ConfigDir  string
	Settings   *SettingsStore
	Mgr        *TunnelManager
	Policy     *PolicyEngine
	Geo        *GeoStore
	Discoverer *DomainDiscoverer
	DNS        *DNSForwarder
	Failover   *FailoverMonitor
	ROS        *ROSClient
	VPS        *VPSFleetManager
	SubMgr     *SubscriptionManager
	Logger     *RingLogger
}

type tgUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type tgChat struct {
	ID      int64  `json:"id"`
	Type    string `json:"type"` // "private" | "group" | "supergroup" | "channel"
	Title   string `json:"title"`
	IsForum bool   `json:"is_forum"`
}

type tgMessage struct {
	MessageID          int64      `json:"message_id"`
	MessageThreadID    int        `json:"message_thread_id"`
	IsTopicMessage     bool       `json:"is_topic_message"`
	IsAutomaticForward bool       `json:"is_automatic_forward"`
	Date               int64      `json:"date"`
	From               *tgUser    `json:"from"`
	SenderChat         *tgChat    `json:"sender_chat"`
	Chat               tgChat     `json:"chat"`
	ReplyToMessage     *tgMessage `json:"reply_to_message"`
	Text               string     `json:"text"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	EditedMessage *tgMessage       `json:"edited_message"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
}

type tgChatMember struct {
	Status string `json:"status"`
	User   tgUser `json:"user"`
}

type tgAdminCacheEntry struct {
	fetchedAt time.Time
	admins    map[int64]bool
}

type tgInlineButton struct {
	Text         string            `json:"text"`
	CallbackData string            `json:"callback_data,omitempty"`
	CopyText     map[string]string `json:"copy_text,omitempty"`
}

type tgBotSessionKey struct {
	chatID   string
	threadID int
	userID   int64
}

type tgBotSession struct {
	Step         string
	PromptMsgID  int64
	ExpiresAt    time.Time
	RuleAction   string
	RuleKind     string
	RuleTarget   string
	VPSID        string
	VPSName      string
	VPSHost      string
	VPSPort      int
	VPSToken     string
	SelectedVPS  map[string]bool
	ClientName   string
	ClientExtra  string
	DeliverChat  string
	DeliverLabel string
}

type TGBot struct {
	notifier *TGNotifier
	deps     TGBotDeps

	mu            sync.Mutex
	rulesMu       sync.Mutex
	started       bool
	stopCh        chan struct{}
	wakeCh        chan struct{}
	botID         int64
	botUsername   string
	lastError     string
	lastToken     string
	commandsToken string
	offset        int64
	bootUnix      int64
	adminCache    map[string]tgAdminCacheEntry
	sessions      map[tgBotSessionKey]*tgBotSession

	// Optional test override (if set, getUpdates uses it even when sendMethodFn is untouched)
	skipAgeFilter bool
}

func NewTGBot(notifier *TGNotifier, deps TGBotDeps) *TGBot {
	return &TGBot{
		notifier:   notifier,
		deps:       deps,
		stopCh:     make(chan struct{}),
		wakeCh:     make(chan struct{}, 4),
		bootUnix:   time.Now().Unix(),
		adminCache: map[string]tgAdminCacheEntry{},
		sessions:   map[tgBotSessionKey]*tgBotSession{},
	}
}

func (b *TGBot) SetDeps(deps TGBotDeps) {
	b.mu.Lock()
	b.deps = deps
	b.mu.Unlock()
}

func (b *TGBot) Start() {
	b.mu.Lock()
	if b.started {
		b.mu.Unlock()
		b.Wake()
		return
	}
	b.started = true
	b.mu.Unlock()
	go b.pollLoop()
}

func (b *TGBot) Stop() {
	b.mu.Lock()
	select {
	case <-b.stopCh:
	default:
		close(b.stopCh)
	}
	b.mu.Unlock()
}

func (b *TGBot) Wake() {
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
}

func (b *TGBot) StatusInfo() (username, lastErr string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.botUsername, b.lastError
}

func (b *TGBot) setStatusInfo(username, lastErr string) {
	b.mu.Lock()
	if username != "" {
		b.botUsername = username
	}
	b.lastError = lastErr
	b.mu.Unlock()
}

func (b *TGBot) currentDeps() TGBotDeps {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.deps
}

func shortHash12(s string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("%012x", h.Sum64()>>16)
}

func formatBytesHuman(v uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case v >= gb:
		return fmt.Sprintf("%.2f GiB", float64(v)/float64(gb))
	case v >= mb:
		return fmt.Sprintf("%.1f MiB", float64(v)/float64(mb))
	case v >= kb:
		return fmt.Sprintf("%.1f KiB", float64(v)/float64(kb))
	default:
		return fmt.Sprintf("%d B", v)
	}
}

func messageThreadID(msg *tgMessage) int {
	if msg == nil {
		return 0
	}
	if msg.IsTopicMessage && msg.MessageThreadID > 0 {
		return msg.MessageThreadID
	}
	// General topic messages in Telegram forums may report thread_id=1 without is_topic_message.
	if msg.MessageThreadID > 1 {
		return msg.MessageThreadID
	}
	return 0
}

func formatBotUserLabel(u *tgUser) string {
	if u == nil {
		return "unknown"
	}
	if u.Username != "" {
		return "@" + u.Username
	}
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if name != "" {
		return name
	}
	return strconv.FormatInt(u.ID, 10)
}

func (b *TGBot) callAPI(ctx context.Context, st AppSettings, method string, payload any, resultOut any) error {
	if b.notifier == nil {
		return fmt.Errorf("telegram notifier unavailable")
	}
	var rawPayload []byte
	var err error
	if payload == nil {
		rawPayload = []byte("{}")
	} else {
		rawPayload, err = json.Marshal(payload)
		if err != nil {
			return err
		}
	}
	callFn := b.notifier.sendMethodFn
	if callFn == nil {
		callFn = b.notifier.callMethodHTTP
	}
	token := strings.TrimSpace(st.TGBotToken)
	if token == "" {
		return fmt.Errorf("tg_bot_token is empty")
	}
	status, respBody, reqErr := callFn(ctx, st.TGVia, st.TGAPIURL, token, method, "application/json", rawPayload)
	if reqErr != nil {
		return errors.New(redactTelegramSecrets(reqErr.Error(), token))
	}
	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		ErrorCode   int             `json:"error_code"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
		Result json.RawMessage `json:"result"`
	}
	if uErr := json.Unmarshal(respBody, &env); uErr != nil {
		if status >= 400 {
			return &tgAPIError{Status: status, Code: status, Desc: truncateUTF8(string(respBody), 200)}
		}
		return uErr
	}
	if status >= 400 || !env.OK {
		code := env.ErrorCode
		if code == 0 {
			code = status
		}
		msg := env.Description
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", status)
		}
		var ra time.Duration
		if code == http.StatusTooManyRequests && env.Parameters.RetryAfter > 0 {
			ra = time.Duration(env.Parameters.RetryAfter+1) * time.Second
		}
		return &tgAPIError{Status: status, Code: code, Desc: msg, RetryAfter: ra}
	}
	if resultOut != nil && len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, resultOut); err != nil {
			return err
		}
	}
	return nil
}

func (b *TGBot) ensureBotIdentityAndCommands(ctx context.Context, st AppSettings) {
	tok := strings.TrimSpace(st.TGBotToken)
	if tok == "" {
		return
	}
	b.mu.Lock()
	haveIdentity := b.lastToken == tok && b.botUsername != ""
	cmdsDone := b.commandsToken == tok
	b.mu.Unlock()

	if !haveIdentity {
		var me tgUser
		cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := b.callAPI(cCtx, st, "getMe", nil, &me)
		cancel()
		if err == nil && me.ID != 0 {
			b.mu.Lock()
			b.lastToken = tok
			b.botID = me.ID
			b.botUsername = strings.ToLower(strings.TrimSpace(me.Username))
			b.lastError = ""
			b.mu.Unlock()
		} else if err != nil {
			b.setStatusInfo("", err.Error())
		}
	}

	if !cmdsDone {
		cmds := []map[string]string{
			{"command": "menu", "description": "Главное меню и управление"},
			{"command": "status", "description": "Статусы туннелей, VPS и RouterOS"},
			{"command": "rules", "description": "Правила маршрутизации"},
			{"command": "rule", "description": "Добавить правило: PROXY/DIRECT/DROP"},
			{"command": "proxy", "description": "Быстро направить в PROXY"},
			{"command": "direct", "description": "Быстро направить в DIRECT"},
			{"command": "drop", "description": "Заблокировать домен/подсеть"},
			{"command": "delrule", "description": "Удалить правило по номеру или маске"},
			{"command": "check", "description": "Проверить домен или IP"},
			{"command": "vps", "description": "Статусы VPS, клиенты и управление"},
			{"command": "addvps", "description": "Добавить VPS-сервер"},
			{"command": "newclient", "description": "Создать клиента на VPS (1 или всех)"},
			{"command": "clients", "description": "Список клиентов на VPS"},
			{"command": "ros", "description": "Статус и синхронизация RouterOS"},
			{"command": "geo", "description": "Статус и обновление GeoSite/GeoIP"},
			{"command": "backup", "description": "Отправить бэкап конфигурации"},
			{"command": "id", "description": "Показать Chat ID, Topic ID и права"},
			{"command": "cancel", "description": "Отменить текущий ввод"},
		}
		allOK := true
		for _, scope := range []map[string]string{
			{"type": "default"},
			{"type": "all_group_administrators"},
		} {
			cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := b.callAPI(cCtx, st, "setMyCommands", map[string]any{
				"commands": cmds,
				"scope":    scope,
			}, nil)
			cancel()
			if err != nil {
				allOK = false
			}
		}
		if allOK {
			b.mu.Lock()
			b.commandsToken = tok
			b.mu.Unlock()
		}
	}
}

func (b *TGBot) pollLoop() {
	backoff := 2 * time.Second
	prevTok := ""
	for {
		select {
		case <-b.stopCh:
			return
		default:
		}

		deps := b.currentDeps()
		if deps.Settings == nil {
			select {
			case <-b.stopCh:
				return
			case <-time.After(time.Second):
			}
			continue
		}
		st := deps.Settings.Get()
		tok := strings.TrimSpace(st.TGBotToken)
		if !st.TGBotCommands || tok == "" {
			if prevTok != "" {
				b.mu.Lock()
				b.offset = 0
				b.lastToken = ""
				b.commandsToken = ""
				b.botUsername = ""
				b.lastError = ""
				b.mu.Unlock()
				prevTok = ""
			}
			select {
			case <-b.stopCh:
				return
			case <-b.wakeCh:
			case <-time.After(10 * time.Second):
			}
			continue
		}
		if b.notifier != nil && b.notifier.isMockTransport() {
			select {
			case <-b.stopCh:
				return
			case <-b.wakeCh:
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}

		if tok != prevTok {
			prevTok = tok
			b.mu.Lock()
			b.offset = 0
			b.adminCache = map[string]tgAdminCacheEntry{}
			b.mu.Unlock()
			backoff = 2 * time.Second
		}

		ctx, cancel := context.WithCancel(context.Background())
		doneStop := make(chan struct{})
		go func() {
			select {
			case <-b.stopCh:
				cancel()
			case <-b.wakeCh:
				// Only interrupt long poll if token/enable state changed.
				cur := deps.Settings.Get()
				if !cur.TGBotCommands || strings.TrimSpace(cur.TGBotToken) != tok {
					cancel()
				}
			case <-doneStop:
			}
		}()

		b.ensureBotIdentityAndCommands(ctx, st)

		b.mu.Lock()
		offset := b.offset
		b.mu.Unlock()

		var updates []tgUpdate
		err := b.callAPI(ctx, st, "getUpdates", map[string]any{
			"offset":          offset,
			"limit":           50,
			"timeout":         tgBotPollTimeoutSec,
			"allowed_updates": []string{"message", "callback_query"},
		}, &updates)
		close(doneStop)
		cancel()

		if err != nil {
			select {
			case <-b.stopCh:
				return
			default:
			}
			var apiErr *tgAPIError
			wait := backoff
			if errors.As(err, &apiErr) {
				if apiErr.Code == http.StatusConflict {
					b.setStatusInfo("", "конфликт getUpdates (запущен другой поллер или webhook)")
					if deps.Logger != nil {
						deps.Logger.Logf("WARN Telegram bot polling conflict (409): another poller/webhook is active")
					}
					wait = 12 * time.Second
				} else if apiErr.Code == http.StatusUnauthorized || apiErr.Code == http.StatusNotFound {
					b.setStatusInfo("", "неверный Bot Token ("+apiErr.Desc+")")
					wait = 20 * time.Second
				} else if apiErr.RetryAfter > 0 {
					b.setStatusInfo("", apiErr.Error())
					wait = apiErr.RetryAfter
				} else {
					b.setStatusInfo("", apiErr.Error())
				}
			} else {
				b.setStatusInfo("", err.Error())
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
			select {
			case <-b.stopCh:
				return
			case <-b.wakeCh:
				backoff = 2 * time.Second
			case <-time.After(wait):
			}
			continue
		}

		backoff = 2 * time.Second
		b.setStatusInfo("", "")
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				b.mu.Lock()
				if upd.UpdateID+1 > b.offset {
					b.offset = upd.UpdateID + 1
				}
				b.mu.Unlock()
			}
			uCopy := upd
			go b.HandleUpdate(context.Background(), uCopy)
		}
	}
}

func (b *TGBot) allowedChatsSet(st AppSettings) map[string]bool {
	out := map[string]bool{}
	if c := strings.TrimSpace(st.TGChatID); c != "" {
		out[c] = true
	}
	for _, tok := range splitTGTokenFields(st.TGBotAllowedChats) {
		if tok = strings.TrimSpace(tok); tok != "" {
			out[tok] = true
		}
	}
	return out
}

func (b *TGBot) userMatchesAdminList(st AppSettings, u *tgUser) bool {
	if u == nil || u.ID == 0 {
		return false
	}
	uidStr := strconv.FormatInt(u.ID, 10)
	uname := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(u.Username), "@"))
	for _, tok := range splitTGTokenFields(st.TGBotAdmins) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if tok == uidStr {
			return true
		}
		if uname != "" && strings.HasPrefix(tok, "@") && strings.ToLower(strings.TrimPrefix(tok, "@")) == uname {
			return true
		}
	}
	return false
}

func (b *TGBot) isTopicAllowed(st AppSettings, threadID int) bool {
	if strings.TrimSpace(st.TGBotTopics) == "" {
		return true
	}
	tStr := strconv.Itoa(threadID)
	for _, tok := range splitTGTokenFields(st.TGBotTopics) {
		tok = strings.TrimSpace(strings.TrimPrefix(tok, "#"))
		if tok != "" && tok == tStr {
			return true
		}
	}
	return false
}

func (b *TGBot) isUserGroupAdmin(ctx context.Context, st AppSettings, chatID string, userID int64) (bool, error) {
	if userID == 0 || chatID == "" {
		return false, nil
	}
	now := time.Now()
	b.mu.Lock()
	entry, has := b.adminCache[chatID]
	fresh := has && now.Sub(entry.fetchedAt) < tgAdminCacheTTL
	tooRecent := has && now.Sub(entry.fetchedAt) < 5*time.Second
	b.mu.Unlock()

	if fresh {
		if entry.admins[userID] {
			return true, nil
		}
		if tooRecent {
			return false, nil
		}
	}

	cCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var members []tgChatMember
	err := b.callAPI(cCtx, st, "getChatAdministrators", map[string]any{"chat_id": chatID}, &members)
	if err == nil {
		adminSet := make(map[int64]bool, len(members))
		for _, m := range members {
			if m.User.ID != 0 && (m.Status == "creator" || m.Status == "administrator") {
				adminSet[m.User.ID] = true
			}
		}
		b.mu.Lock()
		b.adminCache[chatID] = tgAdminCacheEntry{fetchedAt: time.Now(), admins: adminSet}
		b.mu.Unlock()
		return adminSet[userID], nil
	}

	// Fallback to single getChatMember if getChatAdministrators failed/unsupported.
	var member tgChatMember
	mCtx, mCancel := context.WithTimeout(ctx, 6*time.Second)
	defer mCancel()
	if mErr := b.callAPI(mCtx, st, "getChatMember", map[string]any{
		"chat_id": chatID,
		"user_id": userID,
	}, &member); mErr == nil {
		return member.Status == "creator" || member.Status == "administrator", nil
	}
	return false, err
}

type tgAuthResult struct {
	Allowed   bool
	InList    bool
	ChatAdmin bool
	AnonAdmin bool
	Reason    string
}

func (b *TGBot) authorize(ctx context.Context, st AppSettings, chat tgChat, user *tgUser, msg *tgMessage, threadID int, allowAnyTopic bool) tgAuthResult {
	if chat.Type == "channel" {
		return tgAuthResult{Reason: "каналы не поддерживаются"}
	}
	if msg != nil && msg.IsAutomaticForward {
		return tgAuthResult{Reason: "автопересылки из каналов игнорируются"}
	}
	if msg != nil && msg.SenderChat != nil && msg.SenderChat.ID != chat.ID {
		return tgAuthResult{Reason: "сообщения от имени стороннего канала игнорируются"}
	}
	anonAdmin := msg != nil && msg.SenderChat != nil && msg.SenderChat.ID == chat.ID && (user == nil || user.ID == tgGroupAnonymousBotID)
	if user != nil && user.IsBot && !anonAdmin {
		return tgAuthResult{Reason: "сообщения от ботов игнорируются"}
	}

	chatIDStr := strconv.FormatInt(chat.ID, 10)
	allowedChats := b.allowedChatsSet(st)
	listOnly := normalizeTGBotAdminMode(st.TGBotAdminMode) == "list_only"
	inAdminList := b.userMatchesAdminList(st, user)
	primaryChat := strings.TrimSpace(st.TGChatID)

	if chat.Type == "private" {
		if inAdminList {
			return tgAuthResult{Allowed: true, InList: true}
		}
		if primaryChat != "" && primaryChat == chatIDStr {
			return tgAuthResult{Allowed: true, ChatAdmin: true}
		}
		if !listOnly && user != nil && user.ID != 0 {
			for gid := range allowedChats {
				if strings.HasPrefix(gid, "-") {
					if ok, _ := b.isUserGroupAdmin(ctx, st, gid, user.ID); ok {
						return tgAuthResult{Allowed: true, ChatAdmin: true}
					}
				}
			}
		}
		return tgAuthResult{Reason: "нет прав администратора для управления этим ботом в ЛС"}
	}

	// Group / supergroup
	if len(allowedChats) > 0 {
		if !allowedChats[chatIDStr] {
			return tgAuthResult{Reason: fmt.Sprintf("чат %s не добавлен в разрешённые", chatIDStr)}
		}
	} else {
		// No chat allowlist configured yet: require explicit admin list entry.
		if !inAdminList {
			return tgAuthResult{Reason: "укажите Chat ID группы или список админов в настройках"}
		}
	}

	if !allowAnyTopic && !b.isTopicAllowed(st, threadID) {
		return tgAuthResult{Reason: fmt.Sprintf("топик #%d не входит в разрешённые (tg_bot_topics)", threadID)}
	}

	if listOnly {
		if inAdminList {
			return tgAuthResult{Allowed: true, InList: true}
		}
		return tgAuthResult{Reason: "режим list_only: ваш ID/@username не указан в tg_bot_admins"}
	}

	if inAdminList {
		return tgAuthResult{Allowed: true, InList: true}
	}
	if anonAdmin {
		return tgAuthResult{Allowed: true, AnonAdmin: true, ChatAdmin: true}
	}
	if user != nil && user.ID != 0 {
		if ok, err := b.isUserGroupAdmin(ctx, st, chatIDStr, user.ID); ok {
			return tgAuthResult{Allowed: true, ChatAdmin: true}
		} else if err != nil {
			return tgAuthResult{Reason: "не удалось проверить права администратора группы: " + err.Error()}
		}
	}
	return tgAuthResult{Reason: "доступно только администраторам группы"}
}

func (b *TGBot) parseSlashCommand(text string) (cmd string, args string, forOtherBot bool, ok bool) {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "/") {
		return "", "", false, false
	}
	fields := strings.Fields(t)
	if len(fields) == 0 {
		return "", "", false, false
	}
	head := strings.TrimPrefix(fields[0], "/")
	if head == "" {
		return "", "", false, false
	}
	if idx := strings.IndexByte(head, '@'); idx >= 0 {
		targetBot := strings.ToLower(strings.TrimSpace(head[idx+1:]))
		head = head[:idx]
		b.mu.Lock()
		myName := b.botUsername
		b.mu.Unlock()
		if myName != "" && targetBot != "" && targetBot != myName {
			return strings.ToLower(head), "", true, true
		}
	}
	rest := strings.TrimSpace(strings.TrimPrefix(t, fields[0]))
	return strings.ToLower(head), rest, false, true
}

func (b *TGBot) HandleUpdate(ctx context.Context, upd tgUpdate) {
	deps := b.currentDeps()
	if deps.Settings == nil {
		return
	}
	st := deps.Settings.Get()
	if !st.TGBotCommands || strings.TrimSpace(st.TGBotToken) == "" {
		return
	}

	if upd.CallbackQuery != nil {
		b.handleCallback(ctx, st, upd.CallbackQuery)
		return
	}
	msg := upd.Message
	if msg == nil {
		return
	}
	b.mu.Lock()
	skipAge := b.skipAgeFilter
	bootUnix := b.bootUnix
	b.mu.Unlock()
	if !skipAge && msg.Date > 0 && msg.Date < bootUnix-120 {
		return
	}
	b.handleMessage(ctx, st, msg)
}

func (b *TGBot) getSession(key tgBotSessionKey) *tgBotSession {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for k, s := range b.sessions {
		if now.After(s.ExpiresAt) {
			delete(b.sessions, k)
		}
	}
	return b.sessions[key]
}

func (b *TGBot) setSession(key tgBotSessionKey, sess *tgBotSession) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if sess == nil {
		delete(b.sessions, key)
		return
	}
	sess.ExpiresAt = time.Now().Add(tgSessionTTL)
	b.sessions[key] = sess
}

func (b *TGBot) clearSession(key tgBotSessionKey) {
	b.setSession(key, nil)
}

func (b *TGBot) sendMessage(ctx context.Context, st AppSettings, chatID string, threadID int, replyToMsgID int64, text string, rows [][]tgInlineButton) (int64, error) {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     truncateUTF8(text, 4000),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if threadID > 0 {
		payload["message_thread_id"] = threadID
	}
	if replyToMsgID > 0 {
		payload["reply_parameters"] = map[string]any{
			"message_id":                  replyToMsgID,
			"allow_sending_without_reply": true,
		}
	}
	if len(rows) > 0 {
		payload["reply_markup"] = map[string]any{"inline_keyboard": rows}
	}
	var res struct {
		MessageID int64 `json:"message_id"`
	}
	err := b.callAPI(ctx, st, "sendMessage", payload, &res)
	if err != nil && threadID > 0 {
		var ae *tgAPIError
		if errors.As(err, &ae) && ae.Status == http.StatusBadRequest && strings.Contains(strings.ToLower(ae.Desc), "thread") {
			delete(payload, "message_thread_id")
			err = b.callAPI(ctx, st, "sendMessage", payload, &res)
		}
	}
	if err != nil {
		var ae *tgAPIError
		if errors.As(err, &ae) && ae.Status == http.StatusBadRequest && strings.Contains(strings.ToLower(ae.Desc), "parse entities") {
			delete(payload, "parse_mode")
			payload["text"] = truncateUTF8(stripHTMLTags(text), 4000)
			err = b.callAPI(ctx, st, "sendMessage", payload, &res)
		}
	}
	return res.MessageID, err
}

func (b *TGBot) sendPrompt(ctx context.Context, st AppSettings, chatID string, threadID int, replyToMsgID int64, isGroup bool, text, placeholder string) (int64, error) {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     truncateUTF8(text, 4000),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if threadID > 0 {
		payload["message_thread_id"] = threadID
	}
	if replyToMsgID > 0 {
		payload["reply_parameters"] = map[string]any{
			"message_id":                  replyToMsgID,
			"allow_sending_without_reply": true,
		}
	}
	if isGroup {
		fr := map[string]any{
			"force_reply": true,
			"selective":   true,
		}
		if placeholder != "" {
			fr["input_field_placeholder"] = truncateUTF8(placeholder, 64)
		}
		payload["reply_markup"] = fr
	} else {
		payload["reply_markup"] = map[string]any{
			"inline_keyboard": [][]tgInlineButton{
				{{Text: "❌ Отмена", CallbackData: "w:can"}},
			},
		}
	}
	var res struct {
		MessageID int64 `json:"message_id"`
	}
	err := b.callAPI(ctx, st, "sendMessage", payload, &res)
	if err != nil && threadID > 0 {
		var ae *tgAPIError
		if errors.As(err, &ae) && ae.Status == http.StatusBadRequest && strings.Contains(strings.ToLower(ae.Desc), "thread") {
			delete(payload, "message_thread_id")
			err = b.callAPI(ctx, st, "sendMessage", payload, &res)
		}
	}
	return res.MessageID, err
}

func (b *TGBot) editOrSend(ctx context.Context, st AppSettings, chatID string, threadID int, msgID int64, text string, rows [][]tgInlineButton) {
	if msgID > 0 {
		payload := map[string]any{
			"chat_id":                  chatID,
			"message_id":               msgID,
			"text":                     truncateUTF8(text, 4000),
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}
		if len(rows) > 0 {
			payload["reply_markup"] = map[string]any{"inline_keyboard": rows}
		} else {
			payload["reply_markup"] = map[string]any{"inline_keyboard": [][]tgInlineButton{}}
		}
		err := b.callAPI(ctx, st, "editMessageText", payload, nil)
		if err == nil {
			return
		}
		var ae *tgAPIError
		if errors.As(err, &ae) && strings.Contains(strings.ToLower(ae.Desc), "message is not modified") {
			return
		}
	}
	_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, text, rows)
}

func (b *TGBot) answerCallback(ctx context.Context, st AppSettings, callbackID, text string, alert bool) {
	if callbackID == "" {
		return
	}
	payload := map[string]any{"callback_query_id": callbackID}
	if text != "" {
		payload["text"] = truncateUTF8(text, 190)
	}
	if alert {
		payload["show_alert"] = true
	}
	cCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_ = b.callAPI(cCtx, st, "answerCallbackQuery", payload, nil)
}

func (b *TGBot) tryDeleteMessage(ctx context.Context, st AppSettings, chatID string, msgID int64) {
	if chatID == "" || msgID <= 0 {
		return
	}
	cCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_ = b.callAPI(cCtx, st, "deleteMessage", map[string]any{
		"chat_id":    chatID,
		"message_id": msgID,
	}, nil)
}

func (b *TGBot) handleMessage(ctx context.Context, st AppSettings, msg *tgMessage) {
	chatID := strconv.FormatInt(msg.Chat.ID, 10)
	threadID := messageThreadID(msg)
	var userID int64
	if msg.From != nil {
		userID = msg.From.ID
	}
	key := tgBotSessionKey{chatID: chatID, threadID: threadID, userID: userID}

	cmd, args, forOtherBot, isCmd := b.parseSlashCommand(msg.Text)
	if forOtherBot {
		return
	}

	if isCmd {
		// Allow /id across any topic in allowed chats, still checking admin rights unless unauthorized info needed? Wait: only admins!
		auth := b.authorize(ctx, st, msg.Chat, msg.From, msg, threadID, cmd == "id")
		if !auth.Allowed {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "⛔ "+html.EscapeString(auth.Reason), nil)
			return
		}
		if cmd == "cancel" {
			b.clearSession(key)
			_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "✖️ Текущее действие отменено.", b.mainMenuButtons())
			return
		}
		b.clearSession(key)
		b.dispatchCommand(ctx, st, msg, chatID, threadID, userID, auth, cmd, args)
		return
	}

	// Non-command text: only process if there is an active interactive wizard session for this admin in this chat/topic.
	sess := b.getSession(key)
	if sess == nil {
		return
	}
	// In groups, only capture non-slash text if replying to our prompt OR in private chat.
	if msg.Chat.Type != "private" {
		if msg.ReplyToMessage == nil {
			return
		}
		if sess.PromptMsgID > 0 && msg.ReplyToMessage.MessageID != sess.PromptMsgID {
			return
		}
	}
	auth := b.authorize(ctx, st, msg.Chat, msg.From, msg, threadID, false)
	if !auth.Allowed {
		return
	}
	b.handleWizardText(ctx, st, msg, key, sess)
}

func (b *TGBot) handleCallback(ctx context.Context, st AppSettings, cb *tgCallbackQuery) {
	if cb == nil || cb.Message == nil {
		b.answerCallback(ctx, st, cb.ID, "Сообщение устарело", false)
		return
	}
	msg := cb.Message
	chatID := strconv.FormatInt(msg.Chat.ID, 10)
	threadID := messageThreadID(msg)
	user := cb.From
	auth := b.authorize(ctx, st, msg.Chat, &user, nil, threadID, false)
	if !auth.Allowed {
		b.answerCallback(ctx, st, cb.ID, "⛔ "+auth.Reason, true)
		return
	}
	b.answerCallback(ctx, st, cb.ID, "", false)
	key := tgBotSessionKey{chatID: chatID, threadID: threadID, userID: user.ID}
	b.dispatchCallback(ctx, st, msg, chatID, threadID, key, cb.Data)
}

func (b *TGBot) dispatchCommand(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, userID int64, auth tgAuthResult, cmd, args string) {
	key := tgBotSessionKey{chatID: chatID, threadID: threadID, userID: userID}
	switch cmd {
	case "start", "menu", "help":
		txt, rows := b.renderMainMenu(st)
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	case "id", "whoami", "topic":
		b.cmdID(ctx, st, msg, chatID, threadID, auth)
	case "status":
		b.refreshStaleVPS(ctx, 20*time.Second, "")
		txt, rows := b.renderStatus()
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	case "ping":
		b.cmdPing(ctx, st, msg, chatID, threadID, args)
	case "switch":
		b.cmdSwitch(ctx, st, msg, chatID, threadID, args)
	case "rules":
		page := 0
		if args != "" {
			if p, err := strconv.Atoi(strings.TrimSpace(args)); err == nil && p > 0 {
				page = p - 1
			}
		}
		txt, rows := b.renderRules(page)
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	case "rule":
		b.cmdAddRule(ctx, st, msg, chatID, threadID, "", args)
	case "proxy":
		b.cmdAddRule(ctx, st, msg, chatID, threadID, "PROXY", args)
	case "direct":
		b.cmdAddRule(ctx, st, msg, chatID, threadID, "DIRECT", args)
	case "drop", "block":
		b.cmdAddRule(ctx, st, msg, chatID, threadID, "DROP", args)
	case "delrule":
		b.cmdDelRule(ctx, st, msg, chatID, threadID, args)
	case "check":
		b.cmdCheckRule(ctx, st, msg, chatID, threadID, args)
	case "vps":
		b.refreshStaleVPS(ctx, 15*time.Second, "")
		txt, rows := b.renderVPSMenu()
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	case "addvps":
		b.cmdAddVPS(ctx, st, msg, chatID, threadID, key, args)
	case "newclient":
		b.cmdNewClient(ctx, st, msg, chatID, threadID, key, args)
	case "clients":
		b.refreshStaleVPS(ctx, 15*time.Second, "")
		txt, rows := b.renderAllClients(0)
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	case "ros":
		txt, rows := b.renderROSMenu()
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	case "geo":
		txt, rows := b.renderToolsMenu()
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	case "backup":
		withSecrets := strings.EqualFold(strings.TrimSpace(args), "full") || strings.EqualFold(strings.TrimSpace(args), "secrets")
		b.cmdBackup(ctx, st, chatID, threadID, withSecrets)
	default:
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID,
			"Неизвестная команда. Откройте /menu или проверьте список команд через <code>/</code>.",
			b.mainMenuButtons())
	}
}

func (b *TGBot) mainMenuButtons() [][]tgInlineButton {
	return [][]tgInlineButton{
		{
			{Text: "📊 Статус и туннели", CallbackData: "m:st"},
			{Text: "🧭 Правила маршрутизации", CallbackData: "m:rl"},
		},
		{
			{Text: "📡 VPS и клиенты", CallbackData: "m:vps"},
			{Text: "🔄 RouterOS и Sync", CallbackData: "m:ros"},
		},
		{
			{Text: "➕ Правило", CallbackData: "rl:add"},
			{Text: "🎟 Клиент на VPS", CallbackData: "vps:newc"},
			{Text: "⚙️ Сервис", CallbackData: "m:tls"},
		},
	}
}

func (b *TGBot) renderMainMenu(st AppSettings) (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	node := strings.TrimSpace(st.TGNodeName)
	if node == "" {
		node = "routeros-awg"
	}
	primary := ""
	if deps.Mgr != nil {
		primary = deps.Mgr.PrimaryInterface()
	}
	if primary == "" {
		primary = "нет активного"
	}
	rulesCnt := 0
	if deps.Policy != nil {
		rulesCnt = deps.Policy.Stats().RulesCount
	}
	vpsCnt, cliCnt := 0, 0
	if deps.VPS != nil {
		fv := deps.VPS.View()
		vpsCnt = len(fv.Servers)
		cliCnt = len(fv.Clients)
	}
	txt := fmt.Sprintf(
		"🤖 <b>Панель управления AmneziaWG 3.1 (v%s)</b>\n"+
			"Узел: <code>%s</code> · Primary: <code>%s</code>\n"+
			"Политика по умолч.: <b>%s</b> · Правил: <b>%d</b> · VPS: <b>%d</b> (клиентов: <b>%d</b>)\n\n"+
			"<b>Быстрые команды:</b>\n"+
			"<code>/proxy *.site.com</code> · <code>/direct domain.ru</code> · <code>/drop ads</code>\n"+
			"<code>/rule PROXY geosite:youtube</code> · <code>/check site.com</code>\n"+
			"<code>/vps</code> · <code>/addvps</code> · <code>/newclient</code> · <code>/status</code> · <code>/id</code>",
		html.EscapeString(AppVersion),
		html.EscapeString(node),
		html.EscapeString(primary),
		html.EscapeString(strings.ToUpper(st.DefaultPolicy)),
		rulesCnt, vpsCnt, cliCnt,
	)
	return txt, b.mainMenuButtons()
}

func (b *TGBot) cmdID(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, auth tgAuthResult) {
	var roles []string
	if auth.InList {
		roles = append(roles, "в списке tg_bot_admins")
	}
	if auth.ChatAdmin {
		roles = append(roles, "администратор чата")
	}
	if auth.AnonAdmin {
		roles = append(roles, "анонимный админ группы")
	}
	roleStr := strings.Join(roles, ", ")
	if roleStr == "" {
		roleStr = "админ"
	}
	topicState := "General / без топика (<code>0</code>)"
	if threadID > 0 {
		topicState = fmt.Sprintf("Топик <code>#%d</code>", threadID)
	}
	txt := fmt.Sprintf(
		"🪪 <b>Идентификаторы чата и прав</b>\n"+
			"Chat ID: <code>%s</code> (тип: <code>%s</code>)\n"+
			"Топик: %s\n"+
			"Пользователь: <b>%s</b> (User ID: <code>%d</code>)\n"+
			"Статус доступа: ✅ %s",
		html.EscapeString(chatID),
		html.EscapeString(msg.Chat.Type),
		topicState,
		html.EscapeString(formatBotUserLabel(msg.From)),
		func() int64 {
			if msg.From != nil {
				return msg.From.ID
			}
			return 0
		}(),
		html.EscapeString(roleStr),
	)
	_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, [][]tgInlineButton{
		{{Text: "⬅️ В меню", CallbackData: "m:home"}},
	})
}

func (b *TGBot) renderStatus() (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	var lines []string
	lines = append(lines, fmt.Sprintf("📊 <b>Статус AmneziaWG 3.1 (v%s)</b>", html.EscapeString(AppVersion)))

	var ifaces []InterfaceStatus
	var cfgs []ConfigMeta
	if deps.Mgr != nil {
		ifaces, _ = deps.Mgr.ShowInterfaces()
		cfgs, _ = deps.Mgr.ListConfigs()
	}
	ifaceByName := map[string]InterfaceStatus{}
	for _, ifc := range ifaces {
		ifaceByName[ifc.Name] = ifc
	}

	var fo FailoverStatus
	healthByName := map[string]TunnelHealth{}
	if deps.Failover != nil {
		fo = deps.Failover.Status()
		for _, h := range fo.Tunnels {
			healthByName[h.Name] = h
		}
	}

	var subs map[string]SubscriptionConfig
	if deps.Settings != nil {
		subs = deps.Settings.Get().Subscriptions
	}

	if len(cfgs) == 0 {
		lines = append(lines, "\nТуннели не загружены.")
	} else {
		lines = append(lines, "\n<b>Туннели:</b>")
		for i, c := range cfgs {
			badge := "⚪"
			if h, ok := healthByName[c.Name]; ok {
				switch h.State {
				case "healthy":
					badge = "🟢"
				case "standby":
					badge = "🟡"
				case "degraded", "cooldown":
					badge = "🟠"
				case "unhealthy":
					badge = "🔴"
				}
			} else if c.Active {
				badge = "🟢"
			} else if c.Disabled {
				badge = "⛔"
			}
			role := ""
			if c.Primary {
				role = " · <b>PRIMARY</b>"
			} else if c.Active {
				role = " · активен"
			} else if c.Disabled {
				role = " · выкл"
			}
			line := fmt.Sprintf("%s <b>#%d %s</b> (<code>%s</code>)%s", badge, i+1, html.EscapeString(c.Name), html.EscapeString(c.Interface), role)
			if ifc, ok := ifaceByName[c.Interface]; ok && len(ifc.Peers) > 0 {
				p := ifc.Peers[0]
				hs := "нет handshake"
				if p.HandshakeAgeSec >= 0 {
					hs = formatHumanDuration(time.Duration(p.HandshakeAgeSec) * time.Second) + " назад"
				}
				line += fmt.Sprintf("\n   └ %s · HS: %s · ↓%s ↑%s",
					html.EscapeString(p.Endpoint), hs, formatBytesHuman(p.RxBytes), formatBytesHuman(p.TxBytes))
			} else if c.Endpoint != "" {
				line += fmt.Sprintf("\n   └ Endpoint: <code>%s</code>", html.EscapeString(c.Endpoint))
			}
			if h, ok := healthByName[c.Name]; ok && h.ProbeRTTMs > 0 {
				line += fmt.Sprintf(" · RTT %dms", h.ProbeRTTMs)
			}
			if sub, ok := subs[c.Name]; ok && (sub.Token != "" || sub.URL != "") {
				line += fmt.Sprintf(" · sub:%s", html.EscapeString(subscriptionView(sub).LastStatus))
			}
			if c.StartError != "" {
				line += "\n   └ ⚠️ " + html.EscapeString(truncateUTF8(c.StartError, 80))
			}
			lines = append(lines, line)
		}
	}

	if deps.Policy != nil {
		ps := deps.Policy.Stats()
		lines = append(lines, fmt.Sprintf(
			"\n🧭 <b>Политика (%s):</b> правил %d · статика %d · DNS /32: %d\n   └ Запросы: P:%d D:%d X:%d",
			html.EscapeString(strings.ToUpper(ps.DefaultPolicy)),
			ps.RulesCount, ps.StaticRoutes, ps.LearnedIPs,
			ps.MatchedProxy, ps.MatchedDirect, ps.MatchedDrop,
		))
	}
	if deps.ROS != nil {
		rs := deps.ROS.Status()
		if rs.Enabled {
			if rs.Mode == ROSModeBGP {
				lines = append(lines, fmt.Sprintf("🌐 <b>RouterOS (BGP):</b> %s · %d/%d маршрутов",
					html.EscapeString(rs.BGPState), rs.BGPRoutes, rs.BGPDesiredRoutes))
			} else {
				lines = append(lines, fmt.Sprintf("🌐 <b>RouterOS (%s):</b> статика %d · DNS %d",
					html.EscapeString(rs.Mode), rs.StaticSynced, rs.DynSynced))
			}
			if rs.LastError != "" {
				lines = append(lines, "   └ ⚠️ "+html.EscapeString(truncateUTF8(rs.LastError, 90)))
			}
		}
	}
	if deps.VPS != nil {
		fv := deps.VPS.View()
		if len(fv.Servers) > 0 {
			okCnt, onlineCli := 0, 0
			for _, s := range fv.Servers {
				if s.LastError == "" {
					okCnt++
				}
			}
			for _, c := range fv.Clients {
				if c.IsOnline {
					onlineCli++
				}
			}
			lines = append(lines, fmt.Sprintf("📡 <b>VPS Fleet:</b> серверов %d/%d OK · клиентов %d (онлайн: %d)",
				okCnt, len(fv.Servers), len(fv.Clients), onlineCli))
		}
	}

	rows := [][]tgInlineButton{
		{
			{Text: "🔄 Обновить", CallbackData: "m:st"},
			{Text: "🔍 Failover Check", CallbackData: "st:chk"},
			{Text: "🏓 Ping 1.1.1.1", CallbackData: "st:png"},
		},
		{
			{Text: "🔀 Сменить Primary", CallbackData: "st:swmenu"},
			{Text: "🔁 Перезапуск туннелей", CallbackData: "st:rst"},
		},
		{{Text: "⬅️ В меню", CallbackData: "m:home"}},
	}
	return strings.Join(lines, "\n"), rows
}

func (b *TGBot) cmdPing(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, args string) {
	deps := b.currentDeps()
	if deps.Failover == nil {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "Монитор Failover недоступен.", nil)
		return
	}
	host := strings.TrimSpace(args)
	if host == "" {
		host = "1.1.1.1"
	}
	report := deps.Failover.PingHostAcrossTunnels(host, "")
	var lines []string
	lines = append(lines, fmt.Sprintf("🏓 <b>Ping %s</b> (%s):", html.EscapeString(report.Host), html.EscapeString(report.Method)))
	for _, item := range report.Results {
		badge := "✅"
		detail := fmt.Sprintf("%dms", item.RTTMs)
		if !item.OK {
			badge = "❌"
			detail = item.Error
			if detail == "" {
				detail = "timeout"
			}
		}
		lines = append(lines, fmt.Sprintf("%s <b>%s</b> (<code>%s</code>): %s",
			badge, html.EscapeString(item.Name), html.EscapeString(item.Interface), html.EscapeString(truncateUTF8(detail, 80))))
	}
	_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, strings.Join(lines, "\n"), [][]tgInlineButton{
		{{Text: "📊 Статус", CallbackData: "m:st"}, {Text: "⬅️ В меню", CallbackData: "m:home"}},
	})
}

func (b *TGBot) cmdSwitch(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, args string) {
	deps := b.currentDeps()
	if deps.Mgr == nil {
		return
	}
	target := strings.TrimSpace(args)
	if target == "" {
		txt, rows := b.renderSwitchTunnelMenu()
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
		return
	}
	cfgs, _ := deps.Mgr.ListConfigs()
	matched := ""
	for _, c := range cfgs {
		if strings.EqualFold(c.Name, target) || strings.EqualFold(strings.TrimSuffix(c.Name, ".conf"), target) || strings.EqualFold(c.Interface, target) {
			matched = c.Name
			break
		}
	}
	if matched == "" {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ Профиль <code>"+html.EscapeString(target)+"</code> не найден.", nil)
		return
	}
	var err error
	if deps.Failover != nil {
		err = deps.Failover.SwitchTo(matched, "ручное переключение из Telegram")
	} else {
		err = deps.Mgr.ActivateConfig(matched)
	}
	if err != nil {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ Ошибка переключения: <code>"+html.EscapeString(err.Error())+"</code>", nil)
		return
	}
	_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "✅ Основной туннель переключён на <code>"+html.EscapeString(matched)+"</code>.", [][]tgInlineButton{
		{{Text: "📊 Статус", CallbackData: "m:st"}, {Text: "⬅️ В меню", CallbackData: "m:home"}},
	})
}

func (b *TGBot) renderSwitchTunnelMenu() (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	if deps.Mgr == nil {
		return "TunnelManager недоступен.", [][]tgInlineButton{{{Text: "⬅️ Назад", CallbackData: "m:st"}}}
	}
	cfgs, _ := deps.Mgr.ListConfigs()
	var rows [][]tgInlineButton
	for _, c := range cfgs {
		if c.Disabled {
			continue
		}
		prefix := "⚪ "
		if c.Primary {
			prefix = "🟢 "
		} else if c.Active {
			prefix = "🟡 "
		}
		rows = append(rows, []tgInlineButton{{
			Text:         fmt.Sprintf("%s%s (%s)", prefix, c.Name, c.Interface),
			CallbackData: "st:sw:" + shortHash12(c.Name),
		}})
	}
	rows = append(rows, []tgInlineButton{{Text: "⬅️ Назад к статусу", CallbackData: "m:st"}})
	return "🔀 <b>Выберите профиль для переключения Primary:</b>", rows
}
