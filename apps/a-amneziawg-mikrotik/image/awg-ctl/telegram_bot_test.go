package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type tgMockCall struct {
	Method      string
	ContentType string
	PayloadRaw  string
	Payload     map[string]any
}

type tgMockEnv struct {
	mu           sync.Mutex
	calls        []tgMockCall
	adminsByChat map[string][]tgChatMember
	nextMsgID    int64
}

func newTGMockEnv() *tgMockEnv {
	return &tgMockEnv{
		adminsByChat: map[string][]tgChatMember{},
		nextMsgID:    100,
	}
}

func (m *tgMockEnv) handler(_ context.Context, _, _, _, method, contentType string, payload []byte) (int, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var parsed map[string]any
	if strings.Contains(contentType, "application/json") {
		_ = json.Unmarshal(payload, &parsed)
	}
	m.calls = append(m.calls, tgMockCall{
		Method:      method,
		ContentType: contentType,
		PayloadRaw:  string(payload),
		Payload:     parsed,
	})
	switch method {
	case "getMe":
		return 200, []byte(`{"ok":true,"result":{"id":999999,"is_bot":true,"username":"my_awg_bot"}}`), nil
	case "getChatAdministrators":
		chatID, _ := parsed["chat_id"].(string)
		if members, ok := m.adminsByChat[chatID]; ok {
			b, _ := json.Marshal(map[string]any{"ok": true, "result": members})
			return 200, b, nil
		}
		return 200, []byte(`{"ok":true,"result":[]}`), nil
	case "sendMessage", "editMessageText", "sendPhoto", "sendDocument":
		m.nextMsgID++
		return 200, []byte(fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, m.nextMsgID)), nil
	default:
		return 200, []byte(`{"ok":true,"result":true}`), nil
	}
}

func (m *tgMockEnv) allCalls() []tgMockCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]tgMockCall, len(m.calls))
	copy(out, m.calls)
	return out
}

func (m *tgMockEnv) resetCalls() {
	m.mu.Lock()
	m.calls = nil
	m.mu.Unlock()
}

func newTestPolicyEngine(t *testing.T, dir string, st *SettingsStore, geo *GeoStore, mgr *TunnelManager) *PolicyEngine {
	t.Helper()
	if geo == nil {
		geo = NewGeoStore(dir, NewRingLogger(20))
	}
	p := NewPolicyEngine(dir, st, geo, mgr, NewRingLogger(50))
	p.detectRouteFn = func(string) (string, []netip.Prefix) { return "", nil }
	p.detectRoute6Fn = func(string) (string, []netip.Prefix) { return "", nil }
	p.listIPRulesFn = func(string) (string, error) { return "", nil }
	p.runBatchFn = func(string) error { return nil }
	p.runBatch6Fn = func(string) error { return nil }
	p.ipv6PolicyFn = func() bool { return false }
	p.runCmdFn = func(string, ...string) error { return nil }
	p.activeTunFn = func() string { return "awg0" }
	if err := p.LoadAndInit(); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertCallbackLengths(t *testing.T, call tgMockCall) {
	t.Helper()
	if call.Payload == nil {
		return
	}
	rm, ok := call.Payload["reply_markup"].(map[string]any)
	if !ok {
		return
	}
	kb, ok := rm["inline_keyboard"].([]any)
	if !ok {
		return
	}
	for _, rowAny := range kb {
		row, ok := rowAny.([]any)
		if !ok {
			continue
		}
		for _, btnAny := range row {
			btn, ok := btnAny.(map[string]any)
			if !ok {
				continue
			}
			if cb, ok := btn["callback_data"].(string); ok && len(cb) > 64 {
				t.Fatalf("callback_data exceeds 64 bytes (%d): %q", len(cb), cb)
			}
		}
	}
}

func TestTGBotGroupTopicAndAdminAuth(t *testing.T) {
	dir := t.TempDir()
	st, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Update(SettingsUpdate{AppSettings: AppSettings{
		TGEnabled:      true,
		TGBotToken:     "12345:BOT_TEST",
		TGChatID:       "-100123456",
		TGBotCommands:  true,
		TGBotAdmins:    "@superops",
		TGBotAdminMode: "group_and_list",
		TGBotTopics:    "42",
	}})
	if err != nil {
		t.Fatal(err)
	}

	mock := newTGMockEnv()
	mock.adminsByChat["-100123456"] = []tgChatMember{
		{Status: "administrator", User: tgUser{ID: 777, Username: "group_admin"}},
	}

	tg := NewTGNotifier(st, nil, NewRingLogger(50))
	tg.sendMethodFn = mock.handler
	defer tg.Stop()

	bot := NewTGBot(tg, TGBotDeps{
		ConfigDir: dir,
		Settings:  st,
		Policy:    newTestPolicyEngine(t, dir, st, nil, nil),
	})
	bot.botUsername = "my_awg_bot"
	bot.skipAgeFilter = true

	now := time.Now().Unix()
	groupChat := tgChat{ID: -100123456, Type: "supergroup", Title: "Router Ops", IsForum: true}

	// 1. Regular member in allowed topic #42 -> denied
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 1,
		Message: &tgMessage{
			MessageID:       10,
			Date:            now,
			Chat:            groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 42,
			From:            &tgUser{ID: 555, Username: "nobody"},
			Text:            "/status",
		},
	})
	calls := mock.allCalls()
	var gotDeny bool
	for _, c := range calls {
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "администраторам") {
			gotDeny = true
			if tid, _ := c.Payload["message_thread_id"].(float64); int(tid) != 42 {
				t.Fatalf("expected reply in thread 42, got %v", c.Payload["message_thread_id"])
			}
		}
	}
	if !gotDeny {
		t.Fatalf("expected non-admin in group to be denied, calls=%+v", calls)
	}

	// 2. Group administrator (not in tg_bot_admins list, detected via getChatAdministrators) in topic #42 -> allowed
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 2,
		Message: &tgMessage{
			MessageID:       11,
			Date:            now,
			Chat:            groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 42,
			From:            &tgUser{ID: 777, Username: "group_admin"},
			Text:            "/status@my_awg_bot",
		},
	})
	var gotStatus bool
	for _, c := range mock.allCalls() {
		assertCallbackLengths(t, c)
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "Статус AmneziaWG") {
			gotStatus = true
			if tid, _ := c.Payload["message_thread_id"].(float64); int(tid) != 42 {
				t.Fatalf("expected status reply in thread 42, got %v", c.Payload["message_thread_id"])
			}
		}
	}
	if !gotStatus {
		t.Fatalf("expected group administrator /status@my_awg_bot to succeed")
	}

	// 3. Command for another bot -> ignored completely
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 3,
		Message: &tgMessage{
			MessageID:       12,
			Date:            now,
			Chat:            groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 42,
			From:            &tgUser{ID: 777, Username: "group_admin"},
			Text:            "/status@another_bot",
		},
	})
	if len(mock.allCalls()) != 0 {
		t.Fatalf("expected command to other bot to be ignored, got %+v", mock.allCalls())
	}

	// 4. Restricted topic #99: /status denied, /id allowed for admin
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 4,
		Message: &tgMessage{
			MessageID:       13,
			Date:            now,
			Chat:            groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 99,
			From:            &tgUser{ID: 777, Username: "group_admin"},
			Text:            "/status",
		},
	})
	var blockedTopic bool
	for _, c := range mock.allCalls() {
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "топик #99") {
			blockedTopic = true
		}
	}
	if !blockedTopic {
		t.Fatalf("expected /status in unlisted topic #99 to be rejected")
	}

	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 5,
		Message: &tgMessage{
			MessageID:       14,
			Date:            now,
			Chat:            groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 99,
			From:            &tgUser{ID: 777, Username: "group_admin"},
			Text:            "/id",
		},
	})
	var gotID bool
	for _, c := range mock.allCalls() {
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "#99") {
			gotID = true
		}
	}
	if !gotID {
		t.Fatalf("expected /id in unlisted topic #99 to report topic ID")
	}

	// 5. Private DM from group admin -> allowed; stranger DM -> denied
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 6,
		Message: &tgMessage{
			MessageID: 15,
			Date:      now,
			Chat:      tgChat{ID: 777, Type: "private"},
			From:      &tgUser{ID: 777, Username: "group_admin"},
			Text:      "/menu",
		},
	})
	var dmOK bool
	for _, c := range mock.allCalls() {
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "Панель управления") {
			dmOK = true
		}
	}
	if !dmOK {
		t.Fatalf("expected group admin in private DM to get menu")
	}

	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 7,
		Message: &tgMessage{
			MessageID: 16,
			Date:      now,
			Chat:      tgChat{ID: 999, Type: "private"},
			From:      &tgUser{ID: 999, Username: "stranger"},
			Text:      "/menu",
		},
	})
	for _, c := range mock.allCalls() {
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "Панель управления") {
			t.Fatalf("stranger DM must not receive main menu")
		}
	}

	// 6. Anonymous admin allowed in group_and_list, denied in list_only; regular non-admin callback alerts
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 8,
		Message: &tgMessage{
			MessageID:       17,
			Date:            now,
			Chat:            groupChat,
			SenderChat:      &groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 42,
			From:            &tgUser{ID: tgGroupAnonymousBotID, IsBot: true, Username: "GroupAnonymousBot"},
			Text:            "/menu",
		},
	})
	var anonOK bool
	for _, c := range mock.allCalls() {
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "Панель управления") {
			anonOK = true
		}
	}
	if !anonOK {
		t.Fatalf("expected anonymous group admin to work in group_and_list mode")
	}

	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 9,
		CallbackQuery: &tgCallbackQuery{
			ID:   "cb_non_admin",
			From: tgUser{ID: 555, Username: "nobody"},
			Message: &tgMessage{
				MessageID:       20,
				Chat:            groupChat,
				IsTopicMessage:  true,
				MessageThreadID: 42,
			},
			Data: "m:st",
		},
	})
	var alertDenied bool
	for _, c := range mock.allCalls() {
		if c.Method == "answerCallbackQuery" && c.Payload["show_alert"] == true {
			alertDenied = true
		}
	}
	if !alertDenied {
		t.Fatalf("expected non-admin callback button click to show alert denial")
	}

	// Switch to list_only -> group admin ID 777 (not in @superops) must now be denied
	cur := st.Get()
	cur.TGBotAdminMode = "list_only"
	if _, err := st.Update(SettingsUpdate{AppSettings: cur}); err != nil {
		t.Fatal(err)
	}
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 10,
		Message: &tgMessage{
			MessageID:       21,
			Date:            now,
			Chat:            groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 42,
			From:            &tgUser{ID: 777, Username: "group_admin"},
			Text:            "/menu",
		},
	})
	for _, c := range mock.allCalls() {
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "Панель управления") {
			t.Fatalf("list_only mode must block group admin absent from tg_bot_admins")
		}
	}
}

func TestTGBotRulesAddCheckPromoteDelete(t *testing.T) {
	dir := t.TempDir()
	st, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Update(SettingsUpdate{AppSettings: AppSettings{
		TGEnabled:     true,
		TGBotToken:    "12345:BOT_RULES",
		TGChatID:      "1001",
		TGBotCommands: true,
		DefaultPolicy: "direct",
	}})
	if err != nil {
		t.Fatal(err)
	}
	pol := newTestPolicyEngine(t, dir, st, NewGeoStore(dir, NewRingLogger(20)), nil)

	mock := newTGMockEnv()
	tg := NewTGNotifier(st, nil, NewRingLogger(50))
	tg.sendMethodFn = mock.handler
	defer tg.Stop()

	bot := NewTGBot(tg, TGBotDeps{
		ConfigDir: dir,
		Settings:  st,
		Policy:    pol,
	})
	bot.skipAgeFilter = true
	now := time.Now().Unix()
	dm := tgChat{ID: 1001, Type: "private"}
	admin := &tgUser{ID: 1001, Username: "owner"}

	// 1. One-line /proxy *.pionex.com Биржа
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 1,
		Message:  &tgMessage{MessageID: 1, Date: now, Chat: dm, From: admin, Text: "/proxy *.pionex.com Биржа"},
	})
	// Duplicate must not be added
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 2,
		Message:  &tgMessage{MessageID: 2, Date: now, Chat: dm, From: admin, Text: "/proxy *.pionex.com"},
	})

	_, rules := pol.RawAndRules()
	if len(rules) != 1 || rules[0].Kind != RuleWildcard || rules[0].Value != "*.pionex.com" || rules[0].Action != ActionProxy || rules[0].Comment != "Биржа" {
		t.Fatalf("unexpected rules after /proxy: %+v", rules)
	}

	// 2. Interactive wizard in group topic: rl:add -> rl:act:D -> rl:k:cidr -> ForceReply text
	groupChat := tgChat{ID: -100555, Type: "supergroup", IsForum: true}
	cur := st.Get()
	cur.TGChatID = "-100555"
	cur.TGBotAdmins = "1001"
	_, _ = st.Update(SettingsUpdate{AppSettings: cur})

	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID:      3,
		CallbackQuery: &tgCallbackQuery{ID: "c1", From: *admin, Message: &tgMessage{MessageID: 50, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 7}, Data: "rl:act:D"},
	})
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID:      4,
		CallbackQuery: &tgCallbackQuery{ID: "c2", From: *admin, Message: &tgMessage{MessageID: 50, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 7}, Data: "rl:k:cidr"},
	})
	sess := bot.getSession(tgBotSessionKey{chatID: "-100555", threadID: 7, userID: 1001})
	if sess == nil || sess.PromptMsgID == 0 {
		t.Fatalf("expected active rule_matcher wizard session with PromptMsgID")
	}
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 5,
		Message: &tgMessage{
			MessageID:       51,
			Date:            now,
			Chat:            groupChat,
			IsTopicMessage:  true,
			MessageThreadID: 7,
			From:            admin,
			ReplyToMessage:  &tgMessage{MessageID: sess.PromptMsgID},
			Text:            "10.88.0.0/16 Офис",
		},
	})
	_, rules = pol.RawAndRules()
	if len(rules) != 2 || rules[1].Kind != RuleCIDR || rules[1].Action != ActionDirect || rules[1].Value != "10.88.0.0/16" {
		t.Fatalf("unexpected rules after wizard: %+v", rules)
	}

	// 3. Promote rule #2 to top (#1)
	h2 := shortHash12(ruleIdentity(rules[1]))
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID:      6,
		CallbackQuery: &tgCallbackQuery{ID: "c3", From: *admin, Message: &tgMessage{MessageID: 60, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 7}, Data: "rl:up1:" + h2},
	})
	_, rules = pol.RawAndRules()
	if len(rules) != 2 || rules[0].Value != "10.88.0.0/16" || rules[1].Value != "*.pionex.com" {
		t.Fatalf("expected 10.88.0.0/16 promoted to #1, got: %+v", rules)
	}

	// 4. /check api.pionex.com
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 7,
		Message:  &tgMessage{MessageID: 61, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 7, From: admin, Text: "/check api.pionex.com"},
	})
	var checkOK bool
	for _, c := range mock.allCalls() {
		assertCallbackLengths(t, c)
		if c.Method == "sendMessage" && strings.Contains(fmt.Sprint(c.Payload["text"]), "PROXY") && strings.Contains(fmt.Sprint(c.Payload["text"]), "*.pionex.com") {
			checkOK = true
		}
	}
	if !checkOK {
		t.Fatalf("expected /check api.pionex.com to match wildcard:*.pionex.com")
	}

	// 5. /delrule 1
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 8,
		Message:  &tgMessage{MessageID: 62, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 7, From: admin, Text: "/delrule 1"},
	})
	_, rules = pol.RawAndRules()
	if len(rules) != 1 || rules[0].Value != "*.pionex.com" {
		t.Fatalf("expected rule #1 deleted leaving *.pionex.com, got %+v", rules)
	}
}

func startMockVPSServer(t *testing.T, vpsLabel, listenIP string, createdClients *[]string, mu *sync.Mutex) (*httptest.Server, string, int) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer adm_secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/clients":
			_, _ = w.Write([]byte(fmt.Sprintf(`{
				"server":{"listen_port":443,"preset":"quic","endpoint_mode":"ipv4","endpoint":"%s:443","public_ipv4":"%s","server_etag":"srv_1"},
				"clients":[]
			}`, listenIP, listenIP)))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/clients":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			cname, _ := req["name"].(string)
			mu.Lock()
			*createdClients = append(*createdClients, vpsLabel+":"+cname)
			mu.Unlock()
			conf := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.9.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 25\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = " + listenIP + ":443\n"
			resp := map[string]any{
				"server": map[string]any{"listen_port": 443, "preset": "quic", "endpoint": listenIP + ":443", "public_ipv4": listenIP, "server_etag": "srv_2"},
				"client": map[string]any{
					"name": cname, "token": "awg_tok_" + vpsLabel, "ipv4": "10.9.0.2/32",
					"endpoint": listenIP + ":443", "etag": "etag_" + cname,
					"config": conf, "vpn_url": "vpn://demo_" + vpsLabel,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/clients/"):
			cname := strings.TrimPrefix(r.URL.Path, "/api/v1/clients/")
			conf := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.9.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 25\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = " + listenIP + ":443\n"
			resp := map[string]any{
				"server": map[string]any{"listen_port": 443, "preset": "quic", "endpoint": listenIP + ":443", "public_ipv4": listenIP, "server_etag": "srv_2"},
				"client": map[string]any{
					"name": cname, "token": "awg_tok_" + vpsLabel, "ipv4": "10.9.0.2/32",
					"endpoint": listenIP + ":443", "etag": "etag_" + cname,
					"config": conf, "vpn_url": "vpn://demo_" + vpsLabel,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	return srv, u.Hostname(), port
}

func TestTGBotVPSAddAndMultiVPSCreateClients(t *testing.T) {
	dir := t.TempDir()
	st, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Update(SettingsUpdate{AppSettings: AppSettings{
		TGEnabled:      true,
		TGBotToken:     "12345:BOT_VPS",
		TGChatID:       "-100777",
		TGDeliveryMode: "full_vpn",
		TGBotCommands:  true,
		TGBotAdmins:    "1001",
	}})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var created []string
	_, h1, p1 := startMockVPSServer(t, "nl", "198.51.100.10", &created, &mu)
	_, h2, p2 := startMockVPSServer(t, "de", "198.51.100.20", &created, &mu)

	mgr := NewTunnelManager(dir, t.TempDir(), "eth0", false, false, NewRingLogger(50))
	subMgr := NewSubscriptionManager(st, mgr, nil, NewRingLogger(50))
	mock := newTGMockEnv()
	tg := NewTGNotifier(st, mgr, NewRingLogger(50))
	tg.sendMethodFn = mock.handler
	defer tg.Stop()

	fleet := NewVPSFleetManager(dir, st, mgr, subMgr, tg, NewRingLogger(50))
	bot := NewTGBot(tg, TGBotDeps{
		ConfigDir: dir,
		Settings:  st,
		Mgr:       mgr,
		VPS:       fleet,
		SubMgr:    subMgr,
	})
	bot.skipAgeFilter = true
	now := time.Now().Unix()
	groupChat := tgChat{ID: -100777, Type: "supergroup", IsForum: true}
	admin := &tgUser{ID: 1001, Username: "owner"}

	// 1. Add two VPS via /addvps in group topic #15 -> message deleted for security, servers stored & refreshed
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 1,
		Message: &tgMessage{
			MessageID: 100, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15, From: admin,
			Text: fmt.Sprintf("/addvps VPS-NL %s:%d adm_secret", h1, p1),
		},
	})
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 2,
		Message: &tgMessage{
			MessageID: 101, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15, From: admin,
			Text: fmt.Sprintf("/addvps VPS-DE %s:%d adm_secret", h2, p2),
		},
	})

	fv := fleet.View()
	if len(fv.Servers) != 2 {
		t.Fatalf("expected 2 VPS servers saved, got %d", len(fv.Servers))
	}
	var deletedTokenMsgs int
	for _, c := range mock.allCalls() {
		if c.Method == "deleteMessage" {
			deletedTokenMsgs++
		}
	}
	if deletedTokenMsgs != 2 {
		t.Fatalf("expected /addvps secret messages to be deleted in group, got %d deletions", deletedTokenMsgs)
	}

	// 2. Multi-VPS client creation via /newclient all alex_phone -> sends QR + .conf + vpn:// for BOTH VPS to thread 15
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 3,
		Message: &tgMessage{
			MessageID: 102, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15, From: admin,
			Text: "/newclient all alex_phone",
		},
	})
	mu.Lock()
	createdSnapshot := append([]string(nil), created...)
	mu.Unlock()
	if len(createdSnapshot) != 2 {
		t.Fatalf("expected client created on both VPS, got %+v", createdSnapshot)
	}
	photos, docs := 0, 0
	for _, c := range mock.allCalls() {
		assertCallbackLengths(t, c)
		switch c.Method {
		case "sendPhoto":
			photos++
		case "sendDocument":
			docs++
			if !strings.Contains(c.PayloadRaw, `name="message_thread_id"`) || !strings.Contains(c.PayloadRaw, "15") {
				t.Fatalf("expected sendDocument in topic thread 15, payload=%s", c.PayloadRaw)
			}
		}
	}
	if photos != 2 || docs != 2 {
		t.Fatalf("expected 2 QR photos and 2 .conf docs for 2 VPS, got photos=%d docs=%d", photos, docs)
	}

	// 3. Multi-VPS client creation + router import via /newclient all router_node router
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 4,
		Message: &tgMessage{
			MessageID: 103, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15, From: admin,
			Text: "/newclient all router_node router",
		},
	})
	cfgs, err := mgr.ListConfigs()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgs) != 2 {
		t.Fatalf("expected 2 imported tunnel configs (one per VPS), got %+v", cfgs)
	}

	// 4. Interactive multi-VPS button wizard + TGContact delivery + /backup + m:vps status render
	if _, err := fleet.UpsertContact(TGContact{Name: "Alice", ChatID: "-100999", ThreadID: 88}); err != nil {
		t.Fatal(err)
	}
	fv = fleet.View()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID:      5,
		CallbackQuery: &tgCallbackQuery{ID: "nc1", From: *admin, Message: &tgMessage{MessageID: 200, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15}, Data: "vps:newc"},
	})
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID:      6,
		CallbackQuery: &tgCallbackQuery{ID: "nc2", From: *admin, Message: &tgMessage{MessageID: 200, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15}, Data: "nc:tg:" + shortHash12(fv.Servers[0].ID)},
	})
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID:      7,
		CallbackQuery: &tgCallbackQuery{ID: "nc3", From: *admin, Message: &tgMessage{MessageID: 200, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15}, Data: "nc:go"},
	})
	ncSess := bot.getSession(tgBotSessionKey{chatID: "-100777", threadID: 15, userID: 1001})
	if ncSess == nil || ncSess.PromptMsgID == 0 {
		t.Fatalf("expected active nc_client_name session")
	}
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 8,
		Message: &tgMessage{
			MessageID: 201, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15, From: admin,
			ReplyToMessage: &tgMessage{MessageID: ncSess.PromptMsgID}, Text: "alice_ipad",
		},
	})
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID:      9,
		CallbackQuery: &tgCallbackQuery{ID: "nc4", From: *admin, Message: &tgMessage{MessageID: 202, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15}, Data: "nc:dlv:ct:" + shortHash12(fv.Contacts[0].ID)},
	})
	var sentToAlice bool
	for _, c := range mock.allCalls() {
		assertCallbackLengths(t, c)
		if c.Method == "sendDocument" && strings.Contains(c.PayloadRaw, "-100999") && strings.Contains(c.PayloadRaw, `88`) {
			sentToAlice = true
		}
	}
	if !sentToAlice {
		t.Fatalf("expected client config delivered to contact Alice (-100999#88)")
	}

	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 10,
		Message: &tgMessage{
			MessageID: 203, Date: now, Chat: groupChat, IsTopicMessage: true, MessageThreadID: 15, From: admin,
			Text: "/backup",
		},
	})
	var sentBackup bool
	for _, c := range mock.allCalls() {
		if c.Method == "sendDocument" && strings.Contains(c.PayloadRaw, "amneziawg-backup-") {
			sentBackup = true
		}
	}
	if !sentBackup {
		t.Fatalf("expected /backup to send document to current group/topic")
	}
}

func TestTGBotVPSClientLiveStatusRefresh(t *testing.T) {
	var mu sync.Mutex
	isOnline := true
	hsAge := int64(32)
	txBytes := uint64(2048) // client download (↓)
	rxBytes := uint64(1024) // client upload (↑)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer adm_live" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/clients" {
			_ = json.NewEncoder(w).Encode(remoteClientsResp{
				Server: &remoteServerMeta{ListenPort: 443, Preset: "quic", Endpoint: "198.51.100.30:443", ClientCount: 1, ServerETag: "srv_live_1"},
				Clients: []remoteClientItem{{
					Name: "Dom25", IPv4: "10.105.200.4", Endpoint: "198.51.100.30:443",
					IsOnline: isOnline, HandshakeAgeSec: hsAge, TxBytes: txBytes, RxBytes: rxBytes, ETag: "e1",
				}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	st, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Update(SettingsUpdate{AppSettings: AppSettings{
		TGEnabled: true, TGBotToken: "123:ABC", TGChatID: "1001", TGVia: "direct", TGBotCommands: true,
	}}); err != nil {
		t.Fatal(err)
	}
	mgr := NewTunnelManager(dir, t.TempDir(), "eth0", false, false, NewRingLogger(50))
	mock := newTGMockEnv()
	tg := NewTGNotifier(st, mgr, NewRingLogger(50))
	tg.sendMethodFn = mock.handler
	defer tg.Stop()

	fleet := NewVPSFleetManager(dir, st, mgr, nil, tg, NewRingLogger(50))
	useHTTPS, skipVerify := true, true
	srvView, err := fleet.UpsertServer(UpsertVPSRequest{
		Name: "nid", APIHost: host, APIPort: port, UseHTTPS: &useHTTPS, TLSSkipVerify: &skipVerify, AdminToken: "adm_live",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Make LastCheckedAt stale so /clients triggers RefreshIfStale automatically.
	fleet.mu.Lock()
	fleet.state.Servers[0].LastCheckedAt = time.Now().Add(-1 * time.Minute)
	fleet.mu.Unlock()

	bot := NewTGBot(tg, TGBotDeps{ConfigDir: dir, Settings: st, Mgr: mgr, VPS: fleet})
	bot.skipAgeFilter = true
	now := time.Now().Unix()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 1,
		Message: &tgMessage{
			MessageID: 10, Date: now, Chat: tgChat{ID: 1001, Type: "private"}, From: &tgUser{ID: 1001}, Text: "/clients",
		},
	})
	calls := mock.allCalls()
	if len(calls) == 0 {
		t.Fatalf("expected /clients response")
	}
	last := calls[len(calls)-1]
	assertCallbackLengths(t, last)
	if !strings.Contains(last.PayloadRaw, "🟢") || !strings.Contains(last.PayloadRaw, "Dom25") || !strings.Contains(last.PayloadRaw, "32с назад") || !strings.Contains(last.PayloadRaw, "↓2.0 KiB ↑1.0 KiB") {
		t.Fatalf("expected live online Dom25 client status and client-direction bytes, payload=%s", last.PayloadRaw)
	}
	if !strings.Contains(last.PayloadRaw, "vps:rfcs:0") {
		t.Fatalf("expected refresh button vps:rfcs:0 on clients list, payload=%s", last.PayloadRaw)
	}

	// Clicking manual refresh after state flips to offline (10m ago) must update via vps:rfcs:0
	mu.Lock()
	isOnline = false
	hsAge = 600
	mu.Unlock()
	mock.resetCalls()
	bot.HandleUpdate(context.Background(), tgUpdate{
		UpdateID: 2,
		CallbackQuery: &tgCallbackQuery{
			ID: "cb_rf", From: tgUser{ID: 1001}, Message: &tgMessage{MessageID: 11, Chat: tgChat{ID: 1001, Type: "private"}}, Data: "vps:rfcs:0",
		},
	})
	calls = mock.allCalls()
	if len(calls) == 0 || !strings.Contains(calls[len(calls)-1].PayloadRaw, "offline (10м назад)") {
		t.Fatalf("expected offline handshake age after manual refresh, calls=%+v", calls)
	}
	_ = srvView
}
