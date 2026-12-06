package main

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func (b *TGBot) dispatchCallback(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, key tgBotSessionKey, data string) {
	parts := strings.Split(data, ":")
	if len(parts) == 0 {
		return
	}
	msgID := msg.MessageID
	isGroup := msg.Chat.Type != "private"

	switch parts[0] {
	case "m":
		if len(parts) < 2 {
			return
		}
		b.clearSession(key)
		switch parts[1] {
		case "home":
			txt, rows := b.renderMainMenu(st)
			b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
		case "st":
			b.refreshStaleVPS(ctx, 20*time.Second, "")
			txt, rows := b.renderStatus()
			b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
		case "rl":
			txt, rows := b.renderRules(0)
			b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
		case "vps":
			b.refreshStaleVPS(ctx, 15*time.Second, "")
			txt, rows := b.renderVPSMenu()
			b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
		case "ros":
			txt, rows := b.renderROSMenu()
			b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
		case "tls":
			txt, rows := b.renderToolsMenu()
			b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
		}

	case "w":
		if len(parts) >= 2 && parts[1] == "can" {
			b.clearSession(key)
			txt, rows := b.renderMainMenu(st)
			b.editOrSend(ctx, st, chatID, threadID, msgID, "✖️ Действие отменено.\n\n"+txt, rows)
		}

	case "st":
		b.handleStatusCallback(ctx, st, chatID, threadID, msgID, parts[1:])

	case "rl":
		b.handleRulesCallback(ctx, st, msg, chatID, threadID, msgID, key, isGroup, parts[1:])

	case "vps":
		b.handleVPSCallback(ctx, st, msg, chatID, threadID, msgID, key, isGroup, parts[1:])

	case "nc":
		b.handleNewClientCallback(ctx, st, msg, chatID, threadID, msgID, key, isGroup, parts[1:])

	case "cli":
		b.handleClientCallback(ctx, st, msg, chatID, threadID, msgID, parts[1:])

	case "ros":
		b.handleROSCallback(ctx, st, chatID, threadID, msgID, parts[1:])

	case "tls":
		b.handleToolsCallback(ctx, st, chatID, threadID, msgID, parts[1:])
	}
}

func (b *TGBot) handleStatusCallback(ctx context.Context, st AppSettings, chatID string, threadID int, msgID int64, args []string) {
	if len(args) == 0 {
		return
	}
	deps := b.currentDeps()
	switch args[0] {
	case "chk":
		if deps.Failover != nil {
			_ = deps.Failover.CheckNow(true)
		}
		txt, rows := b.renderStatus()
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
	case "png":
		if deps.Failover == nil {
			return
		}
		report := deps.Failover.PingHostAcrossTunnels("1.1.1.1", "")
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
				badge, html.EscapeString(item.Name), html.EscapeString(item.Interface), html.EscapeString(truncateUTF8(detail, 70))))
		}
		_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, strings.Join(lines, "\n"), [][]tgInlineButton{
			{{Text: "📊 Статус", CallbackData: "m:st"}, {Text: "⬅️ В меню", CallbackData: "m:home"}},
		})
	case "swmenu":
		txt, rows := b.renderSwitchTunnelMenu()
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)
	case "sw":
		if len(args) < 2 || deps.Mgr == nil {
			return
		}
		cfgs, _ := deps.Mgr.ListConfigs()
		target := ""
		for _, c := range cfgs {
			if shortHash12(c.Name) == args[1] {
				target = c.Name
				break
			}
		}
		if target == "" {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Профиль не найден.", [][]tgInlineButton{{{Text: "📊 Статус", CallbackData: "m:st"}}})
			return
		}
		var err error
		if deps.Failover != nil {
			err = deps.Failover.SwitchTo(target, "переключение из Telegram")
		} else {
			err = deps.Mgr.ActivateConfig(target)
		}
		if err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Ошибка переключения: <code>"+html.EscapeString(err.Error())+"</code>",
				[][]tgInlineButton{{{Text: "📊 Статус", CallbackData: "m:st"}}})
			return
		}
		txt, rows := b.renderStatus()
		b.editOrSend(ctx, st, chatID, threadID, msgID, "✅ Primary переключён на <code>"+html.EscapeString(target)+"</code>.\n\n"+txt, rows)
	case "rst":
		b.editOrSend(ctx, st, chatID, threadID, msgID, "⚠️ <b>Перезапустить все активные туннели?</b>\nСоединения на роутере кратковременно прервутся.",
			[][]tgInlineButton{
				{{Text: "🔁 Да, перезапустить", CallbackData: "st:rst!"}, {Text: "❌ Отмена", CallbackData: "m:st"}},
			})
	case "rst!":
		if deps.Mgr != nil {
			if err := deps.Mgr.RestartAll(); err != nil {
				b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Ошибка перезапуска: <code>"+html.EscapeString(err.Error())+"</code>",
					[][]tgInlineButton{{{Text: "📊 Статус", CallbackData: "m:st"}}})
				return
			}
		}
		txt, rows := b.renderStatus()
		b.editOrSend(ctx, st, chatID, threadID, msgID, "✅ Туннели перезапущены.\n\n"+txt, rows)
	}
}

// =========================================================================
// Routing Rules Flows
// =========================================================================

func ruleIdentity(r PolicyRule) string {
	act := string(r.Action)
	if r.Action == ActionProxy && r.Target != "" {
		act += ":" + r.Target
	}
	return fmt.Sprintf("%s,%s:%s", act, r.Kind, r.Value)
}

func formatRuleLine(action, target, kind, val, comment string) string {
	act := strings.ToUpper(strings.TrimSpace(action))
	if act == "PROXY" && strings.TrimSpace(target) != "" {
		act += ":" + strings.TrimSpace(strings.TrimSuffix(target, ".conf"))
	}
	line := fmt.Sprintf("%s,%s:%s", act, strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(val))
	if c := strings.TrimSpace(comment); c != "" {
		line += "," + c
	}
	return line
}

func (b *TGBot) renderRules(page int) (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	if deps.Policy == nil {
		return "Движок правил недоступен.", [][]tgInlineButton{{{Text: "⬅️ В меню", CallbackData: "m:home"}}}
	}
	_, rules := deps.Policy.RawAndRules()
	ps := deps.Policy.Stats()
	const perPage = 10
	totalPages := (len(rules) + perPage - 1) / perPage
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}

	var lines []string
	lines = append(lines, fmt.Sprintf("🧭 <b>Правила маршрутизации</b> (всего: <b>%d</b>)", len(rules)))
	lines = append(lines, fmt.Sprintf("По умолч.: <b>%s</b> · Статика CIDR: %d · DNS /32: %d",
		html.EscapeString(strings.ToUpper(ps.DefaultPolicy)), ps.StaticRoutes, ps.LearnedIPs))
	if len(rules) == 0 {
		lines = append(lines, "\nСписок правил пуст.")
	} else {
		start := page * perPage
		end := start + perPage
		if end > len(rules) {
			end = len(rules)
		}
		lines = append(lines, fmt.Sprintf("\nСтр. %d/%d:", page+1, totalPages))
		for i := start; i < end; i++ {
			r := rules[i]
			icon := "🔵"
			act := string(r.Action)
			if r.Action == ActionDirect {
				icon = "🟢"
			} else if r.Action == ActionDrop {
				icon = "🔴"
			} else if r.Target != "" {
				act += ":" + r.Target
			}
			entry := fmt.Sprintf("<b>#%d</b> %s <code>%s %s:%s</code>",
				i+1, icon, html.EscapeString(act), html.EscapeString(string(r.Kind)), html.EscapeString(truncateUTF8(r.Value, 60)))
			if r.Comment != "" {
				entry += " — " + html.EscapeString(truncateUTF8(r.Comment, 32))
			}
			lines = append(lines, entry)
		}
	}

	var rows [][]tgInlineButton
	rows = append(rows, []tgInlineButton{
		{Text: "➕ Добавить правило", CallbackData: "rl:add"},
		{Text: "🔍 Проверить", CallbackData: "rl:chk"},
	})
	nextDef := "DIRECT"
	if strings.EqualFold(ps.DefaultPolicy, "direct") {
		nextDef = "PROXY"
	}
	rows = append(rows, []tgInlineButton{
		{Text: fmt.Sprintf("🔀 По умолч. → %s", nextDef), CallbackData: "rl:def"},
		{Text: "🗑 Удалить правило", CallbackData: fmt.Sprintf("rl:del:%d", page)},
	})
	if totalPages > 1 {
		var nav []tgInlineButton
		if page > 0 {
			nav = append(nav, tgInlineButton{Text: "⬅️ Пред.", CallbackData: fmt.Sprintf("rl:p:%d", page-1)})
		}
		if page+1 < totalPages {
			nav = append(nav, tgInlineButton{Text: "След. ➡️", CallbackData: fmt.Sprintf("rl:p:%d", page+1)})
		}
		rows = append(rows, nav)
	}
	rows = append(rows, []tgInlineButton{
		{Text: "🔄 Sync RouterOS", CallbackData: "ros:sync"},
		{Text: "⬅️ В меню", CallbackData: "m:home"},
	})
	return strings.Join(lines, "\n"), rows
}

func (b *TGBot) renderDeleteRuleMenu(page int) (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	if deps.Policy == nil {
		return "Движок правил недоступен.", [][]tgInlineButton{{{Text: "⬅️ Назад", CallbackData: "m:rl"}}}
	}
	_, rules := deps.Policy.RawAndRules()
	const perPage = 8
	totalPages := (len(rules) + perPage - 1) / perPage
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	var rows [][]tgInlineButton
	start := page * perPage
	end := start + perPage
	if end > len(rules) {
		end = len(rules)
	}
	for i := start; i < end; i++ {
		r := rules[i]
		lbl := fmt.Sprintf("🗑 #%d %s %s:%s", i+1, r.Action, r.Kind, r.Value)
		rows = append(rows, []tgInlineButton{{
			Text:         truncateUTF8(lbl, 48),
			CallbackData: "rl:d:" + shortHash12(ruleIdentity(r)),
		}})
	}
	if totalPages > 1 {
		var nav []tgInlineButton
		if page > 0 {
			nav = append(nav, tgInlineButton{Text: "⬅️ Пред.", CallbackData: fmt.Sprintf("rl:del:%d", page-1)})
		}
		if page+1 < totalPages {
			nav = append(nav, tgInlineButton{Text: "След. ➡️", CallbackData: fmt.Sprintf("rl:del:%d", page+1)})
		}
		rows = append(rows, nav)
	}
	rows = append(rows, []tgInlineButton{{Text: "⬅️ К списку правил", CallbackData: "m:rl"}})
	return "🗑 <b>Нажмите на правило для удаления:</b>", rows
}

func (b *TGBot) renderRuleActionPicker() (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	rows := [][]tgInlineButton{
		{
			{Text: "🔵 PROXY (основной)", CallbackData: "rl:act:P"},
			{Text: "🟢 DIRECT (напрямую)", CallbackData: "rl:act:D"},
			{Text: "🔴 DROP (блокировать)", CallbackData: "rl:act:X"},
		},
	}
	if deps.Mgr != nil {
		cfgs, _ := deps.Mgr.ListConfigs()
		var tunBtns []tgInlineButton
		for _, c := range cfgs {
			if c.Disabled {
				continue
			}
			tunName := strings.TrimSuffix(c.Name, ".conf")
			tunBtns = append(tunBtns, tgInlineButton{
				Text:         "🎯 PROXY:" + tunName,
				CallbackData: "rl:act:T:" + shortHash12(c.Name),
			})
			if len(tunBtns) == 2 {
				rows = append(rows, tunBtns)
				tunBtns = nil
			}
		}
		if len(tunBtns) > 0 {
			rows = append(rows, tunBtns)
		}
	}
	rows = append(rows, []tgInlineButton{{Text: "⬅️ Отмена", CallbackData: "m:rl"}})
	return "➕ <b>Новое правило — шаг 1/3</b>\nВыберите действие маршрутизации:", rows
}

func (b *TGBot) renderRuleKindPicker(actionLabel string) (string, [][]tgInlineButton) {
	rows := [][]tgInlineButton{
		{
			{Text: "🌐 Домен (domain:)", CallbackData: "rl:k:domain"},
			{Text: "✳️ Wildcard (*.site.com)", CallbackData: "rl:k:wildcard"},
		},
		{
			{Text: "🗂 GeoSite (geosite:)", CallbackData: "rl:k:geosite"},
			{Text: "🌍 GeoIP (geoip:)", CallbackData: "rl:k:geoip"},
		},
		{
			{Text: "🔢 IP / CIDR (cidr:)", CallbackData: "rl:k:cidr"},
			{Text: "🎯 Точно (full:)", CallbackData: "rl:k:full"},
		},
		{
			{Text: "🔤 Подстрока (keyword:)", CallbackData: "rl:k:keyword"},
			{Text: "📐 Regex (regexp:)", CallbackData: "rl:k:regexp"},
		},
		{{Text: "⬅️ Назад к действию", CallbackData: "rl:add"}},
	}
	return fmt.Sprintf("➕ <b>Новое правило — шаг 2/3</b>\nДействие: <code>%s</code>\nВыберите тип совпадения:", html.EscapeString(actionLabel)), rows
}

func (b *TGBot) handleRulesCallback(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, msgID int64, key tgBotSessionKey, isGroup bool, args []string) {
	if len(args) == 0 {
		return
	}
	deps := b.currentDeps()
	switch args[0] {
	case "p":
		page := 0
		if len(args) > 1 {
			page, _ = strconv.Atoi(args[1])
		}
		txt, rows := b.renderRules(page)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "def":
		if deps.Settings == nil || deps.Policy == nil {
			return
		}
		cur := deps.Settings.Get()
		if strings.EqualFold(cur.DefaultPolicy, "direct") {
			cur.DefaultPolicy = "proxy"
		} else {
			cur.DefaultPolicy = "direct"
		}
		if _, err := deps.Settings.Update(SettingsUpdate{AppSettings: cur}); err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Ошибка сохранения политики: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			return
		}
		_ = deps.Policy.ApplyRouting()
		b.syncRouterOSAfterPolicyChange(ctx)
		txt, rows := b.renderRules(0)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "add":
		txt, rows := b.renderRuleActionPicker()
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "act":
		if len(args) < 2 {
			return
		}
		act := "PROXY"
		target := ""
		switch args[1] {
		case "P":
			act = "PROXY"
		case "D":
			act = "DIRECT"
		case "X":
			act = "DROP"
		case "T":
			if len(args) < 3 || deps.Mgr == nil {
				return
			}
			cfgs, _ := deps.Mgr.ListConfigs()
			for _, c := range cfgs {
				if shortHash12(c.Name) == args[2] {
					target = strings.TrimSuffix(c.Name, ".conf")
					break
				}
			}
			if target == "" {
				return
			}
		default:
			return
		}
		sess := &tgBotSession{Step: "rule_pick_kind", RuleAction: act, RuleTarget: target}
		b.setSession(key, sess)
		lbl := act
		if target != "" {
			lbl += ":" + target
		}
		txt, rows := b.renderRuleKindPicker(lbl)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "k":
		if len(args) < 2 {
			return
		}
		sess := b.getSession(key)
		if sess == nil || sess.RuleAction == "" {
			sess = &tgBotSession{RuleAction: "PROXY"}
		}
		sess.RuleKind = args[1]
		sess.Step = "rule_matcher"
		example := ruleKindExample(sess.RuleKind)
		actLbl := sess.RuleAction
		if sess.RuleTarget != "" {
			actLbl += ":" + sess.RuleTarget
		}
		promptText := fmt.Sprintf(
			"➕ <b>Новое правило — шаг 3/3</b>\nДействие: <code>%s</code> · Тип: <code>%s:</code>\n\n"+
				"Отправьте значение (%s). Можно добавить комментарий через запятую или пробел, например:\n<code>%s Комментарий</code>",
			html.EscapeString(actLbl), html.EscapeString(sess.RuleKind),
			html.EscapeString(example), html.EscapeString(example),
		)
		if isGroup {
			promptText += "\n<i>Ответьте (Reply) на это сообщение.</i>"
		}
		pMsgID, _ := b.sendPrompt(ctx, st, chatID, threadID, msgID, isGroup, promptText, example)
		sess.PromptMsgID = pMsgID
		b.setSession(key, sess)

	case "chk":
		sess := &tgBotSession{Step: "rule_check"}
		promptText := "🔍 <b>Проверка правила</b>\nОтправьте домен или IP/CIDR (например <code>youtube.com</code> или <code>77.88.8.8</code>)."
		if isGroup {
			promptText += "\n<i>Ответьте (Reply) на это сообщение или используйте /check &lt;цель&gt;.</i>"
		}
		pMsgID, _ := b.sendPrompt(ctx, st, chatID, threadID, msgID, isGroup, promptText, "youtube.com")
		sess.PromptMsgID = pMsgID
		b.setSession(key, sess)

	case "del":
		page := 0
		if len(args) > 1 {
			page, _ = strconv.Atoi(args[1])
		}
		txt, rows := b.renderDeleteRuleMenu(page)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "d":
		if len(args) < 2 {
			return
		}
		resMsg, err := b.deleteRuleByHash(ctx, args[1])
		if err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ "+html.EscapeString(err.Error()),
				[][]tgInlineButton{{{Text: "⬅️ К правилам", CallbackData: "m:rl"}}})
			return
		}
		txt, rows := b.renderRules(0)
		b.editOrSend(ctx, st, chatID, threadID, msgID, resMsg+"\n\n"+txt, rows)

	case "up1":
		if len(args) < 2 {
			return
		}
		resMsg, err := b.promoteRuleToTopByHash(ctx, args[1])
		if err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ "+html.EscapeString(err.Error()),
				[][]tgInlineButton{{{Text: "⬅️ К правилам", CallbackData: "m:rl"}}})
			return
		}
		_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, resMsg, [][]tgInlineButton{
			{{Text: "🧭 Все правила", CallbackData: "m:rl"}, {Text: "➕ Добавить ещё", CallbackData: "rl:add"}},
		})
	}
}

func ruleKindExample(kind string) string {
	switch kind {
	case "wildcard":
		return "*.pionex.com"
	case "geosite":
		return "youtube"
	case "geoip":
		return "ru"
	case "cidr":
		return "1.1.1.0/24"
	case "full":
		return "api.example.com"
	case "keyword":
		return "tracker"
	case "regexp":
		return `^(.+\.)?site\.com$`
	default:
		return "youtube.com"
	}
}

func normalizeBotMatcherInput(kindHint, raw string, geo *GeoStore) (string, error) {
	m := strings.TrimSpace(raw)
	if m == "" {
		return "", fmt.Errorf("укажите условие правила")
	}
	lower := strings.ToLower(m)
	for _, pref := range []string{
		"geosite:", "geoip:", "domain:", "domain-suffix:", "suffix:",
		"full:", "keyword:", "domain-keyword:", "wildcard:", "glob:",
		"regexp:", "regex:", "cidr:", "ip-cidr:",
	} {
		if strings.HasPrefix(lower, pref) {
			return m, nil
		}
	}
	kind := strings.ToLower(strings.TrimSpace(kindHint))
	if kind != "" {
		if kind == "domain" && (strings.Contains(m, "*") || strings.Contains(m, "?")) {
			kind = "wildcard"
		}
		return kind + ":" + m, nil
	}
	if _, err := netip.ParseAddr(m); err == nil {
		return "cidr:" + m, nil
	}
	if _, err := netip.ParsePrefix(m); err == nil {
		return "cidr:" + m, nil
	}
	if strings.ContainsAny(m, "*?") {
		return "wildcard:" + m, nil
	}
	if strings.HasPrefix(m, "^") || strings.Contains(m, `\`) {
		return "regexp:" + m, nil
	}
	if strings.Contains(m, ".") {
		return "domain:" + strings.TrimPrefix(m, "."), nil
	}
	if geo != nil {
		gs := geo.Status()
		for _, cat := range gs.GeoSiteCategories {
			if strings.EqualFold(cat, m) {
				return "geosite:" + cat, nil
			}
		}
	}
	return "keyword:" + m, nil
}

func (b *TGBot) syncRouterOSAfterPolicyChange(ctx context.Context) string {
	deps := b.currentDeps()
	if deps.ROS == nil {
		return ""
	}
	ros := deps.ROS.Status()
	if !ros.Enabled && ros.Mode != ROSModeBGP {
		return ""
	}
	if ros.Mode == ROSModeAddressList && ros.AddressListSync == rosAddrListSyncRSC {
		deps.ROS.OnPolicyChanged()
		return "RSC sync запущен в фоне"
	}
	sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := deps.ROS.OnPolicyChangedSyncContext(sCtx, deps.Mgr); err != nil {
		return "ROS ошибка: " + truncateUTF8(err.Error(), 90)
	}
	st := deps.ROS.Status()
	if st.Mode == ROSModeBGP {
		return fmt.Sprintf("BGP: %d/%d", st.BGPRoutes, st.BGPDesiredRoutes)
	}
	return fmt.Sprintf("ROS %s: статика %d · DNS %d", st.Mode, st.StaticSynced, st.DynSynced)
}

func (b *TGBot) appendAndSaveRule(ctx context.Context, action, target, kindHint, rawCondition string) (PolicyRule, int, string, error) {
	deps := b.currentDeps()
	if deps.Policy == nil {
		return PolicyRule{}, 0, "", fmt.Errorf("policy engine unavailable")
	}

	cond := strings.TrimSpace(rawCondition)
	comment := ""
	if strings.Contains(cond, ",") {
		p := strings.SplitN(cond, ",", 2)
		cond = strings.TrimSpace(p[0])
		comment = strings.TrimSpace(p[1])
	} else {
		fields := strings.Fields(cond)
		if len(fields) > 1 {
			cond = fields[0]
			comment = strings.TrimSpace(strings.Join(fields[1:], " "))
		}
	}
	matcher, err := normalizeBotMatcherInput(kindHint, cond, deps.Geo)
	if err != nil {
		return PolicyRule{}, 0, "", err
	}

	actPrefix := strings.ToUpper(strings.TrimSpace(action))
	if actPrefix == "" {
		actPrefix = "PROXY"
	}
	if actPrefix == "PROXY" && strings.TrimSpace(target) != "" {
		actPrefix += ":" + strings.TrimSpace(target)
	}
	line := actPrefix + "," + matcher
	if comment != "" {
		line += "," + comment
	}
	parsed, ok := parsePolicyLine(1, line)
	if !ok {
		return PolicyRule{}, 0, "", fmt.Errorf("некорректное правило: %s", line)
	}
	canonicalLine := formatRuleLine(string(parsed.Action), parsed.Target, string(parsed.Kind), parsed.Value, parsed.Comment)
	newKey := strings.ToLower(ruleIdentity(parsed))

	b.rulesMu.Lock()
	defer b.rulesMu.Unlock()

	rawText, existing := deps.Policy.RawAndRules()
	for idx, r := range existing {
		if strings.ToLower(ruleIdentity(r)) == newKey {
			return r, idx + 1, "", fmt.Errorf("такое правило уже есть (#%d: %s)", idx+1, ruleIdentity(r))
		}
	}
	nextRaw := normalizeLF(rawText)
	if nextRaw != "" && !strings.HasSuffix(nextRaw, "\n") {
		nextRaw += "\n"
	}
	nextRaw += canonicalLine + "\n"

	saved, saveErr := deps.Policy.SaveRules(nextRaw)
	if saveErr != nil {
		return parsed, len(saved), "", fmt.Errorf("ошибка применения маршрутов: %w", saveErr)
	}
	rosNote := b.syncRouterOSAfterPolicyChange(ctx)
	return parsed, len(saved), rosNote, nil
}

func (b *TGBot) deleteRuleByHash(ctx context.Context, h12 string) (string, error) {
	deps := b.currentDeps()
	if deps.Policy == nil {
		return "", fmt.Errorf("policy engine unavailable")
	}
	b.rulesMu.Lock()
	defer b.rulesMu.Unlock()

	rawText, rules := deps.Policy.RawAndRules()
	var target *PolicyRule
	for i := range rules {
		if shortHash12(ruleIdentity(rules[i])) == h12 {
			r := rules[i]
			target = &r
			break
		}
	}
	if target == nil {
		return "", fmt.Errorf("правило не найдено (возможно список уже изменился)")
	}
	lines := strings.Split(normalizeLF(rawText), "\n")
	var kept []string
	removed := false
	for idx, ln := range lines {
		if !removed && idx+1 == target.LineNo {
			if p, ok := parsePolicyLine(idx+1, strings.TrimSpace(ln)); ok && ruleIdentity(p) == ruleIdentity(*target) {
				removed = true
				continue
			}
		}
		kept = append(kept, ln)
	}
	if !removed {
		return "", fmt.Errorf("не удалось сопоставить строку в rules.conf")
	}
	if _, err := deps.Policy.SaveRules(strings.Join(kept, "\n")); err != nil {
		return "", err
	}
	rosNote := b.syncRouterOSAfterPolicyChange(ctx)
	msg := fmt.Sprintf("🗑 Удалено правило <code>%s</code>", html.EscapeString(ruleIdentity(*target)))
	if rosNote != "" {
		msg += " · " + html.EscapeString(rosNote)
	}
	return msg, nil
}

func (b *TGBot) promoteRuleToTopByHash(ctx context.Context, h12 string) (string, error) {
	deps := b.currentDeps()
	if deps.Policy == nil {
		return "", fmt.Errorf("policy engine unavailable")
	}
	b.rulesMu.Lock()
	defer b.rulesMu.Unlock()

	rawText, rules := deps.Policy.RawAndRules()
	var target *PolicyRule
	for i := range rules {
		if shortHash12(ruleIdentity(rules[i])) == h12 {
			r := rules[i]
			target = &r
			break
		}
	}
	if target == nil {
		return "", fmt.Errorf("правило не найдено")
	}
	lines := strings.Split(normalizeLF(rawText), "\n")
	var headerComments []string
	var ruleLine string
	var rest []string
	readingHeader := true
	for idx, ln := range lines {
		tr := strings.TrimSpace(ln)
		if readingHeader && (tr == "" || strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, ";")) {
			headerComments = append(headerComments, ln)
			continue
		}
		readingHeader = false
		if ruleLine == "" && idx+1 == target.LineNo {
			ruleLine = ln
			continue
		}
		if tr == "" && idx == len(lines)-1 {
			continue
		}
		rest = append(rest, ln)
	}
	if ruleLine == "" {
		return "", fmt.Errorf("строка правила не найдена")
	}
	var rebuilt []string
	rebuilt = append(rebuilt, headerComments...)
	rebuilt = append(rebuilt, ruleLine)
	rebuilt = append(rebuilt, rest...)
	if _, err := deps.Policy.SaveRules(strings.Join(rebuilt, "\n") + "\n"); err != nil {
		return "", err
	}
	rosNote := b.syncRouterOSAfterPolicyChange(ctx)
	msg := fmt.Sprintf("⬆️ Правило <code>%s</code> поднято на позицию <b>#1</b>.", html.EscapeString(ruleIdentity(*target)))
	if rosNote != "" {
		msg += " " + html.EscapeString(rosNote)
	}
	return msg, nil
}

func (b *TGBot) cmdAddRule(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, fixedAction, args string) {
	raw := strings.TrimSpace(args)
	if raw == "" {
		if fixedAction == "" {
			txt, rows := b.renderRuleActionPicker()
			_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
			return
		}
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID,
			fmt.Sprintf("Использование: <code>/%s &lt;домен|*.маска|cidr|geosite:...&gt; [комментарий]</code>", strings.ToLower(fixedAction)),
			nil)
		return
	}

	action := fixedAction
	target := ""
	rest := raw
	if action == "" {
		var actStr string
		if strings.Contains(raw, ",") {
			p := strings.SplitN(raw, ",", 2)
			actStr = strings.TrimSpace(p[0])
			rest = strings.TrimSpace(p[1])
		} else {
			fields := strings.Fields(raw)
			if len(fields) < 2 {
				_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID,
					"Использование: <code>/rule PROXY|DIRECT|DROP &lt;условие&gt; [комментарий]</code>\nПример: <code>/rule PROXY *.pionex.com Биржа</code>", nil)
				return
			}
			actStr = fields[0]
			rest = strings.TrimSpace(strings.TrimPrefix(raw, actStr))
		}
		act, tun, ok := normalizeActionTarget(actStr)
		if !ok {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID,
				"❌ Неизвестное действие <code>"+html.EscapeString(actStr)+"</code>. Допустимо: <code>PROXY</code>, <code>PROXY:tun</code>, <code>DIRECT</code>, <code>DROP</code>.", nil)
			return
		}
		action = string(act)
		target = tun
	}

	rule, totalPos, rosNote, err := b.appendAndSaveRule(ctx, action, target, "", rest)
	if err != nil {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ "+html.EscapeString(err.Error()), nil)
		return
	}
	b.sendRuleAddedReply(ctx, st, chatID, threadID, msg.MessageID, rule, totalPos, rosNote)
}

func (b *TGBot) sendRuleAddedReply(ctx context.Context, st AppSettings, chatID string, threadID int, replyTo int64, rule PolicyRule, pos int, rosNote string) {
	h12 := shortHash12(ruleIdentity(rule))
	txt := fmt.Sprintf("✅ <b>Добавлено правило #%d:</b>\n<code>%s</code>", pos, html.EscapeString(ruleIdentity(rule)))
	if rule.Comment != "" {
		txt += "\nКомментарий: " + html.EscapeString(rule.Comment)
	}
	if deps := b.currentDeps(); deps.Policy != nil {
		txt += fmt.Sprintf("\nСтатика CIDR: <b>%d</b>", deps.Policy.Stats().StaticRoutes)
	}
	if rosNote != "" {
		txt += "\n🌐 " + html.EscapeString(rosNote)
	}
	rows := [][]tgInlineButton{
		{
			{Text: "⬆️ Поднять в #1", CallbackData: "rl:up1:" + h12},
			{Text: "❌ Удалить", CallbackData: "rl:d:" + h12},
		},
		{
			{Text: "➕ Добавить ещё", CallbackData: "rl:add"},
			{Text: "🧭 Все правила", CallbackData: "m:rl"},
		},
	}
	_, _ = b.sendMessage(ctx, st, chatID, threadID, replyTo, txt, rows)
}

func (b *TGBot) cmdDelRule(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, args string) {
	deps := b.currentDeps()
	if deps.Policy == nil {
		return
	}
	q := strings.TrimSpace(args)
	if q == "" {
		txt, rows := b.renderDeleteRuleMenu(0)
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
		return
	}
	_, rules := deps.Policy.RawAndRules()
	var hashToDel string
	if idxNum, err := strconv.Atoi(strings.TrimPrefix(q, "#")); err == nil && idxNum >= 1 && idxNum <= len(rules) {
		hashToDel = shortHash12(ruleIdentity(rules[idxNum-1]))
	} else {
		lq := strings.ToLower(q)
		for _, r := range rules {
			mStr := strings.ToLower(fmt.Sprintf("%s:%s", r.Kind, r.Value))
			if mStr == lq || strings.ToLower(r.Value) == lq || strings.ToLower(ruleIdentity(r)) == lq {
				hashToDel = shortHash12(ruleIdentity(r))
				break
			}
		}
	}
	if hashToDel == "" {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ Правило <code>"+html.EscapeString(q)+"</code> не найдено. Посмотрите номера через /rules.", nil)
		return
	}
	resMsg, err := b.deleteRuleByHash(ctx, hashToDel)
	if err != nil {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ "+html.EscapeString(err.Error()), nil)
		return
	}
	_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, resMsg, [][]tgInlineButton{
		{{Text: "🧭 Все правила", CallbackData: "m:rl"}, {Text: "⬅️ В меню", CallbackData: "m:home"}},
	})
}

func (b *TGBot) cmdCheckRule(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, args string) {
	deps := b.currentDeps()
	if deps.Policy == nil {
		return
	}
	q := strings.TrimSpace(args)
	if q == "" {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "Использование: <code>/check youtube.com</code> или <code>/check 77.88.8.8</code>", nil)
		return
	}
	matchQ := q
	var addr netip.Addr
	if a, err := netip.ParseAddr(q); err == nil {
		addr = a
	} else if pfx, err := netip.ParsePrefix(q); err == nil && pfx.Addr().Is4() && pfx.Bits() == 32 {
		addr = pfx.Addr()
		matchQ = addr.String()
	}
	res := deps.Policy.TestQuery(matchQ)
	act := string(res.Action)
	if res.Target != "" {
		act += ":" + res.Target
	}
	txt := fmt.Sprintf("🔍 <b>Проверка: <code>%s</code></b>\nИтог: <b>%s</b>\nСовпадение: <code>%s</code> (<code>%s</code>)",
		html.EscapeString(q), html.EscapeString(act), html.EscapeString(res.MatchedBy), html.EscapeString(res.Kind))
	if addr.Is4() && deps.ROS != nil && deps.ROS.dynStore != nil {
		if entry, ok := deps.ROS.dynStore.lookupDNSRoute(addr); ok && entry.Domain != "" {
			txt += fmt.Sprintf("\nDNS-наблюдение ROS: <code>%s</code> (правило <code>%s</code>)",
				html.EscapeString(entry.Domain), html.EscapeString(entry.Rule))
		}
	}
	_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, [][]tgInlineButton{
		{{Text: "🧭 Правила", CallbackData: "m:rl"}, {Text: "⬅️ В меню", CallbackData: "m:home"}},
	})
}

// =========================================================================
// VPS Fleet & Multi-VPS Client Flows
// =========================================================================

func (b *TGBot) findVPSByHash(h12 string) (VPSServerView, bool) {
	deps := b.currentDeps()
	if deps.VPS == nil {
		return VPSServerView{}, false
	}
	fv := deps.VPS.View()
	for _, s := range fv.Servers {
		if shortHash12(s.ID) == h12 {
			return s, true
		}
	}
	return VPSServerView{}, false
}

func (b *TGBot) findClientByHash(vpsHash, cliHash string) (VPSServerView, FleetClient, bool) {
	deps := b.currentDeps()
	if deps.VPS == nil {
		return VPSServerView{}, FleetClient{}, false
	}
	fv := deps.VPS.View()
	srvByID := map[string]VPSServerView{}
	for _, s := range fv.Servers {
		if shortHash12(s.ID) == vpsHash {
			srvByID[s.ID] = s
		}
	}
	for _, c := range fv.Clients {
		if s, ok := srvByID[c.VPSID]; ok && shortHash12(c.ClientName) == cliHash {
			return s, c, true
		}
	}
	return VPSServerView{}, FleetClient{}, false
}

func (b *TGBot) renderVPSMenu() (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	if deps.VPS == nil {
		return "VPS Fleet недоступен.", [][]tgInlineButton{{{Text: "⬅️ В меню", CallbackData: "m:home"}}}
	}
	fv := deps.VPS.View()
	var lines []string
	lines = append(lines, fmt.Sprintf("📡 <b>VPS Fleet</b> (серверов: <b>%d</b> · клиентов: <b>%d</b>)",
		len(fv.Servers), len(fv.Clients)))

	onlineByVPS := map[string]int{}
	for _, c := range fv.Clients {
		if c.IsOnline {
			onlineByVPS[c.VPSID]++
		}
	}

	var rows [][]tgInlineButton
	if len(fv.Servers) == 0 {
		lines = append(lines, "\nVPS ещё не добавлены. Нажмите «Добавить VPS» или используйте:\n<code>/addvps Имя IP_или_домен AdminToken</code>")
	} else {
		lines = append(lines, "")
		for _, s := range fv.Servers {
			badge := "🟢"
			if s.LastError != "" {
				badge = "🔴"
			} else if s.LastCheckedAt.IsZero() {
				badge = "⚪"
			}
			preset := s.LastPreset
			if preset == "" {
				preset = "—"
			}
			line := fmt.Sprintf("%s <b>%s</b> (<code>%s:%d</code>) · %s :%d · кл: %d (онл: %d)",
				badge, html.EscapeString(s.Name), html.EscapeString(s.APIHost), s.APIPort,
				html.EscapeString(preset), s.LastPort, s.ClientCount, onlineByVPS[s.ID])
			if s.LastError != "" {
				line += "\n   └ ⚠️ " + html.EscapeString(truncateUTF8(s.LastError, 75))
			}
			lines = append(lines, line)
			rows = append(rows, []tgInlineButton{{
				Text:         fmt.Sprintf("%s %s (%d кл.)", badge, s.Name, s.ClientCount),
				CallbackData: "vps:v:" + shortHash12(s.ID),
			}})
		}
	}

	var unadded []VPSDiscoveryCandidate
	for _, cand := range fv.Candidates {
		if !cand.AlreadySet {
			unadded = append(unadded, cand)
		}
	}
	if len(unadded) > 0 {
		lines = append(lines, fmt.Sprintf("\n🔎 Найдено в локальных туннелях (ещё не в Fleet): %d", len(unadded)))
		for _, cand := range unadded {
			if len(rows) >= 12 {
				break
			}
			rows = append(rows, []tgInlineButton{{
				Text:         fmt.Sprintf("➕ Подключить %s (%s)", cand.Name, cand.APIHost),
				CallbackData: "vps:cand:" + shortHash12(cand.ConfigName),
			}})
		}
	}

	rows = append(rows, []tgInlineButton{
		{Text: "🎟 Создать клиента", CallbackData: "vps:newc"},
		{Text: "➕ Добавить VPS", CallbackData: "vps:add"},
	})
	rows = append(rows, []tgInlineButton{
		{Text: "👥 Все клиенты", CallbackData: "vps:clis:0"},
		{Text: "🔄 Опросить все VPS", CallbackData: "vps:all"},
	})
	rows = append(rows, []tgInlineButton{{Text: "⬅️ В меню", CallbackData: "m:home"}})
	return strings.Join(lines, "\n"), rows
}

func (b *TGBot) renderVPSDetail(s VPSServerView) (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	fv := deps.VPS.View()
	online := 0
	for _, c := range fv.Clients {
		if c.VPSID == s.ID && c.IsOnline {
			online++
		}
	}
	badge := "🟢"
	statusText := "Онлайн"
	if s.LastError != "" {
		badge = "🔴"
		statusText = "Ошибка: " + s.LastError
	} else if s.LastCheckedAt.IsZero() {
		badge = "⚪"
		statusText = "Не проверялся"
	}
	proto := "HTTPS"
	if !s.UseHTTPS {
		proto = "HTTP"
	}
	lines := []string{
		fmt.Sprintf("%s <b>VPS: %s</b>", badge, html.EscapeString(s.Name)),
		fmt.Sprintf("API: <code>%s://%s:%d</code> · %s", proto, html.EscapeString(s.APIHost), s.APIPort, html.EscapeString(truncateUTF8(statusText, 120))),
		fmt.Sprintf("Маскировка: <code>%s</code> · Порт WG: <b>%d</b>", html.EscapeString(s.LastPreset), s.LastPort),
		fmt.Sprintf("Endpoint: <code>%s</code> (режим: <code>%s</code>)", html.EscapeString(s.LastEndpoint), html.EscapeString(s.LastEndpointMode)),
		fmt.Sprintf("Клиентов: <b>%d</b> (онлайн: <b>%d</b>)", s.ClientCount, online),
	}
	if s.LastPublicIPv4 != "" || s.LastPublicIPv6 != "" {
		lines = append(lines, fmt.Sprintf("Публ. IP: <code>%s</code> %s", html.EscapeString(s.LastPublicIPv4), html.EscapeString(s.LastPublicIPv6)))
	}
	vh := shortHash12(s.ID)
	rows := [][]tgInlineButton{
		{
			{Text: "🎟 Создать клиента тут", CallbackData: "vps:new1:" + vh},
			{Text: fmt.Sprintf("👥 Клиенты (%d)", s.ClientCount), CallbackData: "vps:cs:" + vh},
		},
		{
			{Text: "🔄 Обновить статус", CallbackData: "vps:rf:" + vh},
			{Text: "🎭 Маскировка", CallbackData: "vps:pre:" + vh},
		},
		{
			{Text: "🌐 Endpoint", CallbackData: "vps:ep:" + vh},
			{Text: "🔁 Ротация", CallbackData: "vps:rot:" + vh},
		},
		{
			{Text: "🗑 Удалить VPS", CallbackData: "vps:del:" + vh},
			{Text: "⬅️ Все VPS", CallbackData: "m:vps"},
		},
	}
	return strings.Join(lines, "\n"), rows
}

func (b *TGBot) refreshStaleVPS(ctx context.Context, maxAge time.Duration, vpsID string) {
	deps := b.currentDeps()
	if deps.VPS == nil {
		return
	}
	rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	deps.VPS.RefreshIfStale(rCtx, maxAge, vpsID)
}

func formatFleetClientStatus(c FleetClient) (dot, status string) {
	dot = "⚪"
	status = "offline"
	if c.IsOnline {
		dot = "🟢"
		if c.HandshakeAge >= 0 {
			return dot, formatHumanDuration(time.Duration(c.HandshakeAge)*time.Second) + " назад"
		}
		return dot, "online"
	}
	if c.HandshakeAge >= 0 {
		status = fmt.Sprintf("offline (%s назад)", formatHumanDuration(time.Duration(c.HandshakeAge)*time.Second))
	}
	return dot, status
}

func (b *TGBot) renderVPSClientsList(vpsID string, page int) (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	fv := deps.VPS.View()
	var title string
	var list []FleetClient
	for _, c := range fv.Clients {
		if vpsID == "" || c.VPSID == vpsID {
			list = append(list, c)
		}
	}
	if vpsID != "" {
		if s, ok := b.findVPSByHash(shortHash12(vpsID)); ok {
			title = fmt.Sprintf("👥 <b>Клиенты VPS %s</b> (%d)", html.EscapeString(s.Name), len(list))
		}
	}
	if title == "" {
		title = fmt.Sprintf("👥 <b>Все клиенты VPS Fleet</b> (%d)", len(list))
	}

	const perPage = 8
	totalPages := (len(list) + perPage - 1) / perPage
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	var lines []string
	lines = append(lines, title)
	var rows [][]tgInlineButton
	if len(list) == 0 {
		lines = append(lines, "\nКлиентов пока нет.")
	} else {
		start := page * perPage
		end := start + perPage
		if end > len(list) {
			end = len(list)
		}
		for i := start; i < end; i++ {
			c := list[i]
			dot, hs := formatFleetClientStatus(c)
			tgMark := ""
			if c.TGChatID != "" {
				tgMark = " · 📨"
			}
			lines = append(lines, fmt.Sprintf("%s <b>%s</b> [%s] · %s · ↓%s ↑%s%s",
				dot, html.EscapeString(c.ClientName), html.EscapeString(c.VPSName),
				html.EscapeString(hs), formatBytesHuman(c.TxBytes), formatBytesHuman(c.RxBytes), tgMark))
			btnText := fmt.Sprintf("%s %s", dot, c.ClientName)
			if vpsID == "" && c.VPSName != "" {
				btnText += " (" + c.VPSName + ")"
			}
			rows = append(rows, []tgInlineButton{{
				Text:         truncateUTF8(btnText, 48),
				CallbackData: fmt.Sprintf("cli:v:%s:%s", shortHash12(c.VPSID), shortHash12(c.ClientName)),
			}})
		}
		if totalPages > 1 {
			var nav []tgInlineButton
			if vpsID != "" {
				vh := shortHash12(vpsID)
				if page > 0 {
					nav = append(nav, tgInlineButton{Text: "⬅️", CallbackData: fmt.Sprintf("vps:cp:%s:%d", vh, page-1)})
				}
				if page+1 < totalPages {
					nav = append(nav, tgInlineButton{Text: "➡️", CallbackData: fmt.Sprintf("vps:cp:%s:%d", vh, page+1)})
				}
			} else {
				if page > 0 {
					nav = append(nav, tgInlineButton{Text: "⬅️", CallbackData: fmt.Sprintf("vps:clis:%d", page-1)})
				}
				if page+1 < totalPages {
					nav = append(nav, tgInlineButton{Text: "➡️", CallbackData: fmt.Sprintf("vps:clis:%d", page+1)})
				}
			}
			if len(nav) > 0 {
				rows = append(rows, nav)
			}
		}
	}
	if vpsID != "" {
		vh := shortHash12(vpsID)
		rows = append(rows, []tgInlineButton{
			{Text: "🔄 Обновить", CallbackData: fmt.Sprintf("vps:rfc:%s:%d", vh, page)},
			{Text: "⬅️ Назад к VPS", CallbackData: "vps:v:" + vh},
		})
	} else {
		rows = append(rows, []tgInlineButton{
			{Text: "🔄 Обновить", CallbackData: fmt.Sprintf("vps:rfcs:%d", page)},
			{Text: "⬅️ К списку VPS", CallbackData: "m:vps"},
		})
	}
	return strings.Join(lines, "\n"), rows
}

func (b *TGBot) renderAllClients(page int) (string, [][]tgInlineButton) {
	return b.renderVPSClientsList("", page)
}

func (b *TGBot) renderMultiVPSClientPicker(sess *tgBotSession) (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	fv := deps.VPS.View()
	if len(fv.Servers) == 0 {
		return "Нет добавленных VPS. Сначала добавьте VPS (/addvps).", [][]tgInlineButton{
			{{Text: "➕ Добавить VPS", CallbackData: "vps:add"}, {Text: "⬅️ Назад", CallbackData: "m:vps"}},
		}
	}
	var rows [][]tgInlineButton
	selectedCount := 0
	for _, s := range fv.Servers {
		checked := sess != nil && sess.SelectedVPS != nil && sess.SelectedVPS[s.ID]
		mark := "⬜"
		if checked {
			mark = "✅"
			selectedCount++
		}
		rows = append(rows, []tgInlineButton{{
			Text:         fmt.Sprintf("%s %s (%s)", mark, s.Name, s.APIHost),
			CallbackData: "nc:tg:" + shortHash12(s.ID),
		}})
	}
	rows = append(rows, []tgInlineButton{
		{Text: "☑️ Выбрать все VPS", CallbackData: "nc:all"},
		{Text: "Сбросить", CallbackData: "nc:clr"},
	})
	if selectedCount > 0 {
		rows = append(rows, []tgInlineButton{
			{Text: fmt.Sprintf("➡️ Далее (выбрано: %d)", selectedCount), CallbackData: "nc:go"},
		})
	}
	rows = append(rows, []tgInlineButton{{Text: "⬅️ Отмена", CallbackData: "m:vps"}})
	return fmt.Sprintf("🎟 <b>Создание подключений на VPS</b>\nВыберите один, несколько или все серверы (%d выбрано):", selectedCount), rows
}

func (b *TGBot) handleVPSCallback(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, msgID int64, key tgBotSessionKey, isGroup bool, args []string) {
	if len(args) == 0 {
		return
	}
	deps := b.currentDeps()
	if deps.VPS == nil {
		return
	}
	switch args[0] {
	case "all":
		fv := deps.VPS.View()
		for _, s := range fv.Servers {
			rCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			_, _ = deps.VPS.RefreshServer(rCtx, s.ID, false, false, "Ручной опрос из Telegram")
			cancel()
		}
		txt, rows := b.renderVPSMenu()
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "add":
		sess := &tgBotSession{Step: "vps_add_name"}
		pText := "➕ <b>Добавление VPS — шаг 1/3</b>\nОтправьте короткое имя сервера (например <code>NL-1</code> или <code>DE-Frankfurt</code>)."
		if isGroup {
			pText += "\n<i>Ответьте (Reply) на это сообщение.</i>"
		}
		pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msgID, isGroup, pText, "NL-1")
		sess.PromptMsgID = pID
		b.setSession(key, sess)

	case "cand":
		if len(args) < 2 {
			return
		}
		fv := deps.VPS.View()
		var cand *VPSDiscoveryCandidate
		for i := range fv.Candidates {
			if shortHash12(fv.Candidates[i].ConfigName) == args[1] {
				cand = &fv.Candidates[i]
				break
			}
		}
		if cand == nil {
			return
		}
		sess := &tgBotSession{
			Step:    "vps_add_token",
			VPSName: cand.Name,
			VPSHost: cand.APIHost,
			VPSPort: cand.APIPort,
		}
		pText := fmt.Sprintf("➕ <b>Подключение VPS %s</b> (<code>%s:%d</code>)\nОтправьте <b>Admin Token</b> (<code>awg_adm_...</code>).",
			html.EscapeString(cand.Name), html.EscapeString(cand.APIHost), cand.APIPort)
		if isGroup {
			pText += "\n⚠️ <i>Бот попытается удалить сообщение с токеном из группы после чтения. Безопаснее делать это в ЛС с ботом.</i>"
		}
		pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msgID, isGroup, pText, "awg_adm_...")
		sess.PromptMsgID = pID
		b.setSession(key, sess)

	case "newc":
		sess := &tgBotSession{Step: "nc_pick_vps", SelectedVPS: map[string]bool{}}
		b.setSession(key, sess)
		txt, rows := b.renderMultiVPSClientPicker(sess)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "new1":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		sess := &tgBotSession{
			Step:        "nc_client_name",
			SelectedVPS: map[string]bool{srv.ID: true},
		}
		pText := fmt.Sprintf("🎟 <b>Новый клиент на VPS %s</b>\nОтправьте имя клиента (например <code>alex_iphone</code>).\nМожно добавить параметры, например: <code>alex mtu=1360</code>",
			html.EscapeString(srv.Name))
		if isGroup {
			pText += "\n<i>Ответьте (Reply) на это сообщение.</i>"
		}
		pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msgID, isGroup, pText, "alex_iphone")
		sess.PromptMsgID = pID
		b.setSession(key, sess)

	case "clis":
		page := 0
		if len(args) > 1 {
			page, _ = strconv.Atoi(args[1])
		}
		b.refreshStaleVPS(ctx, 15*time.Second, "")
		txt, rows := b.renderAllClients(page)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "rfcs":
		page := 0
		if len(args) > 1 {
			page, _ = strconv.Atoi(args[1])
		}
		fv := deps.VPS.View()
		for _, s := range fv.Servers {
			rCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			_, _ = deps.VPS.RefreshServer(rCtx, s.ID, false, false, "Обновление списка клиентов из Telegram")
			cancel()
		}
		txt, rows := b.renderAllClients(page)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "v":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ VPS не найден.", [][]tgInlineButton{{{Text: "⬅️ VPS Fleet", CallbackData: "m:vps"}}})
			return
		}
		b.refreshStaleVPS(ctx, 15*time.Second, srv.ID)
		if updated, ok := b.findVPSByHash(args[1]); ok {
			srv = updated
		}
		txt, rows := b.renderVPSDetail(srv)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "rf":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, _ = deps.VPS.RefreshServer(rCtx, srv.ID, false, false, "Обновление из Telegram")
		cancel()
		if updated, ok := b.findVPSByHash(args[1]); ok {
			srv = updated
		}
		txt, rows := b.renderVPSDetail(srv)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "cs":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		b.refreshStaleVPS(ctx, 15*time.Second, srv.ID)
		txt, rows := b.renderVPSClientsList(srv.ID, 0)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "cp":
		if len(args) < 3 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		page, _ := strconv.Atoi(args[2])
		b.refreshStaleVPS(ctx, 15*time.Second, srv.ID)
		txt, rows := b.renderVPSClientsList(srv.ID, page)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "rfc":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		page := 0
		if len(args) > 2 {
			page, _ = strconv.Atoi(args[2])
		}
		rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, _ = deps.VPS.RefreshServer(rCtx, srv.ID, false, false, "Обновление клиентов из Telegram")
		cancel()
		txt, rows := b.renderVPSClientsList(srv.ID, page)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "pre":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		var rows [][]tgInlineButton
		var row []tgInlineButton
		for _, p := range srv.Presets {
			if p.ID == "custom" {
				continue
			}
			row = append(row, tgInlineButton{
				Text:         p.Label,
				CallbackData: fmt.Sprintf("vps:sp:%s:%s", args[1], p.ID),
			})
			if len(row) == 2 {
				rows = append(rows, row)
				row = nil
			}
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
		rows = append(rows, []tgInlineButton{{Text: "⬅️ Назад", CallbackData: "vps:v:" + args[1]}})
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("🎭 <b>Выберите маскировку для %s</b> (текущая: <code>%s</code>):", html.EscapeString(srv.Name), html.EscapeString(srv.LastPreset)), rows)

	case "sp":
		if len(args) < 3 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		aCtx, cancel := context.WithTimeout(ctx, 65*time.Second)
		res, err := deps.VPS.ApplyServerPreset(aCtx, srv.ID, args[2], "", "")
		cancel()
		if err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Ошибка смены маскировки: <code>"+html.EscapeString(err.Error())+"</code>",
				[][]tgInlineButton{{{Text: "⬅️ Назад", CallbackData: "vps:v:" + args[1]}}})
			return
		}
		if updated, ok := b.findVPSByHash(args[1]); ok {
			srv = updated
		}
		txt, rows := b.renderVPSDetail(srv)
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("✅ Маскировка изменена на <code>%s</code> (уведомлено клиентов в ТГ: %d).\n\n%s",
				html.EscapeString(args[2]), res.NotifiedTG, txt), rows)

	case "ep":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		ipv4Label := "🌐 IPv4"
		if srv.LastPublicIPv4 != "" {
			ipv4Label += " (" + srv.LastPublicIPv4 + ")"
		}
		rows := [][]tgInlineButton{
			{
				{Text: ipv4Label, CallbackData: "vps:sep:" + args[1] + ":4"},
				{Text: "🌐 IPv6", CallbackData: "vps:sep:" + args[1] + ":6"},
			},
			{
				{Text: "🎯 Домен / custom", CallbackData: "vps:sep:" + args[1] + ":c"},
				{Text: "⬅️ Назад", CallbackData: "vps:v:" + args[1]},
			},
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("🌐 <b>Смена внешнего Endpoint для %s</b>\nТекущий: <code>%s</code>",
				html.EscapeString(srv.Name), html.EscapeString(srv.LastEndpoint)), rows)

	case "sep":
		if len(args) < 3 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		if args[2] == "c" {
			sess := &tgBotSession{Step: "vps_ep_custom", VPSID: srv.ID, VPSName: srv.Name}
			pText := fmt.Sprintf("🌐 Введите домен или IP для Endpoint VPS <b>%s</b> (например <code>vpn.example.com</code>):", html.EscapeString(srv.Name))
			if isGroup {
				pText += "\n<i>Ответьте (Reply) на это сообщение.</i>"
			}
			pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msgID, isGroup, pText, "vpn.example.com")
			sess.PromptMsgID = pID
			b.setSession(key, sess)
			return
		}
		target := "ipv4"
		if args[2] == "6" {
			target = "ipv6"
		}
		eCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		res, err := deps.VPS.SwitchServerEndpoint(eCtx, srv.ID, target, false)
		cancel()
		if err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Ошибка смены Endpoint: <code>"+html.EscapeString(err.Error())+"</code>",
				[][]tgInlineButton{{{Text: "⬅️ Назад", CallbackData: "vps:v:" + args[1]}}})
			return
		}
		if updated, ok := b.findVPSByHash(args[1]); ok {
			srv = updated
		}
		txt, rows := b.renderVPSDetail(srv)
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("✅ Endpoint обновлён (<code>%s</code>, уведомлено в ТГ: %d).\n\n%s",
				html.EscapeString(target), res.NotifiedTG, txt), rows)

	case "rot":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("⚠️ <b>Ротация VPS %s?</b>\nСменятся UDP-порт, ключи и параметры обфускации; локальные туннели и подписчики в ТГ будут обновлены автоматически.", html.EscapeString(srv.Name)),
			[][]tgInlineButton{
				{{Text: "🔁 Да, выполнить ротацию", CallbackData: "vps:rot!:" + args[1]}, {Text: "❌ Отмена", CallbackData: "vps:v:" + args[1]}},
			})

	case "rot!":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		rCtx, cancel := context.WithTimeout(ctx, 65*time.Second)
		res, err := deps.VPS.RotateServer(rCtx, srv.ID, "")
		cancel()
		if err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Ошибка ротации: <code>"+html.EscapeString(err.Error())+"</code>",
				[][]tgInlineButton{{{Text: "⬅️ Назад", CallbackData: "vps:v:" + args[1]}}})
			return
		}
		if updated, ok := b.findVPSByHash(args[1]); ok {
			srv = updated
		}
		txt, rows := b.renderVPSDetail(srv)
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("✅ Ротация выполнена! Клиентов: %d · уведомлено в ТГ: %d.\n\n%s", res.ClientCount, res.NotifiedTG, txt), rows)

	case "del":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("⚠️ Удалить VPS <b>%s</b> из панели? (Сам удалённый сервер не отключается, удаляется только запись в контейнере.)", html.EscapeString(srv.Name)),
			[][]tgInlineButton{
				{{Text: "🗑 Да, удалить", CallbackData: "vps:del!:" + args[1]}, {Text: "❌ Отмена", CallbackData: "vps:v:" + args[1]}},
			})

	case "del!":
		if len(args) < 2 {
			return
		}
		srv, ok := b.findVPSByHash(args[1])
		if !ok {
			return
		}
		if err := deps.VPS.DeleteServer(srv.ID); err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		txt, rows := b.renderVPSMenu()
		b.editOrSend(ctx, st, chatID, threadID, msgID, "🗑 VPS удалён.\n\n"+txt, rows)
	}
}

func (b *TGBot) handleNewClientCallback(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, msgID int64, key tgBotSessionKey, isGroup bool, args []string) {
	if len(args) == 0 {
		return
	}
	deps := b.currentDeps()
	if deps.VPS == nil {
		return
	}
	sess := b.getSession(key)
	if sess == nil {
		sess = &tgBotSession{Step: "nc_pick_vps", SelectedVPS: map[string]bool{}}
	}
	if sess.SelectedVPS == nil {
		sess.SelectedVPS = map[string]bool{}
	}
	switch args[0] {
	case "tg":
		if len(args) < 2 {
			return
		}
		if srv, ok := b.findVPSByHash(args[1]); ok {
			sess.SelectedVPS[srv.ID] = !sess.SelectedVPS[srv.ID]
		}
		b.setSession(key, sess)
		txt, rows := b.renderMultiVPSClientPicker(sess)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "all":
		for _, s := range deps.VPS.View().Servers {
			sess.SelectedVPS[s.ID] = true
		}
		b.setSession(key, sess)
		txt, rows := b.renderMultiVPSClientPicker(sess)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "clr":
		sess.SelectedVPS = map[string]bool{}
		b.setSession(key, sess)
		txt, rows := b.renderMultiVPSClientPicker(sess)
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "go":
		sess.Step = "nc_client_name"
		names := b.selectedVPSNames(sess)
		pText := fmt.Sprintf("🎟 <b>Новый клиент — шаг 2/3</b>\nСерверы (%d): <code>%s</code>\n\nОтправьте имя клиента (например <code>alex_iphone</code>). При желании добавьте параметры (<code>mtu=1360 endpoint=ipv4 dns=1.1.1.1</code>).",
			len(names), html.EscapeString(strings.Join(names, ", ")))
		if isGroup {
			pText += "\n<i>Ответьте (Reply) на это сообщение.</i>"
		}
		pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msgID, isGroup, pText, "alex_iphone")
		sess.PromptMsgID = pID
		b.setSession(key, sess)

	case "dlv":
		if len(args) < 2 {
			return
		}
		b.executeMultiVPSClientCreate(ctx, st, chatID, threadID, msgID, key, sess, strings.Join(args[1:], ":"))
	}
}

func (b *TGBot) selectedVPSNames(sess *tgBotSession) []string {
	deps := b.currentDeps()
	if deps.VPS == nil || sess == nil {
		return nil
	}
	var out []string
	for _, s := range deps.VPS.View().Servers {
		if sess.SelectedVPS[s.ID] {
			out = append(out, s.Name)
		}
	}
	return out
}

func (b *TGBot) renderClientDeliveryPicker(sess *tgBotSession) (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	names := b.selectedVPSNames(sess)
	rows := [][]tgInlineButton{
		{{Text: "📩 Отправить сюда (QR + .conf + vpn://)", CallbackData: "nc:dlv:here"}},
		{{Text: "📩 Сюда + автообновления в этот чат/топик", CallbackData: "nc:dlv:here_bind"}},
		{
			{Text: "📲 На роутер (в туннели)", CallbackData: "nc:dlv:router"},
			{Text: "🚀 На роутер + Primary", CallbackData: "nc:dlv:activate"},
		},
	}
	if deps.VPS != nil {
		for _, ct := range deps.VPS.View().Contacts {
			if len(rows) >= 10 {
				break
			}
			rows = append(rows, []tgInlineButton{{
				Text:         "👤 Отправить контакту: " + truncateUTF8(ct.Name, 26),
				CallbackData: "nc:dlv:ct:" + shortHash12(ct.ID),
			}})
		}
	}
	rows = append(rows, []tgInlineButton{{Text: "❌ Отмена", CallbackData: "w:can"}})
	return fmt.Sprintf("🎟 <b>Создание <code>%s</code> на %d VPS (%s)</b>\nКуда выдать готовые конфигурации?",
		html.EscapeString(sess.ClientName), len(names), html.EscapeString(strings.Join(names, ", "))), rows
}

func buildSafeLocalConfName(clientName, vpsName string, multiple bool) string {
	clean := func(s string) string {
		var sb strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
				sb.WriteRune(r)
			} else if unicode.IsSpace(r) || r == '.' {
				sb.WriteByte('-')
			}
		}
		return strings.Trim(sb.String(), "-_")
	}
	c := clean(clientName)
	if c == "" {
		c = "tun"
	}
	if !multiple {
		if len(c) > 15 {
			c = c[:15]
		}
		return c + ".conf"
	}
	v := clean(vpsName)
	if v == "" {
		v = "vps"
	}
	if len(v) > 6 {
		v = v[:6]
	}
	maxC := 15 - 1 - len(v)
	if maxC < 1 {
		maxC = 1
	}
	if len(c) > maxC {
		c = c[:maxC]
	}
	combined := c + "_" + v
	if len(combined) > 15 {
		combined = combined[:15]
	}
	return combined + ".conf"
}

func parseClientCreateText(raw string) CreateVPSClientRequest {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return CreateVPSClientRequest{}
	}
	req := CreateVPSClientRequest{Name: fields[0]}
	for _, tok := range fields[1:] {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "dns":
			req.DNS = strings.TrimSpace(v)
		case "mtu":
			req.MTU = strings.TrimSpace(v)
		case "allowed", "allowed_ips":
			req.AllowedIPs = strings.TrimSpace(v)
		case "keepalive":
			req.Keepalive = strings.TrimSpace(v)
		case "endpoint", "ep":
			req.Endpoint = strings.TrimSpace(v)
		}
	}
	return req
}

func (b *TGBot) executeMultiVPSClientCreate(ctx context.Context, st AppSettings, chatID string, threadID int, msgID int64, key tgBotSessionKey, sess *tgBotSession, dlvMode string) {
	deps := b.currentDeps()
	if deps.VPS == nil || sess == nil || sess.ClientName == "" {
		return
	}
	fv := deps.VPS.View()
	var targets []VPSServerView
	for _, s := range fv.Servers {
		if sess.SelectedVPS[s.ID] {
			targets = append(targets, s)
		}
	}
	if len(targets) == 0 {
		b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Не выбран ни один VPS.", nil)
		return
	}

	var contact *TGContact
	if strings.HasPrefix(dlvMode, "ct:") {
		ch := strings.TrimPrefix(dlvMode, "ct:")
		for i := range fv.Contacts {
			if shortHash12(fv.Contacts[i].ID) == ch {
				c := fv.Contacts[i]
				contact = &c
				break
			}
		}
		if contact == nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Контакт не найден.", nil)
			return
		}
	}
	// Resolve contact passed from args when callback split on ":"
	if dlvMode == "ct" && sess.DeliverChat != "" {
		contact = &TGContact{ChatID: sess.DeliverChat, Name: sess.DeliverLabel}
	}

	b.clearSession(key)
	b.editOrSend(ctx, st, chatID, threadID, msgID,
		fmt.Sprintf("⏳ Создаю подключение <code>%s</code> на %d VPS...", html.EscapeString(sess.ClientName), len(targets)), nil)

	baseReq := parseClientCreateText(sess.ClientName + " " + sess.ClientExtra)
	if dlvMode == "here_bind" {
		baseReq.TGChatID = chatID
		baseReq.TGThreadID = threadID
		baseReq.TGLabel = "Чат " + chatID
		baseReq.TGAutoSend = true
	} else if contact != nil {
		baseReq.TGChatID = contact.ChatID
		baseReq.TGThreadID = contact.ThreadID
		baseReq.TGLabel = contact.Name
		baseReq.TGAutoSend = true
	}

	var summary []string
	multiple := len(targets) > 1
	activated := false
	for _, srv := range targets {
		cCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
		payload, err := deps.VPS.CreateClient(cCtx, srv.ID, baseReq)
		cancel()
		if err != nil {
			summary = append(summary, fmt.Sprintf("❌ <b>%s</b>: %s", html.EscapeString(srv.Name), html.EscapeString(truncateUTF8(err.Error(), 90))))
			continue
		}

		line := fmt.Sprintf("✅ <b>%s</b>: <code>%s</code> (%s)",
			html.EscapeString(srv.Name), html.EscapeString(payload.Client.ClientName), html.EscapeString(payload.Client.IPv4))

		switch {
		case dlvMode == "router" || dlvMode == "activate":
			doActivate := dlvMode == "activate" && !activated
			localName := buildSafeLocalConfName(payload.Client.ClientName, srv.Name, multiple)
			iCtx, iCancel := context.WithTimeout(ctx, 40*time.Second)
			imported, iErr := deps.VPS.ImportClientToRouter(iCtx, srv.ID, payload.Client.ClientName, localName, doActivate)
			iCancel()
			if iErr != nil {
				line += " · ⚠️ импорт: " + html.EscapeString(truncateUTF8(iErr.Error(), 70))
			} else {
				if doActivate {
					activated = true
					line += fmt.Sprintf(" · 🚀 <code>%s</code> активен", html.EscapeString(imported))
				} else {
					line += fmt.Sprintf(" · 📲 <code>%s</code>", html.EscapeString(imported))
				}
			}
		case contact != nil:
			if b.notifier != nil {
				sCtx, sCancel := context.WithTimeout(ctx, 45*time.Second)
				sErr := b.notifier.SendClientConfigInteractive(sCtx, contact.ChatID, contact.ThreadID, srv.Name, payload.Client.ClientName, "Новый VPN-профиль", payload.Config, payload.VPNURL, payload.SubURL, true)
				sCancel()
				if sErr != nil {
					line += " · ⚠️ ТГ: " + html.EscapeString(truncateUTF8(sErr.Error(), 70))
				} else {
					line += " · 📨 отправлено " + html.EscapeString(contact.Name)
				}
			}
		default:
			if b.notifier != nil {
				sCtx, sCancel := context.WithTimeout(ctx, 45*time.Second)
				sErr := b.notifier.SendClientConfigInteractive(sCtx, chatID, threadID, srv.Name, payload.Client.ClientName, "Новый VPN-профиль", payload.Config, payload.VPNURL, payload.SubURL, true)
				sCancel()
				if sErr != nil {
					line += " · ⚠️ отправка конфига: " + html.EscapeString(truncateUTF8(sErr.Error(), 70))
				}
			}
		}
		summary = append(summary, line)
	}

	b.editOrSend(ctx, st, chatID, threadID, msgID,
		fmt.Sprintf("🎟 <b>Результат создания <code>%s</code>:</b>\n%s",
			html.EscapeString(baseReq.Name), strings.Join(summary, "\n")),
		[][]tgInlineButton{
			{{Text: "📡 VPS Fleet", CallbackData: "m:vps"}, {Text: "📊 Статус роутера", CallbackData: "m:st"}},
		})
}

func (b *TGBot) handleClientCallback(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, msgID int64, args []string) {
	if len(args) < 3 {
		return
	}
	deps := b.currentDeps()
	if deps.VPS == nil {
		return
	}
	srv, cli, ok := b.findClientByHash(args[1], args[2])
	if !ok {
		b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ Клиент не найден.", [][]tgInlineButton{{{Text: "⬅️ VPS Fleet", CallbackData: "m:vps"}}})
		return
	}
	switch args[0] {
	case "v", "rf":
		if args[0] == "rf" {
			rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			_, _ = deps.VPS.RefreshServer(rCtx, srv.ID, false, false, "Обновление клиента из Telegram")
			cancel()
		} else {
			b.refreshStaleVPS(ctx, 15*time.Second, srv.ID)
		}
		if updatedSrv, updatedCli, ok := b.findClientByHash(args[1], args[2]); ok {
			srv, cli = updatedSrv, updatedCli
		}
		dot, hs := formatFleetClientStatus(cli)
		status := dot + " " + hs
		tgBind := "не привязан"
		if cli.TGChatID != "" {
			tgBind = cli.TGChatID
			if cli.TGThreadID > 0 {
				tgBind += "#" + strconv.Itoa(cli.TGThreadID)
			}
			if cli.TGLabel != "" {
				tgBind = cli.TGLabel + " (" + tgBind + ")"
			}
		}
		txt := fmt.Sprintf(
			"👤 <b>%s</b> (VPS: <b>%s</b>)\nСтатус: %s\nIP: <code>%s</code> %s\nEndpoint: <code>%s</code>\nТрафик: ↓%s · ↑%s\nТГ-привязка: <code>%s</code> · Авто: %v",
			html.EscapeString(cli.ClientName), html.EscapeString(srv.Name),
			html.EscapeString(status),
			html.EscapeString(cli.IPv4), html.EscapeString(cli.IPv6),
			html.EscapeString(cli.Endpoint),
			formatBytesHuman(cli.TxBytes), formatBytesHuman(cli.RxBytes),
			html.EscapeString(tgBind), cli.TGAutoSend,
		)
		vh, ch := args[1], args[2]
		rows := [][]tgInlineButton{
			{
				{Text: "📩 Получить конфиг сюда", CallbackData: fmt.Sprintf("cli:snd:%s:%s", vh, ch)},
				{Text: "🔗 Привязать сюда (авто)", CallbackData: fmt.Sprintf("cli:bnd:%s:%s", vh, ch)},
			},
			{
				{Text: "📲 Импорт в туннели", CallbackData: fmt.Sprintf("cli:imp:%s:%s:0", vh, ch)},
				{Text: "🚀 Импорт + Primary", CallbackData: fmt.Sprintf("cli:imp:%s:%s:1", vh, ch)},
			},
			{
				{Text: "🔄 Обновить", CallbackData: fmt.Sprintf("cli:rf:%s:%s", vh, ch)},
				{Text: "🗑 Удалить клиента", CallbackData: fmt.Sprintf("cli:del:%s:%s", vh, ch)},
				{Text: "⬅️ Назад", CallbackData: "vps:cs:" + vh},
			},
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID, txt, rows)

	case "snd":
		gCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		payload, err := deps.VPS.GetClientConfig(gCtx, srv.ID, cli.ClientName)
		cancel()
		if err != nil {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, "❌ Ошибка получения конфига: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			return
		}
		if b.notifier != nil {
			sCtx, sCancel := context.WithTimeout(ctx, 45*time.Second)
			err = b.notifier.SendClientConfigInteractive(sCtx, chatID, threadID, srv.Name, cli.ClientName, "Запрос конфигурации из Telegram", payload.Config, payload.VPNURL, payload.SubURL, true)
			sCancel()
			if err != nil {
				_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, "❌ Ошибка отправки конфига: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			}
		}

	case "imp":
		activate := len(args) > 3 && args[3] == "1"
		localName := buildSafeLocalConfName(cli.ClientName, srv.Name, false)
		iCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
		imported, err := deps.VPS.ImportClientToRouter(iCtx, srv.ID, cli.ClientName, localName, activate)
		cancel()
		if err != nil {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		_, _ = b.sendMessage(ctx, st, chatID, threadID, 0,
			fmt.Sprintf("✅ Клиент <code>%s</code> импортирован в туннели роутера как <code>%s</code> (активирован: %v).",
				html.EscapeString(cli.ClientName), html.EscapeString(imported), activate),
			[][]tgInlineButton{{{Text: "📊 Статус туннелей", CallbackData: "m:st"}}})

	case "bnd":
		autoSend := true
		lbl := "Чат " + chatID
		if msg.Chat.Title != "" {
			lbl = msg.Chat.Title
		}
		uCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err := deps.VPS.UpdateClient(uCtx, srv.ID, cli.ClientName, UpdateVPSClientRequest{
			TGChatID:   &chatID,
			TGThreadID: &threadID,
			TGLabel:    &lbl,
			TGAutoSend: &autoSend,
		})
		cancel()
		if err != nil {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		_, _ = b.sendMessage(ctx, st, chatID, threadID, 0,
			fmt.Sprintf("✅ Клиент <code>%s</code> (%s) привязан к текущему чату/топику для автодоставки обновлений.",
				html.EscapeString(cli.ClientName), html.EscapeString(srv.Name)), nil)

	case "del":
		b.editOrSend(ctx, st, chatID, threadID, msgID,
			fmt.Sprintf("⚠️ Удалить клиента <b>%s</b> с VPS <b>%s</b>?", html.EscapeString(cli.ClientName), html.EscapeString(srv.Name)),
			[][]tgInlineButton{
				{{Text: "🗑 Да, удалить", CallbackData: fmt.Sprintf("cli:del!:%s:%s", args[1], args[2])}, {Text: "❌ Отмена", CallbackData: fmt.Sprintf("cli:v:%s:%s", args[1], args[2])}},
			})

	case "del!":
		dCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		err := deps.VPS.DeleteClient(dCtx, srv.ID, cli.ClientName)
		cancel()
		if err != nil {
			b.editOrSend(ctx, st, chatID, threadID, msgID, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		txt, rows := b.renderVPSClientsList(srv.ID, 0)
		b.editOrSend(ctx, st, chatID, threadID, msgID, "🗑 Клиент удалён.\n\n"+txt, rows)
	}
}

func (b *TGBot) cmdAddVPS(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, key tgBotSessionKey, args string) {
	deps := b.currentDeps()
	if deps.VPS == nil {
		return
	}
	raw := strings.TrimSpace(args)
	if raw == "" {
		sess := &tgBotSession{Step: "vps_add_name"}
		pText := "➕ <b>Добавление VPS — шаг 1/3</b>\nОтправьте короткое имя сервера (например <code>NL-1</code>)."
		if msg.Chat.Type != "private" {
			pText += "\n<i>Ответьте (Reply) на это сообщение.</i>"
		}
		pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msg.MessageID, msg.Chat.Type != "private", pText, "NL-1")
		sess.PromptMsgID = pID
		b.setSession(key, sess)
		return
	}
	fields := strings.Fields(raw)
	if len(fields) < 3 {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID,
			"Использование: <code>/addvps &lt;имя&gt; &lt;ip_или_домен[:порт]&gt; &lt;admin_token&gt;</code>", nil)
		return
	}
	if msg.Chat.Type != "private" {
		b.tryDeleteMessage(ctx, st, chatID, msg.MessageID)
	}
	b.saveAndRefreshVPS(ctx, st, chatID, threadID, 0, fields[0], fields[1], fields[2])
}

func parseHostPortInput(raw string) (string, int) {
	s := strings.TrimSpace(raw)
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
			return cleanHost(h), p
		}
	}
	if idx := strings.LastIndex(s, ":"); idx > 0 && !strings.Contains(s[:idx], ":") {
		if p, err := strconv.Atoi(s[idx+1:]); err == nil && p > 0 && p <= 65535 {
			return cleanHost(s[:idx]), p
		}
	}
	return cleanHost(s), 8443
}

func (b *TGBot) saveAndRefreshVPS(ctx context.Context, st AppSettings, chatID string, threadID int, replyTo int64, name, hostPort, token string) {
	deps := b.currentDeps()
	if deps.VPS == nil {
		return
	}
	host, port := parseHostPortInput(hostPort)
	if host == "" {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, replyTo, "❌ Некорректный хост/IP VPS.", nil)
		return
	}
	useHTTPS := true
	insecure := true
	srvView, err := deps.VPS.UpsertServer(UpsertVPSRequest{
		Name:          name,
		APIHost:       host,
		APIPort:       port,
		UseHTTPS:      &useHTTPS,
		TLSSkipVerify: &insecure,
		AdminToken:    strings.TrimSpace(token),
	})
	if err != nil {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, replyTo, "❌ "+html.EscapeString(err.Error()), nil)
		return
	}
	rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	cliCnt, refErr := deps.VPS.RefreshServer(rCtx, srvView.ID, false, false, "Добавление VPS из Telegram")
	cancel()
	if updated, ok := b.findVPSByHash(shortHash12(srvView.ID)); ok {
		srvView = updated
	}
	txt, rows := b.renderVPSDetail(srvView)
	prefix := fmt.Sprintf("✅ <b>VPS <code>%s</code> добавлен!</b> (клиентов: %d)", html.EscapeString(srvView.Name), cliCnt)
	if refErr != nil {
		prefix = fmt.Sprintf("⚠️ <b>VPS <code>%s</code> сохранён, но опрос вернул ошибку:</b> <code>%s</code>",
			html.EscapeString(srvView.Name), html.EscapeString(truncateUTF8(refErr.Error(), 120)))
	}
	_, _ = b.sendMessage(ctx, st, chatID, threadID, replyTo, prefix+"\n\n"+txt, rows)
}

func (b *TGBot) cmdNewClient(ctx context.Context, st AppSettings, msg *tgMessage, chatID string, threadID int, key tgBotSessionKey, args string) {
	deps := b.currentDeps()
	if deps.VPS == nil {
		return
	}
	raw := strings.TrimSpace(args)
	if raw == "" {
		sess := &tgBotSession{Step: "nc_pick_vps", SelectedVPS: map[string]bool{}}
		b.setSession(key, sess)
		txt, rows := b.renderMultiVPSClientPicker(sess)
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
		return
	}
	fields := strings.Fields(raw)
	if len(fields) < 2 {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID,
			"Использование: <code>/newclient all|vps1,vps2 &lt;имя_клиента&gt; [here|router|activate]</code>", nil)
		return
	}
	fv := deps.VPS.View()
	sel := map[string]bool{}
	targetSpec := strings.ToLower(fields[0])
	if targetSpec == "all" || targetSpec == "*" || targetSpec == "все" {
		for _, s := range fv.Servers {
			sel[s.ID] = true
		}
	} else {
		for _, part := range strings.Split(fields[0], ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			for _, s := range fv.Servers {
				if strings.ToLower(s.Name) == p || strings.ToLower(s.ID) == p || strings.ToLower(s.APIHost) == p {
					sel[s.ID] = true
				}
			}
		}
	}
	if len(sel) == 0 {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ Не найден ни один VPS по фильтру <code>"+html.EscapeString(fields[0])+"</code>. Список: /vps", nil)
		return
	}
	dlvMode := "here"
	var extra []string
	for _, tok := range fields[2:] {
		switch strings.ToLower(tok) {
		case "here", "tg":
			dlvMode = "here"
		case "bind", "auto":
			dlvMode = "here_bind"
		case "router", "import":
			dlvMode = "router"
		case "activate", "primary":
			dlvMode = "activate"
		default:
			extra = append(extra, tok)
		}
	}
	sess := &tgBotSession{
		SelectedVPS: sel,
		ClientName:  fields[1],
		ClientExtra: strings.Join(extra, " "),
	}
	b.executeMultiVPSClientCreate(ctx, st, chatID, threadID, 0, key, sess, dlvMode)
}

func (b *TGBot) handleWizardText(ctx context.Context, st AppSettings, msg *tgMessage, key tgBotSessionKey, sess *tgBotSession) {
	isGroup := msg.Chat.Type != "private"
	chatID := strconv.FormatInt(msg.Chat.ID, 10)
	threadID := messageThreadID(msg)
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}

	switch sess.Step {
	case "rule_matcher":
		b.clearSession(key)
		rule, pos, rosNote, err := b.appendAndSaveRule(ctx, sess.RuleAction, sess.RuleTarget, sess.RuleKind, text)
		if err != nil {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		b.sendRuleAddedReply(ctx, st, chatID, threadID, msg.MessageID, rule, pos, rosNote)

	case "rule_check":
		b.clearSession(key)
		b.cmdCheckRule(ctx, st, msg, chatID, threadID, text)

	case "vps_add_name":
		sess.VPSName = text
		sess.Step = "vps_add_host"
		pText := fmt.Sprintf("➕ <b>Добавление VPS %s — шаг 2/3</b>\nОтправьте IP или домен (и опционально порт, например <code>185.10.20.30</code> или <code>vpn.site.com:8443</code>).",
			html.EscapeString(sess.VPSName))
		if isGroup {
			pText += "\n<i>Ответьте (Reply) на это сообщение.</i>"
		}
		pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msg.MessageID, isGroup, pText, "185.10.20.30:8443")
		sess.PromptMsgID = pID
		b.setSession(key, sess)

	case "vps_add_host":
		host, port := parseHostPortInput(text)
		if host == "" {
			pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msg.MessageID, isGroup, "❌ Некорректный адрес. Отправьте IP или домен VPS:", "185.10.20.30")
			sess.PromptMsgID = pID
			b.setSession(key, sess)
			return
		}
		sess.VPSHost = host
		sess.VPSPort = port
		sess.Step = "vps_add_token"
		pText := fmt.Sprintf("➕ <b>Добавление VPS %s (<code>%s:%d</code>) — шаг 3/3</b>\nОтправьте <b>Admin Token</b> (<code>awg_adm_...</code>).",
			html.EscapeString(sess.VPSName), html.EscapeString(host), port)
		if isGroup {
			pText += "\n⚠️ <i>Бот попытается сразу удалить сообщение с токеном.</i>"
		}
		pID, _ := b.sendPrompt(ctx, st, chatID, threadID, msg.MessageID, isGroup, pText, "awg_adm_...")
		sess.PromptMsgID = pID
		b.setSession(key, sess)

	case "vps_add_token":
		if isGroup {
			b.tryDeleteMessage(ctx, st, chatID, msg.MessageID)
		}
		b.clearSession(key)
		hp := fmt.Sprintf("%s:%d", sess.VPSHost, sess.VPSPort)
		b.saveAndRefreshVPS(ctx, st, chatID, threadID, 0, sess.VPSName, hp, text)

	case "vps_ep_custom":
		b.clearSession(key)
		deps := b.currentDeps()
		if deps.VPS == nil {
			return
		}
		eCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		res, err := deps.VPS.SwitchServerEndpoint(eCtx, sess.VPSID, text, false)
		cancel()
		if err != nil {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID,
			fmt.Sprintf("✅ Endpoint VPS <b>%s</b> изменён на <code>%s</code> (уведомлено клиентов в ТГ: %d).",
				html.EscapeString(sess.VPSName), html.EscapeString(text), res.NotifiedTG),
			[][]tgInlineButton{{{Text: "📡 К карточке VPS", CallbackData: "vps:v:" + shortHash12(sess.VPSID)}}})

	case "nc_client_name":
		req := parseClientCreateText(text)
		if req.Name == "" {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, "❌ Укажите непустое имя клиента.", nil)
			return
		}
		sess.ClientName = req.Name
		if idx := strings.IndexAny(text, " \t"); idx > 0 {
			sess.ClientExtra = strings.TrimSpace(text[idx+1:])
		}
		sess.Step = "nc_deliver"
		b.setSession(key, sess)
		txt, rows := b.renderClientDeliveryPicker(sess)
		_, _ = b.sendMessage(ctx, st, chatID, threadID, msg.MessageID, txt, rows)
	}
}

// =========================================================================
// RouterOS, Geo, Backup & Subscription Tools
// =========================================================================

func (b *TGBot) renderROSMenu() (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	if deps.ROS == nil {
		return "Интеграция RouterOS недоступна.", [][]tgInlineButton{{{Text: "⬅️ В меню", CallbackData: "m:home"}}}
	}
	rs := deps.ROS.Status()
	lines := []string{
		"🔄 <b>Интеграция RouterOS</b>",
		fmt.Sprintf("Включена: <b>%v</b> · Режим: <code>%s</code> · Адрес: <code>%s</code>", rs.Enabled, html.EscapeString(rs.Mode), html.EscapeString(rs.URL)),
	}
	if rs.Mode == ROSModeBGP {
		lines = append(lines, fmt.Sprintf("BGP: <b>%s</b> · пир <code>%s</code> · маршрутов: %d/%d",
			html.EscapeString(rs.BGPState), html.EscapeString(rs.BGPPeer), rs.BGPRoutes, rs.BGPDesiredRoutes))
	} else {
		lines = append(lines, fmt.Sprintf("Синхронизация: статика <b>%d</b> · DNS /32 <b>%d</b>/%d · тип: <code>%s</code>",
			rs.StaticSynced, rs.DynSynced, rs.DynDesired, html.EscapeString(rs.AddressListSync)))
	}
	if rs.LastSync != "" {
		lines = append(lines, "Последний sync: <code>"+html.EscapeString(rs.LastSync)+"</code>")
	}
	if rs.LastError != "" {
		lines = append(lines, "⚠️ Ошибка: <code>"+html.EscapeString(truncateUTF8(rs.LastError, 160))+"</code>")
	}
	rows := [][]tgInlineButton{
		{
			{Text: "🔄 Синхронизировать сейчас", CallbackData: "ros:sync"},
			{Text: "🔁 Тест подключения", CallbackData: "ros:test"},
		},
		{{Text: "⬅️ В меню", CallbackData: "m:home"}},
	}
	return strings.Join(lines, "\n"), rows
}

func (b *TGBot) handleROSCallback(ctx context.Context, st AppSettings, chatID string, threadID int, msgID int64, args []string) {
	if len(args) == 0 {
		return
	}
	deps := b.currentDeps()
	if deps.ROS == nil {
		return
	}
	switch args[0] {
	case "sync":
		sCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := deps.ROS.SyncAllContext(sCtx, deps.Mgr)
		cancel()
		txt, rows := b.renderROSMenu()
		prefix := "✅ Синхронизация RouterOS выполнена."
		if err != nil {
			prefix = "❌ Ошибка синхронизации: <code>" + html.EscapeString(truncateUTF8(err.Error(), 120)) + "</code>"
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID, prefix+"\n\n"+txt, rows)
	case "test":
		res := deps.ROS.TestConnection(nil)
		txt, rows := b.renderROSMenu()
		prefix := fmt.Sprintf("✅ RouterOS доступен: <b>%s</b> (%s, ROS %s)",
			html.EscapeString(res.Identity), html.EscapeString(res.Board), html.EscapeString(res.Version))
		if !res.OK {
			prefix = "❌ Тест RouterOS: <code>" + html.EscapeString(truncateUTF8(res.Error, 140)) + "</code>"
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID, prefix+"\n\n"+txt, rows)
	}
}

func (b *TGBot) renderToolsMenu() (string, [][]tgInlineButton) {
	deps := b.currentDeps()
	var lines []string
	lines = append(lines, "⚙️ <b>Сервисные операции</b>")
	if deps.Geo != nil {
		gs := deps.Geo.Status()
		lines = append(lines, fmt.Sprintf("\n🌍 <b>Geo-базы:</b> GeoSite %d кат. (%.1f MiB) · GeoIP %d стран (%.1f MiB)",
			len(gs.GeoSiteCategories), float64(gs.GeoSiteSize)/(1024*1024),
			len(gs.GeoIPCategories), float64(gs.GeoIPSize)/(1024*1024)))
		if gs.GeoSiteUpdated != "" {
			lines = append(lines, "   └ Обновлено: <code>"+html.EscapeString(gs.GeoSiteUpdated)+"</code>")
		}
	}
	rows := [][]tgInlineButton{
		{
			{Text: "🌍 Обновить GeoIP/GeoSite", CallbackData: "tls:geo"},
			{Text: "🔄 Обновить подписки", CallbackData: "tls:subs"},
		},
		{
			{Text: "💾 Бэкап (без секретов)", CallbackData: "tls:bak"},
			{Text: "🔐 Полный бэкап", CallbackData: "tls:bakfull"},
		},
		{{Text: "⬅️ В меню", CallbackData: "m:home"}},
	}
	return strings.Join(lines, "\n"), rows
}

func (b *TGBot) handleToolsCallback(ctx context.Context, st AppSettings, chatID string, threadID int, msgID int64, args []string) {
	if len(args) == 0 {
		return
	}
	deps := b.currentDeps()
	switch args[0] {
	case "geo":
		if deps.Geo == nil || deps.Policy == nil {
			return
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID, "⏳ Скачиваю и применяю базы GeoSite/GeoIP...", nil)
		sites, ips := deps.Policy.NeededGeoCategories()
		err := deps.Geo.DownloadAndReload(st.GeoSiteURL, st.GeoIPURL, sites, ips)
		if err == nil {
			_ = deps.Policy.ApplyRouting()
			_ = b.syncRouterOSAfterPolicyChange(ctx)
		}
		txt, rows := b.renderToolsMenu()
		prefix := "✅ Базы GeoSite/GeoIP обновлены."
		if err != nil {
			prefix = "❌ Ошибка обновления Geo: <code>" + html.EscapeString(truncateUTF8(err.Error(), 120)) + "</code>"
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID, prefix+"\n\n"+txt, rows)

	case "subs":
		if deps.SubMgr == nil {
			return
		}
		sCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		errs := deps.SubMgr.SyncAll(sCtx, false)
		cancel()
		errCnt := 0
		for _, e := range errs {
			if e != nil {
				errCnt++
			}
		}
		txt, rows := b.renderToolsMenu()
		msgRes := fmt.Sprintf("🔄 Подписки синхронизированы (%d профилей, ошибок: %d).", len(errs), errCnt)
		sortKeys := make([]string, 0, len(errs))
		for k := range errs {
			sortKeys = append(sortKeys, k)
		}
		sort.Strings(sortKeys)
		for _, k := range sortKeys {
			if errs[k] != nil {
				msgRes += fmt.Sprintf("\n• <code>%s</code>: %s", html.EscapeString(k), html.EscapeString(truncateUTF8(errs[k].Error(), 70)))
			}
		}
		b.editOrSend(ctx, st, chatID, threadID, msgID, msgRes+"\n\n"+txt, rows)

	case "bak":
		b.cmdBackup(ctx, st, chatID, threadID, false)

	case "bakfull":
		b.cmdBackup(ctx, st, chatID, threadID, true)
	}
}

func (b *TGBot) cmdBackup(ctx context.Context, st AppSettings, chatID string, threadID int, includeSecrets bool) {
	deps := b.currentDeps()
	cfgDir := deps.ConfigDir
	if cfgDir == "" && deps.Settings != nil {
		cfgDir = deps.Settings.dir
	}
	if deps.ROS != nil {
		deps.ROS.FlushDynStore()
	}
	exp, raw, err := ExportFullBackup(cfgDir, BackupExportOptions{
		IncludeSecrets: includeSecrets,
		IncludeCaches:  true,
	})
	if err != nil {
		_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, "❌ Ошибка экспорта бэкапа: <code>"+html.EscapeString(err.Error())+"</code>", nil)
		return
	}
	rulesCnt := len(ParseRulesText(exp.Rules))
	fname := fmt.Sprintf("amneziawg-backup-%s.json", time.Now().Format("20060102-150405"))
	caption := fmt.Sprintf("💾 <b>Резервная копия AmneziaWG 3.1 (v%s)</b>\nПрофилей: <b>%d</b> · Правил: <b>%d</b>",
		html.EscapeString(AppVersion), len(exp.Profiles), rulesCnt)
	if exp.IncludesSecrets {
		caption += "\n⚠️ Файл содержит приватные ключи и пароли."
	} else {
		caption += "\nСекреты исключены из архива."
	}
	if b.notifier != nil {
		if err := b.notifier.SendBackupDocumentTo(ctx, chatID, threadID, fname, raw, caption); err != nil {
			_, _ = b.sendMessage(ctx, st, chatID, threadID, 0, "❌ "+html.EscapeString(err.Error()), nil)
		}
	}
}
