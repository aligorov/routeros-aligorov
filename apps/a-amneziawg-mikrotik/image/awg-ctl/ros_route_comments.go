package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
)

type bgpRuleCommunity uint64

// Keep one bounded RouterOS configuration write and always reserve room for acceptance.
const maxBGPCommentRuleBytes = 16 * 1024
const minBGPDNSCommentWriteInterval = time.Minute

// Both static planning and DNS evaluation match the first occurrence of a rule.
func rosProxyRuleComments(rules []PolicyRule) map[string]string {
	comments := make(map[string]string, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		matcher := string(rule.Kind) + ":" + rule.Value
		if _, ok := seen[matcher]; ok {
			continue
		}
		seen[matcher] = struct{}{}
		if rule.Action == ActionProxy {
			comments[matcher] = firstNonEmpty(rule.Comment, matcher)
		}
	}
	return comments
}

func rosBGPRouteCommunities(comments map[string]string) map[string]bgpRuleCommunity {
	communities := make(map[string]bgpRuleCommunity, len(comments))
	members := make(map[bgpRuleCommunity]string, len(comments))
	for matcher := range comments {
		sum := sha256.Sum256([]byte("awg-rule:" + matcher))
		id := bgpRuleCommunity(binary.BigEndian.Uint64(sum[:8]))
		if previous, duplicate := members[id]; duplicate {
			delete(communities, previous)
		} else if id != 0 {
			members[id] = matcher
			communities[matcher] = id
		}
	}
	return communities
}

func bgpDNSHostname(domain string) string {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if len(host) == 0 || len(host) > 253 {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, ch := range label {
			if !('a' <= ch && ch <= 'z' || '0' <= ch && ch <= '9' || ch == '-' || ch == '_') {
				return ""
			}
		}
	}
	return host
}

func bgpDNSCommunity(rule, domain string) bgpRuleCommunity {
	host := bgpDNSHostname(domain)
	if rule == "" || host == "" {
		return 0
	}
	sum := sha256.Sum256([]byte("awg-dns:" + rule + "\x00" + host))
	return bgpRuleCommunity(binary.BigEndian.Uint64(sum[:8]))
}

func bgpCommentClause(localAS uint32, id bgpRuleCommunity, label string) string {
	// RouterOS filter literals have no escape for an embedded double quote.
	label = strings.Map(func(r rune) rune {
		if r == '"' {
			return '”'
		}
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, label)
	// A final backslash consumes the closing quote. The filter accepts a bare
	// backslash token, so append any trailing backslashes separately.
	labelPrefix := strings.TrimRight(label, "\\")
	var actions string
	if labelPrefix != "" {
		actions = "append comment \"" + labelPrefix + "\"; "
	}
	if labelPrefix != label {
		actions += "append comment " + label[len(labelPrefix):] + "; "
	}
	return fmt.Sprintf("if (bgp-large-communities includes %d:%d:%d) { %saccept; } ",
		localAS, uint32(id>>32), uint32(id), actions)
}

type bgpCommentFilter struct {
	ruleOnly     string
	withDNS      string
	omittedRules int
	omittedDNS   int
}

type bgpDNSCommentSource struct {
	rule string
	host string
}

func buildROSBGPImportRule(rules []PolicyRule, localAS uint32) (string, int) {
	filter := buildBGPCommentFilter(rules, localAS, nil, time.Now())
	return filter.ruleOnly, filter.omittedRules
}

func buildBGPCommentFilter(rules []PolicyRule, localAS uint32, leases map[netip.Addr]DynEntry, now time.Time) bgpCommentFilter {
	comments := rosProxyRuleComments(rules)
	communities := rosBGPRouteCommunities(comments)
	if localAS == 0 || len(communities) == 0 {
		return bgpCommentFilter{ruleOnly: rosBGPImportRule, withDNS: rosBGPImportRule}
	}
	matchers := make([]string, 0, len(communities))
	for matcher := range communities {
		matchers = append(matchers, matcher)
	}
	sort.Strings(matchers)

	const open = "if (dst in 0.0.0.0/0 && dst-len > 0) { "
	const fallback = "set comment AWG-BGP; accept; }"
	var filter bgpCommentFilter
	var ruleClauses strings.Builder
	remaining := maxBGPCommentRuleBytes - len(open) - len(fallback)
	ruleIDs := make(map[bgpRuleCommunity]bool, len(communities))
	for _, matcher := range matchers {
		id := communities[matcher]
		ruleIDs[id] = true
		clause := bgpCommentClause(localAS, id, comments[matcher])
		if len(clause) > remaining {
			filter.omittedRules++
			continue
		}
		ruleClauses.WriteString(clause)
		remaining -= len(clause)
	}

	// Community collisions are ambiguous. Suppress the DNS clause and let
	// this route match its independent rule community.
	sources := make(map[bgpRuleCommunity]bgpDNSCommentSource)
	ambiguous := make(map[bgpRuleCommunity]bool)
	for addr, entry := range leases {
		if !addr.Is4() || !entry.DNSExpiresAt.IsZero() || !entry.ExpiresAt.After(now) || communities[entry.Rule] == 0 {
			continue
		}
		host := bgpDNSHostname(entry.Domain)
		id := bgpDNSCommunity(entry.Rule, host)
		if id == 0 || ruleIDs[id] || ambiguous[id] {
			continue
		}
		source := bgpDNSCommentSource{rule: entry.Rule, host: host}
		if previous, found := sources[id]; found && previous != source {
			delete(sources, id)
			ambiguous[id] = true
			continue
		}
		sources[id] = source
	}

	ids := make([]bgpRuleCommunity, 0, len(sources))
	for id := range sources {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var dnsClauses strings.Builder
	for _, id := range ids {
		source := sources[id]
		clause := bgpCommentClause(localAS, id, comments[source.rule]+" | A "+source.host)
		if len(clause) > remaining {
			filter.omittedDNS++
			continue
		}
		dnsClauses.WriteString(clause)
		remaining -= len(clause)
	}
	filter.ruleOnly = open + ruleClauses.String() + fallback
	filter.withDNS = open + dnsClauses.String() + ruleClauses.String() + fallback
	return filter
}

func (c *ROSClient) bgpImportRule(localAS uint32) string {
	c.mu.Lock()
	policy, store := c.policy, c.dynStore
	c.mu.Unlock()
	var leases map[netip.Addr]DynEntry
	if store != nil {
		leases = store.Snapshot()
	}
	return buildBGPCommentFilter(policy.RulesSnapshot(), localAS, leases, time.Now()).withDNS
}

// syncBGPRouteComments reconciles the filter for an existing AWG peer. Its caller holds syncMu.
func (c *ROSClient) syncBGPRouteComments(ctx context.Context, conn rosConnConfig, policy *PolicyEngine, leases map[netip.Addr]DynEntry) {
	now := time.Now()
	filter := buildBGPCommentFilter(policy.RulesSnapshot(), conn.bgpLocalAS, leases, now)
	policyKey := fmt.Sprintf("%s\x00%s\x00%d\x00%s", conn.baseURL, conn.binCfg.Addr, filter.omittedRules, filter.ruleOnly)
	key := fmt.Sprintf("%s\x00%d\x00%s", policyKey, filter.omittedDNS, filter.withDNS)
	changed := c.bgpCommentRuleKey != key
	if changed && c.bgpCommentPolicyKey == policyKey && now.Before(c.bgpDNSCommentNextWrite) {
		return
	}
	if !changed && now.Before(c.bgpCommentRuleNextCheck) {
		return
	}

	c.bgpCommentRuleKey = key
	c.bgpCommentPolicyKey = policyKey
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	write, err := c.ensureBGPImportRule(ctx, conn, filter.withDNS, false)
	if changed || write != "" || err != nil {
		c.bgpDNSCommentNextWrite = now.Add(minBGPDNSCommentWriteInterval)
	}
	var notices []string
	c.bgpCommentRuleNextCheck = now.Add(rosPeriodicDriftEvery)
	if err != nil {
		notices = append(notices, err.Error())
		c.bgpCommentRuleNextCheck = c.bgpDNSCommentNextWrite
	} else {
		if filter.omittedRules != 0 {
			notices = append(notices, fmt.Sprintf("AWG-BGP вместо подписи для %d правил (лимит размера фильтра)", filter.omittedRules))
		}
		if filter.omittedDNS != 0 {
			notices = append(notices, fmt.Sprintf("Подпись правила вместо DNS-имени для %d источников (лимит размера фильтра)", filter.omittedDNS))
		}
	}
	message := strings.Join(notices, " · ")
	c.mu.Lock()
	previous := c.status.BGPCommentError
	c.status.BGPCommentError = message
	c.mu.Unlock()
	if c.logger != nil && previous != message && message != "" {
		c.logger.Logf("WARN BGP route comments: %s", message)
	}
}

func (c *ROSClient) ensureBGPImportRule(ctx context.Context, conn rosConnConfig, rule string, provision bool) (string, error) {
	const menu = "/routing/filter/rule"
	const chain = "awg-bgp-in"
	const comment = "awg-ctl:bgp-in"
	rows, err := c.rosPrint(ctx, conn, menu, []string{".id", "chain", "rule", "disabled", "comment"}, "chain="+chain, "comment="+comment)
	if err != nil {
		return "", err
	}
	var owned map[string]any
	for _, row := range rows {
		if strField(row, "chain") != chain || strField(row, "comment") != comment {
			continue
		}
		if owned != nil {
			return "", errors.New("multiple managed AWG BGP filters")
		}
		owned = row
	}
	if owned == nil {
		if !provision {
			return "", errors.New("managed AWG BGP filter not found")
		}
		err = c.rosAdd(ctx, conn, menu, map[string]string{"chain": chain, "rule": rule, "comment": comment})
		return "added BGP input filter rule " + chain, err
	}
	disabled := isTruthyROS(owned["disabled"])
	if disabled && !provision {
		return "", errors.New("managed AWG BGP filter is disabled")
	}
	if strField(owned, "rule") == rule && !disabled {
		return "", nil
	}
	id := strField(owned, ".id")
	if id == "" {
		return "", errors.New("managed AWG BGP filter has no RouterOS ID")
	}
	fields := map[string]string{"rule": rule}
	if disabled {
		fields["disabled"] = "no"
	}
	err = c.rosSet(ctx, conn, menu, id, fields)
	return "updated BGP input filter rule " + chain, err
}

func appendROSRuleComment(base, matcher, label string) string {
	if label == "" || label == matcher {
		return base
	}
	return base + " | " + label
}
