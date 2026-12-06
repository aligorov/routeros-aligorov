package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

type bgpRuleCommunity uint64

// Keep one bounded RouterOS configuration write and always reserve room for acceptance.
const maxBGPCommentRuleBytes = 16 * 1024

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

func buildROSBGPImportRule(rules []PolicyRule, localAS uint32) (string, int) {
	comments := rosProxyRuleComments(rules)
	communities := rosBGPRouteCommunities(comments)
	if localAS == 0 || len(communities) == 0 {
		return rosBGPImportRule, 0
	}
	matchers := make([]string, 0, len(communities))
	for matcher := range communities {
		matchers = append(matchers, matcher)
	}
	sort.Strings(matchers)

	var filter strings.Builder
	filter.WriteString("if (dst in 0.0.0.0/0 && dst-len > 0) { ")
	const fallback = "set comment AWG-BGP; accept; }"
	omitted := 0
	for _, matcher := range matchers {
		id := communities[matcher]
		// RouterOS filter literals have no escape for an embedded double quote.
		// Keep one quoted token even if a rule comment contains filter syntax.
		label := strings.Map(func(r rune) rune {
			if r == '"' {
				return '”'
			}
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, comments[matcher])
		// A final backslash consumes the closing quote. The filter also accepts a
		// bare backslash token, so append any trailing backslashes separately.
		labelPrefix := strings.TrimRight(label, "\\")
		var actions string
		if labelPrefix != "" {
			actions = "append comment \"" + labelPrefix + "\"; "
		}
		if labelPrefix != label {
			actions += "append comment " + label[len(labelPrefix):] + "; "
		}
		clause := fmt.Sprintf("if (bgp-large-communities includes %d:%d:%d) { %saccept; } ",
			localAS, uint32(id>>32), uint32(id), actions)
		if filter.Len()+len(clause)+len(fallback) > maxBGPCommentRuleBytes {
			omitted++
			continue
		}
		filter.WriteString(clause)
	}
	filter.WriteString(fallback)
	return filter.String(), omitted
}

func (c *ROSClient) bgpImportRule(localAS uint32) string {
	c.mu.Lock()
	policy := c.policy
	c.mu.Unlock()
	rule, _ := buildROSBGPImportRule(policy.RulesSnapshot(), localAS)
	return rule
}

// syncBGPRouteComments reconciles the filter for an existing AWG peer. Its caller holds syncMu.
func (c *ROSClient) syncBGPRouteComments(ctx context.Context, conn rosConnConfig, policy *PolicyEngine) {
	rule, omitted := buildROSBGPImportRule(policy.RulesSnapshot(), conn.bgpLocalAS)
	key := fmt.Sprintf("%s\x00%s\x00%d\x00%s", conn.baseURL, conn.binCfg.Addr, omitted, rule)
	now := time.Now()
	if c.bgpCommentRuleKey == key && now.Before(c.bgpCommentRuleNextCheck) {
		return
	}

	c.bgpCommentRuleKey = key
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_, err := c.ensureBGPImportRule(ctx, conn, rule, false)
	message := ""
	c.bgpCommentRuleNextCheck = now.Add(rosPeriodicDriftEvery)
	if err != nil {
		message = err.Error()
		c.bgpCommentRuleNextCheck = now.Add(30 * time.Second)
	} else if omitted != 0 {
		message = fmt.Sprintf("AWG-BGP вместо подписи для %d правил (лимит размера фильтра)", omitted)
	}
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
