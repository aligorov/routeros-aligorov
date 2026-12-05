package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// A stateful wire-level Binary API fixture checks the actual RouterOS sentence
// arguments, not only the behavior of the REST fallback.
func TestLiveContainerIPBinaryAPIReconciliationAndRetry(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type result struct {
		guard, route                 string
		guardDisabled, routeDisabled string
		guardSets, routeSets         int
		disabledPreserved            bool
		problem                      string
	}
	done := make(chan result, 1)
	go func() {
		state := result{guard: "172.19.0.99/32", route: "172.19.0.99", guardDisabled: "true", routeDisabled: "true"}
		defer func() { done <- state }()
		conn, err := listener.Accept()
		if err != nil {
			state.problem = err.Error()
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		failRouteOnce := true
		manglePrints := 0
		for {
			cmd, attrs, err := readClientSentence(reader)
			if err != nil {
				return
			}
			var reply []string
			switch cmd {
			case "/login":
				if attrs["name"] != "admin" || attrs["password"] != "pass" {
					state.problem = "unexpected login"
				}
			case "/ip/firewall/mangle/print":
				manglePrints++
				if _, filtered := attrs["?comment"]; filtered || attrs[".proplist"] != ".id,chain,action,src-address,dst-address-list,new-connection-mark,new-routing-mark,disabled,comment" {
					state.problem = fmt.Sprintf("incorrect mangle query: %+v", attrs)
				}
				if manglePrints == 3 {
					state.disabledPreserved = state.guardDisabled == "true" && state.routeDisabled == "true"
					state.guardDisabled, state.routeDisabled = "false", "false"
				}
				mark := []string{"!re", "=.id=*3", "=comment=AWG_Route_New", "=chain=prerouting", "=action=mark-routing", "=new-routing-mark=vpn", "=disabled=false"}
				if manglePrints == 3 {
					_ = writeAPISentence(conn, mark)
				}
				reply = []string{"!re", "=.id=*1", "=comment=AWG_Accept_Container", "=chain=prerouting", "=action=accept", "=src-address=" + state.guard, "=disabled=" + state.guardDisabled}
				if manglePrints != 3 {
					_ = writeAPISentence(conn, reply)
					reply = mark
				}
			case "/ip/route/print":
				if attrs["?comment"] != "AmneziaWGRoS_default" || attrs[".proplist"] != ".id,dst-address,gateway,routing-table,blackhole,disabled,comment" {
					state.problem = fmt.Sprintf("incorrect route query: %+v", attrs)
				}
				reply = []string{"!re", "=.id=*2", "=comment=AmneziaWGRoS_default", "=dst-address=0.0.0.0/0", "=gateway=" + state.route, "=routing-table=vpn", "=blackhole=false", "=disabled=" + state.routeDisabled}
			case "/ip/firewall/mangle/set":
				if len(attrs) != 2 || attrs[".id"] != "*1" || (attrs["src-address"] != "172.19.0.98" && attrs["src-address"] != "172.19.0.97") {
					state.problem = fmt.Sprintf("incorrect mangle set: %+v", attrs)
				}
				state.guardSets++
				state.guard = attrs["src-address"]
			case "/ip/route/set":
				if len(attrs) != 2 || attrs[".id"] != "*2" || (attrs["gateway"] != "172.19.0.98" && attrs["gateway"] != "172.19.0.97") {
					state.problem = fmt.Sprintf("incorrect route set: %+v", attrs)
				}
				state.routeSets++
				if failRouteOnce {
					failRouteOnce = false
					_ = writeAPISentence(conn, []string{"!trap", "=message=temporary failure"})
					_ = writeAPISentence(conn, []string{"!done"})
					continue
				}
				state.route = attrs["gateway"]
			default:
				state.problem = "unexpected command: " + cmd
			}
			if len(reply) != 0 {
				_ = writeAPISentence(conn, reply)
			}
			_ = writeAPISentence(conn, []string{"!done"})
		}
	}()

	c := &ROSClient{binSync: NewROSBinClient()}
	conn := rosConnConfig{mode: ROSModeAddressList, routeTable: "vpn", useBinAPI: true,
		binCfg: rosBinConfig{Addr: listener.Addr().String(), User: "admin", Pass: "pass"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.reconcileCoreManagedContainerIP(ctx, conn, "172.19.0.98"); err == nil || !strings.Contains(err.Error(), "temporary failure") {
		t.Errorf("expected API failure for initial route update, got %v", err)
	}
	if err := c.reconcileCoreManagedContainerIP(ctx, conn, "172.19.0.98"); err != nil {
		t.Errorf("retry failed: %v", err)
	}
	if err := c.reconcileCoreManagedContainerIP(ctx, conn, "172.19.0.97"); err == nil || !strings.Contains(err.Error(), "unsafe RouterOS schema") {
		t.Errorf("expected route update to be blocked when guard follows mark rule, got %v", err)
	}
	if err := c.reconcileCoreManagedContainerIP(ctx, conn, "172.19.0.97"); err != nil {
		t.Errorf("retry after guard order repaired failed: %v", err)
	}
	c.binSync.Close()
	select {
	case state := <-done:
		if state.problem != "" || !state.disabledPreserved || state.guard != "172.19.0.97" || state.route != "172.19.0.97" || state.guardSets != 2 || state.routeSets != 3 {
			t.Fatalf("unexpected API state: %+v", state)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Binary API fixture did not stop")
	}
}
