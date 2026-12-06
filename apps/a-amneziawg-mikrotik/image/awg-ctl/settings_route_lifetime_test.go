package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDynamicRouteLifetimeSettings(t *testing.T) {
	dir := t.TempDir()
	settings, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Get().ROSDynamicRouteLifetime; got != "00:30:00" {
		t.Fatalf("default route lifetime = %q", got)
	}

	var routerRequests atomic.Int32
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routerRequests.Add(1)
		http.NotFound(w, r)
	}))
	defer router.Close()

	prev := settings.Get()
	prev.ROSMode = ROSModeAddressList
	prev.ROSURL = router.URL
	prev.ROSUser = "fixture"
	prev.ROSUseBinaryAPI = false
	prev.ROSDynamicTimeout = "06:00:00"
	prev, err = settings.Update(SettingsUpdate{AppSettings: prev})
	if err != nil {
		t.Fatal(err)
	}
	ros := NewROSClient(dir, nil)
	defer ros.Close()
	ros.Configure(prev)
	w := &WebServer{ros: ros, settings: settings}

	for _, body := range []string{
		`{"ros_dynamic_route_lifetime":""}`,
		`{"ros_dynamic_route_lifetime":"59s"}`,
		`{"ros_dynamic_route_lifetime":"31d"}`,
		`{"ros_dynamic_route_lifetime":"9223372036854775807h"}`,
	} {
		rec := httptest.NewRecorder()
		w.handleROSMode(rec, httptest.NewRequest(http.MethodPost, "/api/ros/mode", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid lifetime %s returned %d: %s", body, rec.Code, rec.Body)
		}
	}
	if got := settings.Get().ROSDynamicRouteLifetime; got != prev.ROSDynamicRouteLifetime {
		t.Fatalf("invalid input overwrote the lifetime: %q", got)
	}

	rec := httptest.NewRecorder()
	w.handleROSMode(rec, httptest.NewRequest(http.MethodPost, "/api/ros/mode", strings.NewReader(`{"ros_dynamic_route_lifetime":"2h15m"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("independent lifetime save returned %d: %s", rec.Code, rec.Body)
	}
	if got := settings.Get(); got.ROSMode != ROSModeAddressList || got.ROSDynamicTimeout != "06:00:00" || got.ROSDynamicRouteLifetime != "02:15:00" {
		t.Fatalf("independent save returned mode=%q legacy=%q lifetime=%q", got.ROSMode, got.ROSDynamicTimeout, got.ROSDynamicRouteLifetime)
	}
	if got := ros.connSnapshot().dynamicLifetime; got != 2*time.Hour+15*time.Minute {
		t.Fatalf("independent save applied lifetime %v", got)
	}

	full := settings.Get()
	full.ROSDynamicRouteLifetime = "30d"
	body, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	w.handleSaveSettings(rec, httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("settings lifetime save returned %d: %s", rec.Code, rec.Body)
	}
	if got := ros.connSnapshot().dynamicLifetime; got != 30*24*time.Hour {
		t.Fatalf("settings save applied lifetime %v", got)
	}
	if got := routerRequests.Load(); got != 0 {
		t.Fatalf("saving the route lifetime made %d RouterOS requests", got)
	}

	reloaded, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	omitted := reloaded.Get()
	omitted.ROSDynamicRouteLifetime = ""
	updated, err := reloaded.Update(SettingsUpdate{AppSettings: omitted})
	if err != nil {
		t.Fatal(err)
	}
	if got := updated.ROSDynamicRouteLifetime; got != "30d" {
		t.Fatalf("SQLite round trip and omitted update returned %q", got)
	}
}
