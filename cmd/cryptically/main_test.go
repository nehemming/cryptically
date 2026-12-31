package main

import (
	"runtime/debug"
	"testing"
)

func TestStamp(t *testing.T) {
	info := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}}
	info.Main.Version = "v1.0.0"

	if gotVersion, gotCommit := stamp(info); gotVersion != "v1.0.0" || gotCommit != "abc" {
		t.Errorf("got %s, %s", gotVersion, gotCommit)
	}

	if gotVersion, gotCommit := stamp(nil); gotVersion != "unknown" || gotCommit != "unknown" {
		t.Errorf("got %s, %s", gotVersion, gotCommit)
	}

	version, commit = "v2.0.0", "def"

	defer func() { version, commit = "", "" }()

	if gotVersion, gotCommit := stamp(info); gotVersion != "v2.0.0" || gotCommit != "def" {
		t.Errorf("got %s, %s", gotVersion, gotCommit)
	}
}

func TestApp(t *testing.T) {
	if app := newApp(); app.Official || app.Ask == nil || app.Version == "" {
		t.Errorf("got %+v", app)
	}
}
