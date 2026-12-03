// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLicenseID(t *testing.T) {
	for text, want := range map[string]string{
		"Permission is hereby granted, free of charge":                                       "MIT",
		"Apache License Version 2.0":                                                         "Apache-2.0",
		"Permission is hereby granted, free of charge … Apache License Version 2.0":          "MIT AND Apache-2.0",
		"Redistribution and use in source and binary forms … Neither the name of the author": "BSD-3-Clause",
		"GNU GENERAL PUBLIC LICENSE":                                                         "",
	} {
		if got := licenseID(text); got != want {
			t.Errorf("%.30q: %q, want %q", text, got, want)
		}
	}
}

func TestRun(t *testing.T) {
	t.Chdir("../..")
	out := filepath.Join(t.TempDir(), "s.json")
	if err := run("0.0.0", "2026-12-03T10:00:00Z", out, false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	var doc map[string]any
	if json.Unmarshal(b, &doc) != nil || doc["specVersion"] != "1.6" || !strings.Contains(string(b), "github.com/brianvoe/gofakeit/v7") ||
		!strings.Contains(string(b), `"value": "windows/amd64"`) {
		t.Errorf("%.800s", b)
	}
	a := build("1", "1.27.2", time.Unix(0, 0), nil)
	c := build("1", "1.27.2", time.Unix(0, 0), nil)
	if a["serialNumber"] != c["serialNumber"] {
		t.Error("serial number not stable")
	}
}
