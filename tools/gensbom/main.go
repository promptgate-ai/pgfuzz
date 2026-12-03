// Command gensbom writes pgfuzz's software bill of materials: CycloneDX
// 1.6 JSON listing every Go module the pgfuzz binary links on any
// release target, with its SPDX license, the SHA-256 of its source
// archive and, where not all, the targets it is linked on. The release
// workflow runs it and lists the file in checksums.txt:
//
//	go run ./tools/gensbom -version v0.2.0 -date 2026-12-03T10:00:00Z -out dist/pgfuzz.cdx.json
//
// -check builds it and fails on a license it doesn't recognise.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// targets are the platforms .github/workflows/release.yml builds.
var targets = [][2]string{{"darwin", "arm64"}, {"darwin", "amd64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}}

type module struct {
	path, version, dir, license, sha string
	targets                          []string
}

func main() {
	version := flag.String("version", "dev", "the release version")
	date := flag.String("date", "", "the release time, RFC 3339 (default now)")
	out := flag.String("out", "dist/pgfuzz.cdx.json", "output file")
	check := flag.Bool("check", false, "build the SBOM and check every license is known, write nothing")
	flag.Parse()
	if err := run(strings.TrimPrefix(*version, "v"), *date, *out, *check); err != nil {
		fmt.Fprintln(os.Stderr, "gensbom:", err)
		os.Exit(1)
	}
}

func run(version, date, out string, check bool) error {
	when := time.Now().UTC().Truncate(time.Second)
	if date != "" {
		t, err := time.Parse(time.RFC3339, date)
		if err != nil {
			return err
		}
		when = t.UTC()
	}
	mods, err := modules()
	if err != nil {
		return err
	}
	goVer, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		return err
	}
	cache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		return err
	}
	for i := range mods {
		m := &mods[i]
		if m.license = licenseID(licenseText(m.dir)); m.license == "" {
			return fmt.Errorf("%s: license not recognised — look at it and teach licenseID", m.path)
		}
		if b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(cache)), "cache", "download", escape(m.path), "@v", m.version+".zip")); err == nil {
			sum := sha256.Sum256(b)
			m.sha = hex.EncodeToString(sum[:])
		}
	}
	b, err := json.MarshalIndent(build(version, strings.TrimPrefix(strings.TrimSpace(string(goVer)), "go"), when, mods), "", "  ")
	if err != nil || check {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o644)
}

// modules lists the non-main modules ./cmd/pgfuzz links on any target.
func modules() ([]module, error) {
	seen := map[string]*module{}
	for _, t := range targets {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}", "./cmd/pgfuzz")
		cmd.Env = append(os.Environ(), "GOOS="+t[0], "GOARCH="+t[1], "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list for %s/%s: %w", t[0], t[1], err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.SplitN(line, " ", 3)
			if len(f) != 3 {
				continue
			}
			if seen[f[0]] == nil {
				seen[f[0]] = &module{path: f[0], version: f[1], dir: f[2]}
			}
			seen[f[0]].targets = append(seen[f[0]].targets, t[0]+"/"+t[1])
		}
	}
	list := make([]module, 0, len(seen))
	for _, m := range seen {
		list = append(list, *m)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].path < list[j].path })
	return list, nil
}

func licenseText(dir string) string {
	for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			return string(b)
		}
	}
	return ""
}

// licenseID names a license text by its SPDX identifier or expression;
// "" when it isn't one pgfuzz's dependencies use.
func licenseID(text string) string {
	t := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	apache := strings.Contains(t, "apache license") && strings.Contains(t, "version 2.0")
	mit := strings.Contains(t, "permission is hereby granted, free of charge")
	switch {
	case apache && mit:
		return "MIT AND Apache-2.0"
	case apache:
		return "Apache-2.0"
	case mit:
		return "MIT"
	case strings.Contains(t, "redistribution and use in source and binary forms"):
		if strings.Contains(t, "neither the name") || strings.Contains(t, "may be used to endorse or promote") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	}
	return ""
}

// escape writes a module path as the module cache does.
func escape(path string) string {
	var b strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// build makes the CycloneDX document; the same input gives the same bytes.
func build(version, goVer string, when time.Time, mods []module) map[string]any {
	lic := func(id string) []map[string]any {
		if strings.Contains(id, " AND ") {
			return []map[string]any{{"expression": id}}
		}
		return []map[string]any{{"license": map[string]string{"id": id}}}
	}
	root := map[string]any{"type": "application", "bom-ref": "pkg:golang/github.com/promptgate-ai/pgfuzz@v" + version,
		"supplier": map[string]any{"name": "Akyros Labs LLC", "url": []string{"https://promptgate.dev"}}, "name": "pgfuzz",
		"version": version, "licenses": lic("Apache-2.0"), "purl": "pkg:golang/github.com/promptgate-ai/pgfuzz@v" + version}
	comps := []map[string]any{{"type": "library", "bom-ref": "pkg:golang/stdlib@" + goVer, "name": "stdlib", "version": goVer,
		"licenses": lic("BSD-3-Clause"), "purl": "pkg:golang/stdlib@" + goVer}}
	h := sha256.New()
	fmt.Fprintln(h, root["bom-ref"], goVer)
	refs := []string{"pkg:golang/stdlib@" + goVer}
	for _, m := range mods {
		ref := "pkg:golang/" + m.path + "@" + m.version
		c := map[string]any{"type": "library", "bom-ref": ref, "name": m.path, "version": m.version, "licenses": lic(m.license), "purl": ref}
		if m.sha != "" {
			c["hashes"] = []map[string]string{{"alg": "SHA-256", "content": m.sha}}
		}
		if len(m.targets) < len(targets) {
			c["properties"] = []map[string]string{{"name": "pgfuzz:targets", "value": strings.Join(m.targets, ",")}}
		}
		comps = append(comps, c)
		refs = append(refs, ref)
		fmt.Fprintln(h, ref, m.sha)
	}
	sum := h.Sum(nil)
	sum[6], sum[8] = sum[6]&0x0f|0x50, sum[8]&0x3f|0x80
	return map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16]),
		"metadata": map[string]any{"timestamp": when.Format(time.RFC3339), "component": root,
			"tools": map[string]any{"components": []map[string]any{{"type": "application", "name": "gensbom"}}}},
		"components":   comps,
		"dependencies": []map[string]any{{"ref": root["bom-ref"], "dependsOn": refs}},
	}
}
