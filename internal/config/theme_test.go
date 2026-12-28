package config

import (
	"strings"
	"testing"
)

func themed(t ThemeConfig) *Config { return &Config{Admin: AdminConfig{Theme: t}} }

func TestThemeValidation(t *testing.T) {
	good := []ThemeConfig{
		{}, {Preset: "default"}, {Preset: "beyondtrust"},
		{Primary: "#1903A6", Header: "#030973", Accent: "#ff5400", ProductName: "Acme Credential Gateway"},
	}
	for _, g := range good {
		if err := themed(g).Validate(); err != nil {
			t.Errorf("%+v should be valid: %v", g, err)
		}
	}
	bad := map[string]ThemeConfig{
		"unknown preset": {Preset: "neon"},
		"no hash":        {Primary: "1903A6"},
		"short hex":      {Primary: "#190"},
		"named color":    {Header: "red"},
		"css":            {Accent: "#ff5400;background:url(//evil)"},
		"url":            {Primary: "url(https://evil/x)"},
		"quote":          {Primary: `#ff5400"`},
		"alpha":          {Primary: "#ff5400cc"},
		"markup name":    {ProductName: "<img src=x>"},
		"long name":      {ProductName: strings.Repeat("a", 41)},
		"control name":   {ProductName: "a\nb"},
		"blank name":     {ProductName: "   "},
	}
	for name, b := range bad {
		if err := themed(b).Validate(); err == nil {
			t.Errorf("%s: %+v should be rejected", name, b)
		}
	}
}

func TestThemeUnknownKeyRejected(t *testing.T) {
	var c Config
	if err := DecodeStrict([]byte("admin:\n  theme:\n    colour: \"#ff5400\"\n"), &c); err == nil {
		t.Fatal("an unknown theme key must stop startup")
	}
}

func TestThemeResolve(t *testing.T) {
	if r := (ThemeConfig{}).Resolve(); r.Light != (ThemeColors{}) || r.Dark != (ThemeColors{}) || r.Preset != "default" {
		t.Fatalf("the default theme must not override anything: %+v", r)
	}
	r := ThemeConfig{Preset: "beyondtrust"}.Resolve()
	if r.Light.Primary != "#1903a6" || r.Light.Header != "#030973" || r.Light.Accent != "#ff5400" {
		t.Fatalf("beyondtrust preset: %+v", r.Light)
	}
	if len(r.Warnings) != 0 {
		t.Fatalf("the BeyondTrust preset should be readable: %v", r.Warnings)
	}
	if r.Light.OnPrimary != "#ffffff" || r.Light.OnHeader != "#ffffff" {
		t.Fatalf("white text expected on the dark blues: %+v", r.Light)
	}
	if c := contrast(r.Dark.Primary, darkCard); c < 4.5 {
		t.Fatalf("dark-mode primary %s has contrast %.2f", r.Dark.Primary, c)
	}
	if c := contrast(r.Dark.Accent, darkCard); c < 3 {
		t.Fatalf("dark-mode accent %s has contrast %.2f", r.Dark.Accent, c)
	}
	// An override beats the preset; the rest of the preset stays.
	o := ThemeConfig{Preset: "beyondtrust", Accent: "#00AA55"}.Resolve()
	if o.Light.Accent != "#00aa55" || o.Light.Primary != "#1903a6" {
		t.Fatalf("override: %+v", o.Light)
	}
}

func TestThemeWarnsOnHardToRead(t *testing.T) {
	r := ThemeConfig{Primary: "#ffff00", Accent: "#ffffaa"}.Resolve()
	if len(r.Warnings) != 2 {
		t.Fatalf("want a warning for primary and accent, got %v", r.Warnings)
	}
	if r.Light.OnPrimary != "#000000" {
		t.Fatalf("black text expected on yellow, got %s", r.Light.OnPrimary)
	}
}
