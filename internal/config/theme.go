package config

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ThemeConfig sets the admin console's colors and product name. It is configuration only: nothing in
// the console edits it. Colors are #RRGGBB hex and nothing else, so no CSS can be smuggled in.
type ThemeConfig struct {
	// Preset is "default" (the console's own look) or "beyondtrust". The BeyondTrust preset is an unofficial
	// tie-in: the names and colors belong to BeyondTrust.
	Preset string `yaml:"preset,omitempty"`
	// ProductName replaces "Credential Gateway" in the header, sign-in page and browser tab.
	ProductName string `yaml:"product_name,omitempty"`
	// Primary colors buttons, links and the selected step. Header is the top bar. Accent is the highlight
	// (the selected tab's underline, for example). Each overrides the preset's value.
	Primary string `yaml:"primary,omitempty"`
	Header  string `yaml:"header,omitempty"`
	Accent  string `yaml:"accent,omitempty"`
}

// ThemeColors is one color mode of a resolved theme. Empty fields leave the console's built-in value.
type ThemeColors struct {
	Primary   string `json:"primary,omitempty"`
	OnPrimary string `json:"on_primary,omitempty"` // text on Primary: black or white, whichever reads better
	Header    string `json:"header,omitempty"`
	OnHeader  string `json:"on_header,omitempty"`
	Accent    string `json:"accent,omitempty"`
}

// ResolvedTheme is what the console receives.
type ResolvedTheme struct {
	Preset      string      `json:"preset"`
	ProductName string      `json:"product_name,omitempty"`
	Light       ThemeColors `json:"light"`
	Dark        ThemeColors `json:"dark"`
	// Warnings lists color combinations that are hard to read.
	Warnings []string `json:"warnings,omitempty"`
}

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// Surfaces the console draws on (see index.html): used to judge contrast.
const (
	lightCard = "#ffffff"
	darkCard  = "#1b2029"
)

// BeyondTrust brand colors (unofficial tie-in).
const (
	BTOrange = "#FF5400"
	BTBlue   = "#1903A6"
	BTNavy   = "#030973"
)

func (t ThemeConfig) presetColors() (primary, header, accent string, err error) {
	switch t.Preset {
	case "", "default":
		return "", "", "", nil
	case "beyondtrust":
		return BTBlue, BTNavy, BTOrange, nil
	}
	return "", "", "", fmt.Errorf("admin.theme.preset %q is not known: use default or beyondtrust", t.Preset)
}

func (t ThemeConfig) validate() error {
	if _, _, _, err := t.presetColors(); err != nil {
		return err
	}
	for name, v := range map[string]string{"primary": t.Primary, "header": t.Header, "accent": t.Accent} {
		if v != "" && !hexColor.MatchString(v) {
			return fmt.Errorf("admin.theme.%s %q must be a #RRGGBB hex color (for example #1903A6)", name, v)
		}
	}
	if n := []rune(t.ProductName); len(n) > 40 {
		return fmt.Errorf("admin.theme.product_name is longer than 40 characters")
	}
	for _, r := range t.ProductName {
		if unicode.IsControl(r) || r == '<' || r == '>' {
			return fmt.Errorf("admin.theme.product_name must be plain text")
		}
	}
	if t.ProductName != "" && strings.TrimSpace(t.ProductName) == "" {
		return fmt.Errorf("admin.theme.product_name must not be blank")
	}
	return nil
}

// Resolve applies the preset and overrides, derives the dark-mode colors and text colors, and checks contrast.
// The config must already have passed Validate.
func (t ThemeConfig) Resolve() ResolvedTheme {
	p, h, a, _ := t.presetColors()
	pick := func(override, preset string) string {
		if override != "" {
			return strings.ToLower(override)
		}
		return strings.ToLower(preset)
	}
	p, h, a = pick(t.Primary, p), pick(t.Header, h), pick(t.Accent, a)
	preset := t.Preset
	if preset == "" {
		preset = "default"
	}
	r := ResolvedTheme{Preset: preset, ProductName: t.ProductName}
	var warn []string
	if p != "" {
		r.Light.Primary, r.Light.OnPrimary = p, readableOn(p)
		if c := contrast(p, lightCard); c < 4.5 {
			warn = append(warn, fmt.Sprintf("primary %s has contrast %.1f:1 on the light page; links and selected labels need 4.5:1", p, c))
		}
		d := lighten(p, darkCard, 4.5)
		r.Dark.Primary, r.Dark.OnPrimary = d, readableOn(d)
	}
	if h != "" {
		r.Light.Header, r.Light.OnHeader = h, readableOn(h)
		r.Dark.Header, r.Dark.OnHeader = h, readableOn(h)
	}
	if a != "" {
		r.Light.Accent = a
		if c := contrast(a, lightCard); c < 3 {
			warn = append(warn, fmt.Sprintf("accent %s has contrast %.1f:1 on the light page; a highlight needs 3:1", a, c))
		}
		r.Dark.Accent = lighten(a, darkCard, 3)
	}
	r.Warnings = warn
	return r
}

// ---------- WCAG contrast ----------

func rgb(hex string) (float64, float64, float64) {
	v, _ := strconv.ParseUint(hex[1:], 16, 32)
	return float64(v >> 16 & 255), float64(v >> 8 & 255), float64(v & 255)
}

func lin(c float64) float64 {
	c /= 255
	if c <= 0.03928 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func luminance(hex string) float64 {
	r, g, b := rgb(hex)
	return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
}

func contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// readableOn returns black or white text, whichever contrasts more with the background.
func readableOn(bg string) string {
	if contrast(bg, "#ffffff") >= contrast(bg, "#000000") {
		return "#ffffff"
	}
	return "#000000"
}

// lighten mixes hex toward white until it reaches the contrast target on bg (or is white).
func lighten(hex, bg string, target float64) string {
	r, g, b := rgb(hex)
	cur := hex
	for i := 0; i <= 20 && contrast(cur, bg) < target; i++ {
		f := float64(i) * 0.05
		cur = fmt.Sprintf("#%02x%02x%02x", int(r+(255-r)*f+0.5), int(g+(255-g)*f+0.5), int(b+(255-b)*f+0.5))
	}
	return cur
}
