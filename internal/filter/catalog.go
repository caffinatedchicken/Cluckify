package filter

// Suggestion is a list the UI offers to add. Licenses were checked on
// 2026-12-17 (see docs/PRIVACY_GATEWAY.md); the license text is shown to
// the user before the first download. Nothing is downloaded automatically.
type Suggestion struct {
	ID      string
	Name    string
	URL     string
	License string
	Notes   string
}

// Catalog of suggested lists.
var Catalog = []Suggestion{
	{
		ID: "hagezi-pro", Name: "HaGeZi Multi PRO",
		URL:     "https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/pro.txt",
		License: "GPL-3.0 (https://github.com/hagezi/dns-blocklists)",
		Notes:   "Ads, tracking, analytics, metrics, telemetry",
	},
	{
		ID: "hagezi-tif", Name: "HaGeZi Threat Intelligence Feeds",
		URL:     "https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/tif.txt",
		License: "GPL-3.0 (https://github.com/hagezi/dns-blocklists)",
		Notes:   "Phishing, malware, scam, fake, cryptojacking",
	},
	{
		ID: "stevenblack", Name: "StevenBlack Unified hosts",
		URL:     "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		License: "MIT for Steven Black's own list; the unified file aggregates sources under their own licenses (e.g. CC BY 3.0) – see https://github.com/StevenBlack/hosts",
		Notes:   "Adware and malware",
	},
}

// SuggestionByID returns a catalog entry or nil.
func SuggestionByID(id string) *Suggestion {
	for i := range Catalog {
		if Catalog[i].ID == id {
			return &Catalog[i]
		}
	}
	return nil
}
