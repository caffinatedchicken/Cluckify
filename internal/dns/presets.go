package dns

// Preset is a verified public DoH resolver. Endpoints and privacy statements
// were checked on 2026-12-17 against the providers' own documentation; see
// docs/PRIVACY_GATEWAY.md. Re-verify before each release.
type Preset struct {
	ID        string
	Name      string
	URL       string
	Bootstrap []string
	Filtering string // what the provider blocks
}

// Presets lists the built-in choices. None is selected by default.
var Presets = []Preset{
	{"quad9", "Quad9 Secure", "https://dns.quad9.net/dns-query",
		[]string{"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"}, "malware, DNSSEC"},
	{"quad9-unfiltered", "Quad9 Unsecured", "https://dns10.quad9.net/dns-query",
		[]string{"9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10"}, "none"},
	{"cloudflare", "Cloudflare 1.1.1.1", "https://cloudflare-dns.com/dns-query",
		[]string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}, "none"},
	{"adguard", "AdGuard DNS (ads & trackers)", "https://dns.adguard-dns.com/dns-query",
		[]string{"94.140.14.14", "94.140.15.15"}, "ads, trackers"},
	{"adguard-unfiltered", "AdGuard DNS Unfiltered", "https://unfiltered.adguard-dns.com/dns-query",
		[]string{"94.140.14.140", "94.140.14.141"}, "none"},
	{"adguard-family", "AdGuard DNS Family", "https://family.adguard-dns.com/dns-query",
		[]string{"94.140.14.15", "94.140.15.16"}, "ads, trackers, adult, safe search"},
	{"controld-p0", "Control D Unfiltered", "https://freedns.controld.com/p0",
		[]string{"76.76.2.11"}, "none"},
	{"controld-p1", "Control D Malware", "https://freedns.controld.com/p1",
		[]string{"76.76.2.11"}, "malware"},
	{"controld-p2", "Control D Ads & Malware", "https://freedns.controld.com/p2",
		[]string{"76.76.2.11"}, "malware, ads"},
}

// PresetByID returns a preset or nil.
func PresetByID(id string) *Preset {
	for i := range Presets {
		if Presets[i].ID == id {
			return &Presets[i]
		}
	}
	return nil
}
