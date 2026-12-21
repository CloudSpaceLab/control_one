package onlineapt

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const ubuntuArchiveKeyring = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"

// The original signed Noble release is intentionally static. Cap its age at
// five years from its signed Date. APT still enforces any earlier Valid-Until
// and uses the seven-day maximum for every other source.
const nobleReleaseMaxAge = "157680000"

var sourcePartName = regexp.MustCompile("^[A-Za-z0-9_.-]+\\.(list|sources)$")
var stanzaSeparator = regexp.MustCompile("\n[ \t\r]*\n")

func prepareSources(root string, proxy bool, hosts []string) error {
	parts := filepath.Join(root, "sources.list.d")
	entries, err := os.ReadDir(parts)
	if err != nil {
		return err
	}
	files := []string{filepath.Join(root, "sources.list")}
	for _, entry := range entries {
		if !entry.IsDir() && sourcePartName.MatchString(entry.Name()) {
			files = append(files, filepath.Join(parts, entry.Name()))
		}
	}
	for _, file := range files {
		body, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var prepared string
		if strings.HasSuffix(file, ".sources") {
			prepared, err = prepareDeb822Sources(string(body), proxy, hosts)
		} else {
			prepared, err = prepareLegacySources(string(body), proxy, hosts)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(file), err)
		}
		if prepared != string(body) {
			if err := os.WriteFile(file, []byte(prepared), 0644); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRepositoryURI(raw string, proxy bool, hosts []string) error {
	if !proxy {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		(u.Port() != "" && u.Port() != "80" && u.Port() != "443") {
		return fmt.Errorf("proxy sources require approved HTTP(S) hosts and standard ports")
	}
	if !slices.ContainsFunc(hosts, func(host string) bool { return strings.EqualFold(host, u.Hostname()) }) {
		return fmt.Errorf("APT source is outside the reviewed proxy repository host policy")
	}
	return nil
}

func sourceFreshnessOption(name string) bool {
	switch name {
	case "check-valid-until", "valid-until-min", "valid-until-max", "check-date", "date-max-future", "inrelease-path", "snapshot":
		return true
	}
	return false
}

func canonicalNobleArchive(uri string) bool {
	uri = strings.TrimSuffix(uri, "/")
	return uri == "https://archive.ubuntu.com/ubuntu"
}

func prepareLegacySources(body string, proxy bool, hosts []string) (string, error) {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		entry, comment, hasComment := strings.Cut(line, "#")
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 3 || (fields[0] != "deb" && fields[0] != "deb-src") {
			return "", fmt.Errorf("invalid APT source entry")
		}
		kind, rest := fields[0], fields[1:]
		var options []string
		signedBy := ""
		if strings.HasPrefix(rest[0], "[") {
			opt, tail, ok := strings.Cut(strings.TrimPrefix(strings.Join(rest, " "), "["), "]")
			if !ok {
				return "", fmt.Errorf("unterminated APT source options")
			}
			options, rest = strings.Fields(opt), strings.Fields(tail)
			for _, option := range options {
				key, value, _ := strings.Cut(option, "=")
				if sourceFreshnessOption(strings.TrimRight(strings.ToLower(key), "+-")) {
					return "", fmt.Errorf("APT source overrides reviewed repository freshness")
				}
				if strings.EqualFold(strings.TrimRight(key, "+-"), "signed-by") {
					if signedBy != "" || !strings.EqualFold(key, "signed-by") || value == "" {
						return "", fmt.Errorf("ambiguous APT source keyring")
					}
					signedBy = value
				}
			}
		}
		if len(rest) < 2 {
			return "", fmt.Errorf("APT source is missing its URI or suite")
		}
		if err := validateRepositoryURI(rest[0], proxy, hosts); err != nil {
			return "", err
		}
		if signedBy == ubuntuArchiveKeyring && rest[1] == "noble" && canonicalNobleArchive(rest[0]) {
			options = append(options, "valid-until-max="+nobleReleaseMaxAge)
			lines[i] = kind + " [" + strings.Join(options, " ") + "] " + strings.Join(rest, " ")
			if hasComment {
				lines[i] += " #" + comment
			}
		}
	}
	return strings.Join(lines, "\n"), nil
}

func prepareDeb822Sources(body string, proxy bool, hosts []string) (string, error) {
	// Keep untouched entries, including comments, byte-for-byte in the plan.
	var output strings.Builder
	start := 0
	for _, boundary := range append(stanzaSeparator.FindAllStringIndex(body, -1), []int{len(body), len(body)}) {
		stanza, err := prepareDeb822Stanza(body[start:boundary[0]], proxy, hosts)
		if err != nil {
			return "", err
		}
		output.WriteString(stanza)
		output.WriteString(body[boundary[0]:boundary[1]])
		start = boundary[1]
	}
	return output.String(), nil
}

func prepareDeb822Stanza(stanza string, proxy bool, hosts []string) (string, error) {
	fields := map[string]string{}
	field := ""
	lines := strings.Split(stanza, "\n")
	var suiteLines []int
	for i, line := range lines {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if field == "" {
				return "", fmt.Errorf("APT field continuation has no field")
			}
			fields[field] += " " + strings.TrimSpace(line)
			if field == "suites" {
				suiteLines = append(suiteLines, i)
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		field = strings.ToLower(key)
		if _, exists := fields[field]; !ok || field == "" || exists {
			return "", fmt.Errorf("invalid or duplicate APT source field")
		}
		fields[field] = strings.TrimSpace(value)
		if field == "suites" {
			suiteLines = append(suiteLines, i)
		}
	}
	if len(fields) == 0 || strings.EqualFold(fields["enabled"], "no") {
		return stanza, nil
	}
	for name := range fields {
		if sourceFreshnessOption(name) {
			return "", fmt.Errorf("APT source overrides reviewed repository freshness")
		}
	}
	uris, suites := strings.Fields(fields["uris"]), strings.Fields(fields["suites"])
	if len(uris) == 0 || len(suites) == 0 {
		return "", fmt.Errorf("APT source is missing its URI or suite")
	}
	for _, uri := range uris {
		if err := validateRepositoryURI(uri, proxy, hosts); err != nil {
			return "", err
		}
	}
	if len(uris) != 1 || !canonicalNobleArchive(uris[0]) || fields["signed-by"] != ubuntuArchiveKeyring || !slices.Contains(suites, "noble") {
		return stanza, nil
	}
	currentSuites := slices.DeleteFunc(suites, func(suite string) bool { return suite == "noble" })
	// Split the static pocket off so the limit cannot apply to updates,
	// security, backports, or any other suite in the original stanza.
	withSuites := func(suites string) string {
		var rewritten []string
		for i, line := range lines {
			if i == suiteLines[0] {
				rewritten = append(rewritten, "Suites: "+suites)
			} else if !slices.Contains(suiteLines, i) {
				rewritten = append(rewritten, line)
			}
		}
		return strings.Join(rewritten, "\n")
	}
	staticStanza := withSuites("noble")
	newline := "\n"
	if strings.HasSuffix(staticStanza, newline) {
		newline = ""
	}
	staticStanza += newline + "Valid-Until-Max: " + nobleReleaseMaxAge
	if len(currentSuites) == 0 {
		return staticStanza, nil
	}
	return staticStanza + "\n\n" + withSuites(strings.Join(currentSuites, " ")), nil
}
