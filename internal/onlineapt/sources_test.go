package onlineapt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CloudSpaceLab/control_one/internal/patchsupport"
	"github.com/stretchr/testify/require"
)

func TestPrepareSourcesReviewsOnlyEffectiveRepositories(t *testing.T) {
	root := t.TempDir()
	parts := filepath.Join(root, "sources.list.d")
	require.NoError(t, os.Mkdir(parts, 0755))
	write := func(file, body string) {
		require.NoError(t, os.WriteFile(filepath.Join(root, file), []byte(body), 0644))
	}
	write("sources.list", "# https://help.ubuntu.com/\ndeb https://security.ubuntu.com/ubuntu noble-security main # https://example.org/\n")
	write("sources.list.d/backup.list.save", "deb https://example.org/ubuntu noble main\n")
	write("sources.list.d/disabled.sources", "Enabled: no\nTypes: deb\nURIs: https://example.org/\nSuites: noble\n")
	write("sources.list.d/ubuntu.sources", "# https://help.ubuntu.com/\nTypes: deb\nURIs: https://archive.ubuntu.com/ubuntu/\nSuites: noble\n# Separate the rolling pocket in the staged copy.\n noble-updates noble-backports\nComponents: main\nSigned-By: "+ubuntuArchiveKeyring+"\n")
	hosts := []string{"archive.ubuntu.com", "security.ubuntu.com"}
	require.NoError(t, prepareSources(root, true, hosts))
	body, err := os.ReadFile(filepath.Join(parts, "ubuntu.sources"))
	require.NoError(t, err)
	stanzas := strings.Split(string(body), "\n\n")
	require.Len(t, stanzas, 2)
	require.Contains(t, stanzas[0], "Suites: noble\n")
	require.Contains(t, stanzas[0], "Valid-Until-Max: "+nobleReleaseMaxAge)
	require.NotContains(t, stanzas[0], "noble-updates")
	require.Contains(t, stanzas[1], "Suites: noble-updates noble-backports")
	require.NotContains(t, stanzas[1], "Valid-Until-Max")

	for file, source := range map[string]string{
		"unapproved.list":    "deb https://example.org/ubuntu noble main\n",
		"unapproved.sources": "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\n https://example.org/\nSuites: noble\n",
	} {
		t.Run(file, func(t *testing.T) {
			write("sources.list.d/ubuntu.sources", "")
			write(filepath.Join("sources.list.d", file), source)
			require.ErrorContains(t, prepareSources(root, true, hosts), "outside the reviewed proxy")
			require.NoError(t, os.Remove(filepath.Join(parts, file)))
		})
	}
}

func TestNobleStaticExceptionDoesNotExtendRollingOrUnpinnedSources(t *testing.T) {
	secure, err := prepareLegacySources("deb [signed-by="+ubuntuArchiveKeyring+"] https://archive.ubuntu.com/ubuntu noble main\n", false, nil)
	require.NoError(t, err)
	require.Contains(t, secure, "valid-until-max="+nobleReleaseMaxAge)

	for _, body := range []string{
		"deb [signed-by=" + ubuntuArchiveKeyring + "] https://archive.ubuntu.com/ubuntu noble-security main",
		"deb [signed-by=" + ubuntuArchiveKeyring + "] https://mirror.example/ubuntu noble main",
		"deb https://archive.ubuntu.com/ubuntu noble main",
	} {
		prepared, err := prepareLegacySources(body, false, nil)
		require.NoError(t, err)
		require.Equal(t, body, prepared)
	}
	_, err = prepareLegacySources("deb [check-valid-until=no] https://archive.ubuntu.com/ubuntu noble-updates main", false, nil)
	require.ErrorContains(t, err, "overrides reviewed repository freshness")
	_, err = prepareDeb822Sources("Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: noble-updates\nValid-Until-Min: 157680000\n", false, nil)
	require.ErrorContains(t, err, "overrides reviewed repository freshness")
	require.Contains(t, configuration(t.TempDir(), patchsupport.OnlinePlan{}, ""), "Acquire::Max-ValidTime \"604800\"")
}
