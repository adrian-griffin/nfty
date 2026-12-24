// config_test.go
// tests config for dangerous table names
package config

import (
	"strings"
	"testing"
)

// table names that conflict with other tools' tables shall not pass
func TestValidateTableNameRejectsReserved(t *testing.T) {
	for _, name := range []string{"nat", "filter", "NAT", "Filter", "docker-bridges", "incus", "f2b-table"} {
		err := ValidateTableName(name)
		if err == nil {
			t.Errorf("ValidateTableName(%q) = nil, want reserved-name error", name)
			continue
		}
		if !strings.Contains(err.Error(), "reserved") {
			t.Errorf("ValidateTableName(%q) error = %q, want it to mention \"reserved\"", name, err)
		}
	}
}

// must not catch table valid table names, including those that contain substrings that would match (eg: 'nat'ural)
func TestValidateTableNameAllowsOwnNames(t *testing.T) {
	for _, name := range []string{"nfty-default", "nfty-nat", "natural", "myfilter", "host.fw"} {
		if err := ValidateTableName(name); err != nil {
			t.Errorf("ValidateTableName(%q) = %v, want nil", name, err)
		}
	}
}

// block invalid table names, max limit 64, adding the reserved list must not drop older identifier rules
func TestValidateTableNameStillChecksIdentifier(t *testing.T) {
	for _, name := range []string{"", "1nat", "nat;flush", strings.Repeat("a", 65)} {
		if err := ValidateTableName(name); err == nil {
			t.Errorf("ValidateTableName(%q) = nil, want error", name)
		}
	}
}
