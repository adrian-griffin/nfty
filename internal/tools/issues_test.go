package tools

import "testing"

// a warning must never cause a non-zero exit code, only errors do
func TestPrintIssuesCountsErrorsOnly(t *testing.T) {
	got := PrintIssues([]Issue{
		{Severity: SeverityWarn, Message: "warn"},
		{Severity: SeverityError, Message: "error"},
		{Severity: SeverityWarn, Message: "warn"},
	})
	if got != 1 {
		t.Errorf("PrintIssues = %d, want 1 (errors only)", got)
	}
}
