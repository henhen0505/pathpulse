//go:build integration && linux && acceptance

package integration_test

import "testing"

// TestConnectionReconciliationAtScale is the 1,000-connection variant of
// TestConnectionReconciliation (same reconciliation formula, see
// runConnectionReconciliation in reconciliation_test.go). It only runs
// under the acceptance tag: Go build constraints apply per file, so this
// is a separate file from the 100-connection test purely so the extra
// "acceptance" tag can gate it independently -- both tests share the same
// reconciliation logic.
func TestConnectionReconciliationAtScale(t *testing.T) {
	runConnectionReconciliation(t, 1000)
}
