// `using import` is package-wide: this file declares no imports of its own, yet
// it can use the unqualified names brought in by main.odin's `using import`.
package test_using_import

import "core:testing"

@(test)
test_forwards_across_files :: proc(t: ^testing.T) {
	testing.expect_value(t, meaning(), 42)
	testing.expect_value(t, VALUE, 7)
	testing.expect_value(t, sin(0.0), 0.0)
}
