// Tests `using import`: a package's public symbols resolve without the namespace
// prefix, while `pkg.symbol` keeps working and file/local scope takes precedence.
package test_using_import

import "core:testing"

using import "core:math"
using import "sub"

// A file-scope declaration must take precedence over the `using import`ed `math.PI`.
PI :: 5

@(test)
test_unqualified_package_proc :: proc(t: ^testing.T) {
	testing.expect_value(t, meaning(), 42)
}

@(test)
test_unqualified_package_constant :: proc(t: ^testing.T) {
	testing.expect_value(t, VALUE, 7)
}

@(test)
test_qualified_still_works :: proc(t: ^testing.T) {
	testing.expect_value(t, sub.meaning(), 42)
	testing.expect_value(t, sub.VALUE, 7)
}

@(test)
test_unqualified_stdlib :: proc(t: ^testing.T) {
	testing.expect_value(t, sin(0.0), 0.0)
	testing.expect_value(t, math.sin(0.0), 0.0)
}

@(test)
test_file_scope_precedence :: proc(t: ^testing.T) {
	testing.expect_value(t, PI, 5)
	testing.expect_value(t, math.PI, 3.14159265358979323846)
}

@(test)
test_local_scope_precedence :: proc(t: ^testing.T) {
	VALUE := 100
	testing.expect_value(t, VALUE, 100)
	testing.expect_value(t, sub.VALUE, 7)
}
