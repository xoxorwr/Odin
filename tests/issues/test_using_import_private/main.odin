// `using import` only exposes a package's public symbols; `@(private)` ones stay hidden.
package test_using_import_private

using import "sub"

main :: proc() {
	_ = ok()
	_ = hidden()
}
