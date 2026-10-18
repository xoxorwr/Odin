// An unqualified name provided by more than one `using import` is an error at the
// use site. The two imports live in different files of the same package, so this
// also covers package-wide `using import` forwarding.
package test_using_import_ambiguous

using import "a"

main :: proc() {
	_ = foo()
}
