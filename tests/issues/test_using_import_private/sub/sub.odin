package sub

ok :: proc() -> int {
	return 1
}

@(private)
hidden :: proc() -> int {
	return 2
}
