package gui

import "unicode/utf16"

// filterUTF16 encodes an OPENFILENAME filter ("Name\x00*.ext\x00…") as
// UTF-16 ending in a double NUL. Embedded NULs are kept.
func filterUTF16(spec string) []uint16 {
	u := utf16.Encode([]rune(spec))
	for len(u) < 2 || u[len(u)-1] != 0 || u[len(u)-2] != 0 {
		u = append(u, 0)
	}
	return u
}
