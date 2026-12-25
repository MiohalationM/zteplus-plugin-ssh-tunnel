//go:build !linux

package applet

func defaultFreeSpace(string) (uint64, error) {
	return minFreeFlash * 4, nil
}
