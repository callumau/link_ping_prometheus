//go:build !windows

package prober

// qpcNow is unavailable outside Windows: the wall clock is the RTT basis.
func qpcNow() (uint64, bool) {
	return 0, false
}

// qpcSeconds is unreachable outside Windows; 0 cannot fabricate an RTT.
func qpcSeconds(delta uint64) float64 {
	return 0
}
