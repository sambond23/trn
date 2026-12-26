package internal

import "testing"

func TestUnreachableFromInternet(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		// недостижимы снаружи
		{"127.0.0.1", true},
		{"::1", true},
		{"0.0.0.0", true},
		{"10.0.0.5", true},
		{"172.16.0.1", true},
		{"192.168.1.50", true},
		{"169.254.10.10", true},
		{"fe80::1", true},
		{"100.64.0.1", true}, // carrier-grade NAT
		{"100.127.255.255", true},
		// достижимы (публичные)
		{"203.0.113.77", false},
		{"8.8.8.8", false},
		{"100.63.255.255", false}, // сразу за CGNAT-диапазоном
		{"100.128.0.1", false},
		// хостнейм — не IP, суждение невозможно
		{"seed.example.net", false},
		{"localhost", false},
		{"", false},
	}
	for _, c := range cases {
		if got := unreachableFromInternet(c.host); got != c.want {
			t.Errorf("unreachableFromInternet(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}
