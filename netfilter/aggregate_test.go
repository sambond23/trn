package netfilter

import (
	"math/rand"
	"net/netip"
	"sort"
	"strconv"
	"testing"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return p
}

// covers: out покрывает in (out содержит in и не крупнее его).
func covers(out, in netip.Prefix) bool {
	return out.Bits() <= in.Bits() && out.Contains(in.Addr())
}

func unionSize(ps []netip.Prefix) uint64 {
	type iv struct{ lo, hi uint64 }
	list := make([]iv, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		pp := p.Masked()
		lo := uint64(addrU32(pp.Addr()))
		list = append(list, iv{lo, lo + uint64(1)<<uint(32-pp.Bits())})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].lo < list[j].lo })
	var total uint64
	curLo, curHi, first := uint64(0), uint64(0), true
	for _, x := range list {
		if first {
			curLo, curHi, first = x.lo, x.hi, false
			continue
		}
		if x.lo <= curHi {
			if x.hi > curHi {
				curHi = x.hi
			}
			continue
		}
		total += curHi - curLo
		curLo, curHi = x.lo, x.hi
	}
	if !first {
		total += curHi - curLo
	}
	return total
}

func TestAggregateEmpty(t *testing.T) {
	if got := AggregateForExclude(nil, 0.6); len(got) != 0 {
		t.Fatalf("nil input: got %d prefixes", len(got))
	}
}

func TestAggregateDenseBlockCollapse(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	used := map[int]bool{}
	for len(used) < 200 { // 200 случайных /24 из 256 в /16 → плотность ~78%
		used[rnd.Intn(256)] = true
	}
	var in []netip.Prefix
	for x := range used {
		in = append(in, mustPrefix(t, "10.30."+strconv.Itoa(x)+".0/24"))
	}
	in = append(in, mustPrefix(t, "10.30.5.0/24"), mustPrefix(t, "10.30.5.0/24")) // дубль

	out := AggregateForExclude(in, 0.6)
	if len(out) != 1 || out[0].String() != "10.30.0.0/16" {
		t.Fatalf("плотный блок должен свернуться в один /16, got %v", out)
	}
	for _, p := range in {
		if !covers(out[0], p) {
			t.Fatalf("покрытие сломано: %v не входит в %v", p, out[0])
		}
	}
}

func TestAggregateSparseBlockKept(t *testing.T) {
	in := []netip.Prefix{
		mustPrefix(t, "198.51.100.7/32"),
		mustPrefix(t, "198.51.100.200/32"),
		mustPrefix(t, "192.0.2.0/24"),
	}
	out := AggregateForExclude(in, 0.6)
	if len(out) != 3 {
		t.Fatalf("разреженные префиксы должны сохраниться, got %v", out)
	}
}

func TestAggregateBigPrefixesKept(t *testing.T) {
	in := []netip.Prefix{
		mustPrefix(t, "5.0.0.0/8"),
		mustPrefix(t, "10.0.0.0/8"),
	}
	out := AggregateForExclude(in, 0.6)
	if len(out) != 2 {
		t.Fatalf("/8 должны сохраниться как есть, got %v", out)
	}
	for _, p := range in {
		ok := false
		for _, o := range out {
			if covers(o, p) {
				ok = true
				break
			}
		}
		if !ok {
			t.Fatalf("покрытие сломано: %v", p)
		}
	}
}

// TestAggregateRealRU — агрегация на встроенном RU-списке: покрытие входа
// обязательно, а количество/«лишние» адреса печатаются для подбора плотности.
func TestAggregateRealRU(t *testing.T) {
	in := ParsePrefixes(ruCIDRsEmbedded)
	if len(in) == 0 {
		t.Fatal("встроенный RU-список пуст")
	}
	inUnion := unionSize(in)
	t.Logf("исходно: %d префиксов, %d адресов", len(in), inUnion)
	for _, d := range []float64{0.5, 0.6, 0.7, 0.8} {
		out := AggregateForExclude(in, d)
		missing := 0
		for _, p := range in {
			found := false
			for _, o := range out {
				if covers(o, p) {
					found = true
					break
				}
			}
			if !found {
				missing++
			}
		}
		if missing != 0 {
			t.Fatalf("density %.1f: %d исходных префиксов не покрыты", d, missing)
		}
		extra := unionSize(out) - inUnion
		t.Logf("density %.1f: %d префиксов, лишних адресов: %d (%.1f%% от списка)",
			d, len(out), extra, 100*float64(extra)/float64(inUnion))
	}
}