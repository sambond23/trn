package netfilter

// Агрегация местных подсетей для исключения из VPN-маршрутов (Android).
//
// На устройстве VpnService.Builder накапливает все маршруты в один список с
// линейным поиском дубликатов (O(n²) на весь список), а establish() передаёт
// список одной binder-транзакцией — тысячи префиксов собираются секунды
// (замер на Redmi/Android 13: 8711 подсетей ≈ 6.5 с excludeRoute + ≈ 7 с
// establish). Чтобы ускорить подключение, список агрегируется: плотный /16-
// блок (доля адресов списка внутри блока ≥ minDensity) заменяется одним /16,
// разреженные блоки остаются как есть.
//
// Результат — НАДСЕЧЕСТВО входа: все исходные адреса покрыты выходными
// префиксами. «Лишние» адреса внутри свёрнутых блоков (не из списка, но внутри
// подсети страны) тоже пойдут напрямую — для задачи «местные сайты» это
// приемлемо: пространство внутриCountry-блоков и есть подсети страны.

import (
	"net/netip"
	"sort"
)

// DefaultExcludeDensity — минимальная плотность списка внутри /16-блока,
// чтобы блок заменялся одним /16 в исключающем списке.
const DefaultExcludeDensity = 0.6

func addrU32(a netip.Addr) uint32 {
	b := a.AsSlice()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// AggregateForExclude агрегирует список IPv4-префиксов для исключения из
// VPN-маршрутов: плотные /16-блоки сворачиваются в один /16 (плотность списка
// внутри блока ≥ minDensity), остальные сохраняются как есть; префиксы крупнее
// /16 (Bits < 16) сохраняются как есть (редкие, покрывают много блоков).
// Результат — надсетство входа: каждый адрес входа покрыт выходом.
func AggregateForExclude(in []netip.Prefix, minDensity float64) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	if minDensity < 0 {
		minDensity = 0
	}
	if minDensity > 1 {
		minDensity = 1
	}

	type block struct {
		intervals [][2]uint64 // отсортированные непересекающиеся интервалы внутри /16
		kept      []netip.Prefix
	}
	blocks := make(map[uint32]*block, len(in)/64+1)
	order := make([]uint32, 0, len(in)/64+1)
	var big []netip.Prefix // Bits < 16 — вне блочной схемы
	seenBig := make(map[string]bool)
	for _, p := range in {
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		pp := p.Masked()
		if pp.Bits() < 16 {
			s := pp.String()
			if !seenBig[s] {
				seenBig[s] = true
				big = append(big, pp)
			}
			continue
		}
		lo := uint64(addrU32(pp.Addr()))
		hi := lo + uint64(1)<<uint(32-pp.Bits()) // Bits ≥ 16: целиком внутри своего /16
		key := uint32(lo >> 16)
		b := blocks[key]
		if b == nil {
			b = &block{}
			blocks[key] = b
			order = append(order, key)
		}
		b.intervals = append(b.intervals, [2]uint64{lo, hi})
		b.kept = append(b.kept, pp)
	}

	out := make([]netip.Prefix, 0, len(order)+len(big))
	for _, key := range order {
		b := blocks[key]
		// Объединение интервалов внутри блока → плотность.
		sort.Slice(b.intervals, func(i, j int) bool { return b.intervals[i][0] < b.intervals[j][0] })
		merged := make([][2]uint64, 0, len(b.intervals))
		for _, iv := range b.intervals {
			if n := len(merged); n > 0 && iv[0] <= merged[n-1][1] {
				if iv[1] > merged[n-1][1] {
					merged[n-1][1] = iv[1]
				}
				continue
			}
			merged = append(merged, iv)
		}
		var union uint64
		for _, iv := range merged {
			union += iv[1] - iv[0]
		}
		if float64(union)/65536.0 >= minDensity {
			base := netip.AddrFrom4([4]byte{byte(key >> 8), byte(key), 0, 0})
			out = append(out, netip.PrefixFrom(base, 16))
			continue
		}
		// Разреженный блок: сохраняем префиксы (дедупликация одинаковых).
		seen := make(map[string]bool, len(b.kept))
		for _, p := range b.kept {
			s := p.String()
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, p)
		}
	}
	out = append(out, big...)

	sort.Slice(out, func(i, j int) bool {
		li, lj := addrU32(out[i].Addr()), addrU32(out[j].Addr())
		if li != lj {
			return li < lj
		}
		return out[i].Bits() > out[j].Bits()
	})
	return out
}