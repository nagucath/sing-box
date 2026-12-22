package replay

const (
	wordCount = 128
	window    = (wordCount - 1) * 64
)

type Filter struct {
	highest uint64
	seen    [wordCount]uint64
}

func (f *Filter) ValidateCounter(counter, limit uint64) bool {
	if counter >= limit {
		return false
	}
	word := counter / 64
	if counter > f.highest {
		previous := f.highest / 64
		if word-previous >= wordCount {
			clear(f.seen[:])
		} else {
			for next := previous + 1; next <= word; next++ {
				f.seen[next%wordCount] = 0
			}
		}
		f.highest = counter
	} else if f.highest-counter > window {
		return false
	}
	bits := &f.seen[word%wordCount]
	mask := uint64(1) << (counter % 64)
	if *bits&mask != 0 {
		return false
	}
	*bits |= mask
	return true
}
