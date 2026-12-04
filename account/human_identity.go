package account

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

var humanFirstNames = []string{
	"daniel", "hannah", "marcus", "claire", "lucas", "maya", "noah", "elena",
	"ethan", "sophia", "oliver", "nina", "david", "laura", "ryan", "rachel",
	"alex", "megan", "kevin", "sarah", "jordan", "chloe", "sam", "grace",
	"tyler", "emily", "benjamin", "julia", "nathan", "audrey", "owen", "tessa",
}

var humanLastNames = []string{
	"brooks", "chen", "reed", "foster", "bennett", "patel", "kim", "rossi",
	"morgan", "taylor", "parker", "hayes", "murphy", "collins", "stewart", "price",
	"cooper", "ward", "bell", "turner", "phillips", "campbell", "evans", "carter",
	"mitchell", "roberts", "phillips", "kelly", "sanders", "morris", "cook", "bailey",
}

func cryptoRandInt(n int) int {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

// GenerateHumanEmailLocal creates an ordinary, everyday consumer email local-part
// (e.g. "daniel.brooks412", "hannah_chen83", "mreed207") instead of a random
// alphanumeric gibberish token that flags anti-bot signup filters.
func GenerateHumanEmailLocal() string {
	first := humanFirstNames[cryptoRandInt(len(humanFirstNames))]
	last := humanLastNames[cryptoRandInt(len(humanLastNames))]
	num := 11 + cryptoRandInt(978) // 11..988
	switch cryptoRandInt(3) {
	case 0:
		return fmt.Sprintf("%s.%s%d", first, last, num)
	case 1:
		return fmt.Sprintf("%s_%s%d", first, last, num)
	default:
		return fmt.Sprintf("%s%s%d", first[:1], last, num)
	}
}
