package core

import (
	"strconv"
	"strings"
)

// DecimalParts 是正有限浮点数的最短往返十进制分解：value = (Digits[0] . Digits[1..]) * 10^Exponent。
type DecimalParts struct {
	Digits   string
	Exponent int
}

// DecomposeDouble 将正有限浮点数分解为最短往返十进制表示。
func DecomposeDouble(v float64) DecimalParts {
	s := strconv.FormatFloat(v, 'e', -1, 64)
	mant, expStr, _ := strings.Cut(s, "e")
	exp, _ := strconv.Atoi(expStr)
	digits := strings.ReplaceAll(mant, ".", "")
	return DecimalParts{
		Digits:   digits,
		Exponent: exp,
	}
}
