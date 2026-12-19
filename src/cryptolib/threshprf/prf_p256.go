package threshprf

import (
	ecc "crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
)

func bigIntTo32Bytes(in *big.Int) []byte {
	var out [32]byte
	if in == nil {
		return out[:]
	}
	b := in.Bytes()
	if len(b) > 32 {
		b = b[len(b)-32:]
	}
	copy(out[32-len(b):], b)
	return out[:]
}

func bytesToBigInt(b []byte) *big.Int {
	return new(big.Int).SetBytes(b)
}

// GenKeyShares generates threshold PRF keys for n participants with threshold k.
// Participant i (0 <= i < n) receives f(i+1) mod N so that no participant holds the master secret f(0).
func GenKeyShares(n int64, k int64) (vks [][2][]byte, sks [][]byte) {
	p256 := ecc.P256()
	order := p256.Params().N

	coeffs := make([]*big.Int, int(k))
	for i := 0; i < int(k); i++ {
		for {
			c, err := rand.Int(rand.Reader, order)
			if err == nil && c.Sign() > 0 {
				coeffs[i] = c
				break
			}
		}
	}

	vks = make([][2][]byte, int(n))
	sks = make([][]byte, int(n))
	ibig := new(big.Int)
	jbig := new(big.Int)
	term := new(big.Int)

	for i := 0; i < int(n); i++ {
		xCoord := uint64(i + 1)
		skbig := new(big.Int).Set(coeffs[0])
		for j := 1; j < int(k); j++ {
			ibig.SetUint64(xCoord)
			jbig.SetUint64(uint64(j))
			ibig.Exp(ibig, jbig, order)
			term.Mul(coeffs[j], ibig)
			term.Mod(term, order)
			skbig.Add(skbig, term)
			skbig.Mod(skbig, order)
		}
		skBytes := bigIntTo32Bytes(skbig)
		vkX, vkY := p256.ScalarBaseMult(skBytes)
		sks[i] = skBytes
		vks[i] = [2][]byte{bigIntTo32Bytes(vkX), bigIntTo32Bytes(vkY)}
	}
	return vks, sks
}

// ComputeLagrangeAt computes Lagrange interpolation coefficients at targetX
// given k distinct 0-based replica IDs (whose Shamir evaluation points are idarr[i]+1).
func ComputeLagrangeAt(idarr []int64, k int64, targetX int64) [][]byte {
	if int(k) <= 0 || len(idarr) < int(k) {
		return nil
	}
	p256 := ecc.P256()
	order := p256.Params().N

	target := big.NewInt(targetX)
	subTop := new(big.Int)
	subBott := new(big.Int)
	lambdas := make([][]byte, int(k))

	for i := 0; i < int(k); i++ {
		top := big.NewInt(1)
		bottom := big.NewInt(1)
		xi := big.NewInt(idarr[i] + 1)

		for j := 0; j < int(k); j++ {
			if i != j {
				xj := big.NewInt(idarr[j] + 1)

				subTop.Sub(target, xj)
				top.Mul(top, subTop)
				top.Mod(top, order)

				subBott.Sub(xi, xj)
				bottom.Mul(bottom, subBott)
				bottom.Mod(bottom, order)
			}
		}
		if bottom.Sign() == 0 || bottom.ModInverse(bottom, order) == nil {
			return nil
		}
		top.Mul(top, bottom)
		top.Mod(top, order)
		lambdas[i] = bigIntTo32Bytes(top)
	}
	return lambdas
}

// HashToPoint deterministically maps C onto a P-256 curve point without revealing
// its discrete logarithm with respect to the base generator G.
func HashToPoint(C []byte) (*big.Int, *big.Int) {
	if len(C) == 0 {
		return big.NewInt(0), big.NewInt(0)
	}

	p256 := ecc.P256()
	params := p256.Params()
	P := params.P
	B := params.B

	var ctrBuf [4]byte
	x := new(big.Int)
	x3 := new(big.Int)
	threeX := new(big.Int)
	rhs := new(big.Int)

	for ctr := uint32(0); ; ctr++ {
		binary.BigEndian.PutUint32(ctrBuf[:], ctr)

		hx := sha256.New()
		hx.Write([]byte("FIN-THRESHPRF-P256-H2C-X:"))
		hx.Write(ctrBuf[:])
		hx.Write(C)
		x.SetBytes(hx.Sum(nil))
		if x.Cmp(P) >= 0 {
			continue
		}

		x3.Mul(x, x)
		x3.Mod(x3, P)
		x3.Mul(x3, x)
		x3.Mod(x3, P)

		threeX.Lsh(x, 1)
		threeX.Add(threeX, x)
		threeX.Mod(threeX, P)

		rhs.Sub(x3, threeX)
		rhs.Add(rhs, B)
		rhs.Mod(rhs, P)

		y := new(big.Int).ModSqrt(rhs, P)
		if y == nil {
			continue
		}

		hy := sha256.New()
		hy.Write([]byte("FIN-THRESHPRF-P256-H2C-Y:"))
		hy.Write(ctrBuf[:])
		hy.Write(C)
		ydig := hy.Sum(nil)
		if y.Sign() != 0 && y.Bit(0) != uint(ydig[0]&1) {
			y.Sub(P, y)
		}

		if (x.Sign() != 0 || y.Sign() != 0) && p256.IsOnCurve(x, y) {
			return x, y
		}
	}
}

// ComputeShare computes a 128-byte PRF share + DLEQ proof (shareX || shareY || c || z).
func ComputeShare(C []byte, sk, vkx, vky []byte) []byte {
	if len(C) == 0 || len(sk) != 32 || len(vkx) != 32 || len(vky) != 32 {
		return nil
	}

	p256 := ecc.P256()
	params := p256.Params()
	order := params.N

	gx, gy := HashToPoint(C)
	shareX, shareY := p256.ScalarMult(gx, gy, sk)
	sharePoint := make([]byte, 64)
	copy(sharePoint[0:32], bigIntTo32Bytes(shareX))
	copy(sharePoint[32:64], bigIntTo32Bytes(shareY))

	sbig, err := rand.Int(rand.Reader, order)
	if err != nil || sbig.Sign() == 0 {
		sbig = big.NewInt(1)
	}
	sBytes := bigIntTo32Bytes(sbig)
	hx, hy := p256.ScalarBaseMult(sBytes)
	hxCap, hyCap := p256.ScalarMult(gx, gy, sBytes)

	h := sha256.New()
	h.Write(bigIntTo32Bytes(params.Gx))
	h.Write(bigIntTo32Bytes(params.Gy))
	h.Write(vkx)
	h.Write(vky)
	h.Write(bigIntTo32Bytes(hx))
	h.Write(bigIntTo32Bytes(hy))
	h.Write(bigIntTo32Bytes(gx))
	h.Write(bigIntTo32Bytes(gy))
	h.Write(sharePoint)
	h.Write(bigIntTo32Bytes(hxCap))
	h.Write(bigIntTo32Bytes(hyCap))
	cBytes := h.Sum(nil)

	skBig := bytesToBigInt(sk)
	cBig := bytesToBigInt(cBytes)
	cBig.Mul(cBig, skBig)
	cBig.Add(cBig, sbig)
	cBig.Mod(cBig, order)
	zBytes := bigIntTo32Bytes(cBig)

	out := make([]byte, 128)
	copy(out[0:64], sharePoint)
	copy(out[64:96], cBytes)
	copy(out[96:128], zBytes)
	return out
}

// VerifyShare verifies a 128-byte PRF share and its DLEQ proof against (vkx, vky).
func VerifyShare(C, vkx, vky, share []byte) bool {
	if len(C) == 0 || len(vkx) != 32 || len(vky) != 32 || len(share) != 128 {
		return false
	}

	p256 := ecc.P256()
	params := p256.Params()

	vkX := bytesToBigInt(vkx)
	vkY := bytesToBigInt(vky)
	shareX := bytesToBigInt(share[0:32])
	shareY := bytesToBigInt(share[32:64])
	if !p256.IsOnCurve(vkX, vkY) || !p256.IsOnCurve(shareX, shareY) {
		return false
	}

	cb := share[64:96]
	zb := share[96:128]

	tpx, tpy := p256.ScalarBaseMult(zb)
	tmx, tmy := p256.ScalarMult(vkX, vkY, cb)
	if tmy.Sign() != 0 {
		tmy = new(big.Int).Sub(params.P, tmy)
	}
	hx, hy := p256.Add(tpx, tpy, tmx, tmy)

	gx, gy := HashToPoint(C)
	tpx, tpy = p256.ScalarMult(gx, gy, zb)
	tmx, tmy = p256.ScalarMult(shareX, shareY, cb)
	if tmy.Sign() != 0 {
		tmy = new(big.Int).Sub(params.P, tmy)
	}
	hxCap, hyCap := p256.Add(tpx, tpy, tmx, tmy)

	h := sha256.New()
	h.Write(bigIntTo32Bytes(params.Gx))
	h.Write(bigIntTo32Bytes(params.Gy))
	h.Write(vkx)
	h.Write(vky)
	h.Write(bigIntTo32Bytes(hx))
	h.Write(bigIntTo32Bytes(hy))
	h.Write(bigIntTo32Bytes(gx))
	h.Write(bigIntTo32Bytes(gy))
	h.Write(share[0:64])
	h.Write(bigIntTo32Bytes(hxCap))
	h.Write(bigIntTo32Bytes(hyCap))
	expectedC := h.Sum(nil)

	for i := 0; i < 32; i++ {
		if cb[i] != expectedC[i] {
			return false
		}
	}
	return true
}

// CombineShares interpolates k verified shares at x = 0 and hashes the resulting curve point.
func CombineShares(idarr []int64, k int64, shares [][]byte) []byte {
	if int(k) <= 0 || len(idarr) < int(k) || len(shares) < int(k) {
		return nil
	}
	lambdas := ComputeLagrangeAt(idarr, k, 0)
	if lambdas == nil {
		return nil
	}

	p256 := ecc.P256()
	sumX := new(big.Int)
	sumY := new(big.Int)

	for i := 0; i < int(k); i++ {
		if len(shares[i]) < 64 {
			return nil
		}
		sx := bytesToBigInt(shares[i][0:32])
		sy := bytesToBigInt(shares[i][32:64])
		if !p256.IsOnCurve(sx, sy) {
			return nil
		}
		lx, ly := p256.ScalarMult(sx, sy, lambdas[i])
		if i == 0 {
			sumX.Set(lx)
			sumY.Set(ly)
		} else {
			sumX, sumY = p256.Add(lx, ly, sumX, sumY)
		}
	}

	h := sha256.New()
	h.Write(bigIntTo32Bytes(sumX))
	h.Write(bigIntTo32Bytes(sumY))
	return h.Sum(nil)
}
