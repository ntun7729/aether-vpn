package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

type qrVersionSpec struct {
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
}

// ISO/IEC 18004 EC Level L block parameters for Versions 1..40 (up to 2,953 bytes in Byte mode).
var qrSpecsL = [41]qrVersionSpec{
	{},
	{7, 1, 19, 0, 0},
	{10, 1, 34, 0, 0},
	{15, 1, 55, 0, 0},
	{20, 1, 80, 0, 0},
	{26, 1, 108, 0, 0},
	{18, 2, 68, 0, 0},
	{20, 2, 78, 0, 0},
	{24, 2, 97, 0, 0},
	{30, 2, 116, 0, 0},
	{18, 2, 68, 2, 69},
	{20, 4, 81, 0, 0},
	{24, 2, 92, 2, 93},
	{26, 4, 107, 0, 0},
	{30, 3, 115, 1, 116},
	{22, 5, 87, 1, 88},
	{24, 5, 98, 1, 99},
	{28, 1, 107, 5, 108},
	{30, 5, 120, 1, 121},
	{28, 3, 113, 4, 114},
	{28, 3, 107, 5, 108},
	{28, 4, 116, 4, 117},
	{28, 2, 111, 7, 112},
	{30, 4, 121, 5, 122},
	{30, 6, 117, 4, 118},
	{26, 8, 106, 4, 107},
	{28, 10, 114, 2, 115},
	{30, 8, 122, 4, 123},
	{30, 3, 117, 10, 118},
	{30, 7, 116, 7, 117},
	{30, 5, 115, 10, 116},
	{30, 13, 115, 3, 116},
	{30, 17, 115, 0, 0},
	{30, 17, 115, 1, 116},
	{30, 13, 115, 6, 116},
	{30, 12, 121, 7, 122},
	{30, 6, 121, 14, 122},
	{30, 17, 122, 4, 123},
	{30, 4, 122, 18, 123},
	{30, 20, 117, 4, 118},
	{30, 19, 118, 6, 119},
}

// encodeQRCodeSVG renders text as an ISO/IEC 18004 QR Code (EC Level L, Byte mode) SVG string.
func encodeQRCodeSVG(text string) (string, error) {
	modules, size, err := buildQRCodeMatrix([]byte(text))
	if err != nil {
		return "", err
	}
	const quiet = 4
	total := size + quiet*2
	var sb strings.Builder
	sb.Grow(size * size * 4)
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, total, total)
	sb.WriteString(`<rect width="100%" height="100%" fill="#ffffff"/>`)
	sb.WriteString(`<path fill="#0b1222" d="`)
	for y := 0; y < size; y++ {
		row := y * size
		for x := 0; x < size; x++ {
			if modules[row+x] {
				fmt.Fprintf(&sb, "M%d,%dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String(), nil
}

// encodeQRCodeDataURI encodes text into a CSP-safe data:image/svg+xml;base64,... URI.
func encodeQRCodeDataURI(text string) (string, error) {
	svg, err := encodeQRCodeSVG(text)
	if err != nil {
		return "", err
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)), nil
}

func buildQRCodeMatrix(data []byte) ([]bool, int, error) {
	if len(data) == 0 {
		return nil, 0, errors.New("empty QR payload")
	}
	ver := 0
	for v := 1; v < len(qrSpecsL); v++ {
		sp := qrSpecsL[v]
		dataCap := sp.g1Blocks*sp.g1Data + sp.g2Blocks*sp.g2Data
		headerBits := 4 + 8 // Byte mode indicator (4) + char count (8 for v1..9, 16 for v10+)
		if v >= 10 {
			headerBits = 4 + 16
		}
		if headerBits+len(data)*8 <= dataCap*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, 0, fmt.Errorf("QR payload too large (%d bytes, max 2953)", len(data))
	}

	sp := qrSpecsL[ver]
	totalDataCW := sp.g1Blocks*sp.g1Data + sp.g2Blocks*sp.g2Data
	dataBits := encodeQRByteStream(data, ver, totalDataCW)
	codewords := interleaveQRBlocks(dataBits, sp)

	size := 17 + 4*ver
	baseModules := make([]bool, size*size)
	isFunc := make([]bool, size*size)
	drawQRFunctionPatterns(baseModules, isFunc, ver, size)
	placeQRCodewords(baseModules, isFunc, codewords, size)

	bestMask := 0
	bestPenalty := int(^uint(0) >> 1)
	var bestGrid []bool
	for mask := 0; mask < 8; mask++ {
		grid := make([]bool, len(baseModules))
		copy(grid, baseModules)
		applyQRMask(grid, isFunc, size, mask)
		drawQRFormatBits(grid, size, mask)
		p := evaluateQRPenalty(grid, size)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestGrid = grid
		}
	}
	_ = bestMask
	return bestGrid, size, nil
}

func encodeQRByteStream(data []byte, ver, totalDataCW int) []byte {
	var bits []byte
	appendBits := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}
	// Mode 0100 = Byte mode
	appendBits(0b0100, 4)
	if ver < 10 {
		appendBits(len(data), 8)
	} else {
		appendBits(len(data), 16)
	}
	for _, b := range data {
		appendBits(int(b), 8)
	}
	maxBits := totalDataCW * 8
	term := maxBits - len(bits)
	if term > 4 {
		term = 4
	}
	appendBits(0, term)
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	out := make([]byte, totalDataCW)
	cwIdx := 0
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		out[cwIdx] = b
		cwIdx++
	}
	padBytes := [2]byte{0xEC, 0x11}
	for p := 0; cwIdx < totalDataCW; p++ {
		out[cwIdx] = padBytes[p&1]
		cwIdx++
	}
	return out
}

func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		hi := z & 0x80
		z <<= 1
		if hi != 0 {
			z ^= 0x1D // x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
		}
		if (y>>i)&1 != 0 {
			z ^= x
		}
	}
	return z
}

func rsGenerator(degree int) []byte {
	poly := make([]byte, degree)
	poly[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			poly[j] = gfMul(poly[j], root)
			if j+1 < degree {
				poly[j] ^= poly[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return poly
}

func rsComputeEC(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i := range gen {
			rem[i] ^= gfMul(gen[i], factor)
		}
	}
	return rem
}

func interleaveQRBlocks(data []byte, sp qrVersionSpec) []byte {
	numBlocks := sp.g1Blocks + sp.g2Blocks
	dataBlocks := make([][]byte, numBlocks)
	ecBlocks := make([][]byte, numBlocks)
	gen := rsGenerator(sp.ecPerBlock)

	off := 0
	for b := 0; b < numBlocks; b++ {
		dLen := sp.g1Data
		if b >= sp.g1Blocks {
			dLen = sp.g2Data
		}
		blk := data[off : off+dLen]
		off += dLen
		dataBlocks[b] = blk
		ecBlocks[b] = rsComputeEC(blk, gen)
	}

	maxDataLen := sp.g1Data
	if sp.g2Blocks > 0 && sp.g2Data > maxDataLen {
		maxDataLen = sp.g2Data
	}
	out := make([]byte, 0, len(data)+numBlocks*sp.ecPerBlock)
	for i := 0; i < maxDataLen; i++ {
		for b := 0; b < numBlocks; b++ {
			if i < len(dataBlocks[b]) {
				out = append(out, dataBlocks[b][i])
			}
		}
	}
	for i := 0; i < sp.ecPerBlock; i++ {
		for b := 0; b < numBlocks; b++ {
			out = append(out, ecBlocks[b][i])
		}
	}
	return out
}

func qrAlignCenters(ver, size int) []int {
	if ver == 1 {
		return nil
	}
	n := ver/7 + 2
	step := ((ver*4 + n*2 + 1) / (n*2 - 2)) * 2
	if ver == 32 {
		step = 26
	}
	centers := make([]int, n)
	centers[0] = 6
	pos := size - 7
	for i := n - 1; i >= 1; i-- {
		centers[i] = pos
		pos -= step
	}
	return centers
}

func drawQRFunctionPatterns(grid, isFunc []bool, ver, size int) {
	setFunc := func(x, y int, dark bool) {
		if x < 0 || y < 0 || x >= size || y >= size {
			return
		}
		grid[y*size+x] = dark
		isFunc[y*size+x] = true
	}

	// Timing patterns
	for i := 0; i < size; i++ {
		setFunc(6, i, i%2 == 0)
		setFunc(i, 6, i%2 == 0)
	}

	// Finder patterns + 1-module white separator
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				dist := dx
				if dist < 0 {
					dist = -dist
				}
				ad := dy
				if ad < 0 {
					ad = -ad
				}
				if ad > dist {
					dist = ad
				}
				setFunc(cx+dx, cy+dy, dist != 2 && dist != 4)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(size-4, 3)
	drawFinder(3, size-4)

	// Alignment patterns
	centers := qrAlignCenters(ver, size)
	for i, cy := range centers {
		for j, cx := range centers {
			if (i == 0 && j == 0) || (i == 0 && j == len(centers)-1) || (i == len(centers)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := dx
					if dist < 0 {
						dist = -dist
					}
					ad := dy
					if ad < 0 {
						ad = -ad
					}
					if ad > dist {
						dist = ad
					}
					setFunc(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Reserve format info + dark module
	drawQRFormatBits(grid, size, 0)
	for i := 0; i <= 8; i++ {
		if i != 6 {
			isFunc[8*size+i] = true
			isFunc[i*size+8] = true
		}
	}
	for i := 0; i < 8; i++ {
		isFunc[8*size+(size-1-i)] = true
		isFunc[(size-1-i)*size+8] = true
	}
	setFunc(8, size-8, true)

	// Version info for Version >= 7 (BCH(18,6) with generator 0x1F25)
	if ver >= 7 {
		rem := ver
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := (ver << 12) | rem
		for i := 0; i < 18; i++ {
			dark := ((bits >> i) & 1) != 0
			a := size - 11 + i%3
			b := i / 3
			setFunc(a, b, dark)
			setFunc(b, a, dark)
		}
	}
}

func drawQRFormatBits(grid []bool, size, mask int) {
	// EC Level L = 01 (format indicator = 1), combined with 3-bit mask.
	data := (0b01 << 3) | (mask & 7)
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	bit := func(i int) bool { return ((bits >> i) & 1) != 0 }
	for i := 0; i <= 5; i++ {
		grid[i*size+8] = bit(i)
	}
	grid[7*size+8] = bit(6)
	grid[8*size+8] = bit(7)
	grid[8*size+7] = bit(8)
	for i := 9; i < 15; i++ {
		grid[8*size+(14-i)] = bit(i)
	}
	for i := 0; i < 8; i++ {
		grid[8*size+(size-1-i)] = bit(i)
	}
	for i := 8; i < 15; i++ {
		grid[(size-15+i)*size+8] = bit(i)
	}
	grid[(size-8)*size+8] = true
}

func placeQRCodewords(grid, isFunc []bool, codewords []byte, size int) {
	bitIdx := 0
	totalBits := len(codewords) * 8
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := ((right + 1) & 2) == 0
		for vert := 0; vert < size; vert++ {
			y := vert
			if upward {
				y = size - 1 - vert
			}
			for j := 0; j < 2; j++ {
				x := right - j
				if !isFunc[y*size+x] && bitIdx < totalBits {
					grid[y*size+x] = ((codewords[bitIdx>>3] >> (7 - (bitIdx & 7))) & 1) != 0
					bitIdx++
				}
			}
		}
	}
}

func applyQRMask(grid, isFunc []bool, size, mask int) {
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if isFunc[y*size+x] {
				continue
			}
			var inv bool
			switch mask {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (y/2+x/3)%2 == 0
			case 5:
				inv = (x*y)%2+(x*y)%3 == 0
			case 6:
				inv = ((x*y)%2+(x*y)%3)%2 == 0
			case 7:
				inv = ((x+y)%2+(x*y)%3)%2 == 0
			}
			if inv {
				grid[y*size+x] = !grid[y*size+x]
			}
		}
	}
}

func evaluateQRPenalty(grid []bool, size int) int {
	penalty := 0
	// Rule 1: runs of 5+ same color in rows and columns
	for y := 0; y < size; y++ {
		runCol := grid[y*size]
		runLen := 1
		for x := 1; x < size; x++ {
			if grid[y*size+x] == runCol {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runCol = grid[y*size+x]
				runLen = 1
			}
		}
	}
	for x := 0; x < size; x++ {
		runCol := grid[x]
		runLen := 1
		for y := 1; y < size; y++ {
			if grid[y*size+x] == runCol {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runCol = grid[y*size+x]
				runLen = 1
			}
		}
	}
	// Rule 2: 2x2 blocks of same color
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := grid[y*size+x]
			if c == grid[y*size+x+1] && c == grid[(y+1)*size+x] && c == grid[(y+1)*size+x+1] {
				penalty += 3
			}
		}
	}
	// Rule 3: finder-like 1:1:3:1:1 patterns (1011101 with 4 light modules on either side)
	checkFinderRun := func(get func(int) bool) int {
		pts := 0
		for i := 0; i <= size-11; i++ {
			p1 := !get(i) && !get(i+1) && !get(i+2) && !get(i+3) &&
				get(i+4) && !get(i+5) && get(i+6) && get(i+7) && get(i+8) && !get(i+9) && get(i+10)
			p2 := get(i) && !get(i+1) && get(i+2) && get(i+3) && get(i+4) && !get(i+5) && get(i+6) &&
				!get(i+7) && !get(i+8) && !get(i+9) && !get(i+10)
			if p1 || p2 {
				pts += 40
			}
		}
		return pts
	}
	for y := 0; y < size; y++ {
		row := y * size
		penalty += checkFinderRun(func(x int) bool { return grid[row+x] })
	}
	for x := 0; x < size; x++ {
		col := x
		penalty += checkFinderRun(func(y int) bool { return grid[y*size+col] })
	}
	// Rule 4: balance of dark vs light modules
	dark := 0
	for _, m := range grid {
		if m {
			dark++
		}
	}
	total := size * size
	k := (dark*20 - total*10)
	if k < 0 {
		k = -k
	}
	penalty += (k / total) * 10
	return penalty
}
