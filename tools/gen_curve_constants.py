"""Writes crates/curves/src/constants.rs from the text of RFC 9380, or
crates/curves/src/setup.rs from the result of the KZG ceremony.

    python3 tools/gen_curve_constants.py rfc9380.txt > constants.rs
    python3 tools/gen_curve_constants.py trusted_setup_4096.json > setup.rs
    rustfmt --edition 2024 constants.rs setup.rs

The text is at https://www.rfc-editor.org/rfc/rfc9380.txt. Nothing is written
unless the constants pass these checks: both isogenies map random points onto
BLS12-381, the cofactor of G2 is the one that follows from the curve's
parameter, and the exponents of both pairings' last steps are what
crates/curves takes them to be.

The other file is presets/mainnet/trusted_setups/trusted_setup_4096.json of
https://github.com/ethereum/consensus-specs. All points that are taken from it
have to be on their curves. That they are powers of one number is what a test in
crates/curves/src/kzg.rs checks, as that needs pairings.
"""

import json
import random
import re
import sys

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
# The prime of BN254, from EIP-196.
BN254_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
X = -0xD201000000010000

BN_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
BN_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617

# The curve that is 11-isogenous to G1.
G1_A = 0x144698A3B8E9433D693A02C96D4982B0EA985383EE66A8D8E8981AEFD881AC98936F8DA0E0F97F5CF428082D584C1D
G1_B = 0x12E2908D11688030018B12E8753EEE3B2016C1F0F24F4070A0B9C14FCEF35EF55A23215A316CEAA5D1CC48E98E172BE0
# The curve that is 3-isogenous to G2.
G2_A = (0, 240)
G2_B = (1012, 1012)

# `[s]G2` of the KZG ceremony, compressed, as in the consensus specifications'
# trusted_setup_4096.json.
KZG_S_G2 = bytes.fromhex(
    "b5bfd7dd8cdeb128843bc287230af38926187075cbfbefa81009a2ce615ac53d"
    "2914e5870cb452d2afaaab24f3499f72185cbfee53492714734429b7b38608e2"
    "3926c911cceceac9a36851477ba4c60b087041de621000edc98edada20c1def2"
)


def read_text(path):
    """The RFC without its page breaks."""
    with open(path) as file:
        text = file.read()
    return re.sub(r"\n\nFaz-Hernandez.*?\n\f?\n?RFC 9380.*?\n\n", "\n", text)


def section(text, start, end):
    # The last match, since the table of contents has the first one.
    begin = text.rindex(start)
    return text[begin : text.index(end, begin)]


def read_map(text, sizes, read):
    """The four polynomials of an isogeny, from the lowest coefficient on."""
    pattern = r"\*\s+k_\((\d),(\d+)\)\s*=\s*(.*?)(?=\n\s*\n|\n\s+\*|\Z)"
    found = {}
    for match in re.finditer(pattern, text, re.S):
        digits = re.sub(r"\s+", "", match.group(3))
        found[int(match.group(1)), int(match.group(2))] = read(digits)
    assert len(found) == sum(sizes)
    return [[found[i + 1, j] for j in range(size)] for i, size in enumerate(sizes)]


def read_fp2(digits):
    match = re.fullmatch(r"(0x[0-9a-f]+)?\+?(?:(0x[0-9a-f]+)\*I)?", digits)
    return tuple(int(part, 16) if part else 0 for part in match.groups())


# Arithmetic in Fp2, whose elements are pairs. Fp is the part with a zero.


def add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def inverse(a):
    norm = pow(a[0] * a[0] + a[1] * a[1], -1, P)
    return (a[0] * norm % P, -a[1] * norm % P)


def power(a, exponent):
    result = (1, 0)
    while exponent:
        if exponent & 1:
            result = mul(result, a)
        a = mul(a, a)
        exponent >>= 1
    return result


def root(a):
    """A square root, by algorithm 9 of eprint 2012/685, or nothing."""
    start = power(a, (P - 3) // 4)
    alpha = mul(mul(start, start), a)
    base = mul(start, a)
    if alpha == (P - 1, 0):
        result = mul((0, 1), base)
    else:
        result = mul(power(add((1, 0), alpha), (P - 1) // 2), base)
    return result if mul(result, result) == a else None


def curve(x, a, b):
    """The square of y at x."""
    return add(add(mul(mul(x, x), x), mul(a, x)), b)


def evaluate(coefficients, x, is_monic):
    result = (1, 0) if is_monic else (0, 0)
    for coefficient in reversed(coefficients):
        result = add(mul(result, x), coefficient)
    return result


def check_map(polynomials, a, b, target_b, in_fp2):
    """Checks that random points land on y² = x³ + target_b."""
    for _ in range(20):
        y = None
        while y is None:
            x = (random.randrange(P), random.randrange(P) if in_fp2 else 0)
            y = root(curve(x, a, b))
        x_top, x_bottom, y_top, y_bottom = (
            evaluate(polynomial, x, i % 2 == 1)
            for i, polynomial in enumerate(polynomials)
        )
        new_x = mul(x_top, inverse(x_bottom))
        new_y = mul(y, mul(y_top, inverse(y_bottom)))
        assert mul(new_y, new_y) == curve(new_x, (0, 0), target_b)


def check_exponents(g2_cofactor):
    cofactor = X**8 - 4 * X**7 + 5 * X**6 - 4 * X**4 + 6 * X**3 - 4 * X**2 - 4 * X + 13
    assert cofactor % 9 == 0
    assert g2_cofactor == cofactor // 9 * (3 * X * X - 3)
    hard = (P**4 - P**2 + 1) // R
    assert 3 * hard == (X - 1) ** 2 * (X + P) * (X * X + P * P - 1) + 3
    assert (BN_P**4 - BN_P**2 + 1) % BN_R == 0


def decompress(point):
    """A point of G2 in the format of the consensus layer."""
    x = (int.from_bytes(point[48:], "big"), int.from_bytes(point[:48], "big") % 2**381)
    y = root(curve(x, (0, 0), (4, 4)))
    is_large = (y[1] or y[0]) > (P - 1) // 2
    if is_large != bool(point[0] & 0x20):
        y = (-y[0] % P, -y[1] % P)
    return x, y


def limbs(value, count=6):
    words = ((value >> (64 * i)) & (2**64 - 1) for i in range(count))
    return "[" + ", ".join(f"{word:#018x}" for word in words) + "]"


def pair(value):
    return f"[{limbs(value[0])}, {limbs(value[1])}]"


def gamma(xi, p, count):
    """The powers of (xi + u)^((p - 1) / 6), in Montgomery form."""

    def times(a, b):
        return ((a[0] * b[0] - a[1] * b[1]) % p, (a[0] * b[1] + a[1] * b[0]) % p)

    base, left, power = (1, 0), (p - 1) // 6, (xi, 1)
    while left:
        if left & 1:
            base = times(base, power)
        power = times(power, power)
        left >>= 1
    items, value = [], (1, 0)
    for _ in range(6):
        parts = (limbs((part << (64 * count)) % p, count) for part in value)
        items.append(f"[{', '.join(parts)}]")
        value = times(value, base)
    return f"[{', '.join(items)}]"


def write(name, kind, values, doc=None, is_for_tests=False):
    print()
    if doc:
        print(f"/// {doc}")
    if is_for_tests:
        print("#[cfg(test)]")
    print(f"pub const {name}: {kind} = {values};")


def write_setup(path):
    """What the checks of cells need of the ceremony's result."""
    with open(path) as file:
        setup = json.load(file)
    g1 = [bytes.fromhex(point[2:]) for point in setup["g1_monomial"][:64]]
    g2 = [bytes.fromhex(point[2:]) for point in setup["g2_monomial"]]
    assert g2[1] == KZG_S_G2
    for point in g1:
        x = int.from_bytes(point, "big") % 2**381
        assert len(point) == 48 and point[0] >> 6 == 2 and x < P
        assert pow(x**3 + 4, (P - 1) // 2, P) == 1
    x, y = decompress(g2[64])
    assert mul(y, y) == curve(x, (0, 0), (4, 4))

    print("// What the KZG ceremony has made, as far as the checks of cells need it.")
    print("//")
    print("// Generated from trusted_setup_4096.json of the consensus specs by")
    print("// tools/gen_curve_constants.py.")
    rows = ", ".join(f"[{', '.join(f'{byte:#04x}' for byte in point)}]" for point in g1)
    doc = "The generator of G1 times the powers 0 to 63 of s, compressed."
    write("POWERS_G1", "[[u8; 48]; 64]", f"[{rows}]", doc)
    doc = "`[s^64]G2`, as affine x and y, in limbs like those of `KZG_S_G2`."
    write("S64_G2", "[[[u64; 6]; 2]; 2]", f"[{pair(x)}, {pair(y)}]", doc)


def main():
    if sys.argv[1].endswith(".json"):
        write_setup(sys.argv[1])
        return
    text = read_text(sys.argv[1])
    eleven = section(text, "E.2.  11-Isogeny Map for BLS12-381 G1", "E.3.  3-Isogeny Map")
    three = section(text, "E.3.  3-Isogeny Map for BLS12-381 G2", "Appendix F")
    g1 = read_map(eleven, (12, 10, 16, 15), read_fp2)
    g2 = read_map(three, (4, 2, 4, 3), read_fp2)
    digits = re.sub(r"\s+", "", text)
    assert f"{G1_A:x}" in digits and f"{G1_B:x}" in digits
    suite = text[text.rindex("8.8.2.  BLS12-381 G2") :]
    cofactor = re.search(r"h_eff: (0x[0-9a-f\s]+?)\n\n", suite).group(1)
    cofactor = int(re.sub(r"\s+", "", cofactor), 16)

    check_map(g1, (G1_A, 0), (G1_B, 0), (4, 0), False)
    check_map(g2, G2_A, G2_B, (4, 4), True)
    check_exponents(cofactor)

    print("// Constants of RFC 9380, sections 8.8 and E.2 to E.3, and of the KZG ceremony.")
    print("//")
    print("// Little-endian 64-bit limbs, not in Montgomery form. Generated from the text")
    print("// of the RFC by tools/gen_curve_constants.py, which also checks that both")
    print("// isogenies map points of their source curve onto BLS12-381.")
    names = ("X_NUM", "X_DEN", "Y_NUM", "Y_DEN")
    for name, values in zip(names, g1):
        items = ", ".join(limbs(value[0]) for value in values)
        write(f"G1_{name}", f"[[u64; 6]; {len(values)}]", f"[{items}]")
    for name, values in zip(names, g2):
        items = ", ".join(pair(value) for value in values)
        write(f"G2_{name}", f"[[[u64; 6]; 2]; {len(values)}]", f"[{items}]")
    doc = "`A` and `B` of the curve that is 11-isogenous to G1."
    write("G1_SSWU_A", "[u64; 6]", limbs(G1_A), doc)
    write("G1_SSWU_B", "[u64; 6]", limbs(G1_B))
    doc = "The effective cofactor of G2."
    write("G2_H_EFF", "[u64; 10]", limbs(cofactor, 10), doc, True)
    x, y = decompress(KZG_S_G2)
    doc = "`[s]G2` of the KZG ceremony, as affine x and y."
    write("KZG_S_G2", "[[[u64; 6]; 2]; 2]", f"[{pair(x)}, {pair(y)}]", doc)
    doc = "The powers of (1 + u)^((p - 1) / 6) for BLS12-381, from the zeroth, in Montgomery\n/// form."
    write("BLS12381_GAMMA", "[[[u64; 6]; 2]; 6]", gamma(1, P, 6), doc)
    doc = "The powers of (9 + u)^((p - 1) / 6) for BN254, from the zeroth, in Montgomery form."
    write("BN254_GAMMA", "[[[u64; 4]; 2]; 6]", gamma(9, BN254_P, 4), doc)


if __name__ == "__main__":
    main()
