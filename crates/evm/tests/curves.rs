// The curves' precompiled contracts and the functions for keys, compared with the definitions
// of the curves in plain numbers. Here is no Montgomery form, no endomorphism and no table, and
// a product or a multiple is made one bit at a time, so this has little in common with the code
// that it checks.

use evm::{Fork, run_precompile};

/// A number, from its lowest limb. All are below 2^440.
type Num = [u64; 7];
/// `a + b i`, where i is a root of minus one. For a plain field, b is zero.
type Element = [Num; 2];
/// x and y, or nothing for the point at infinity.
type Point = Option<(Element, Element)>;

const ZERO: Num = [0; 7];
const ONE: Num = [1, 0, 0, 0, 0, 0, 0];

fn limbs(text: &str) -> Vec<u64> {
    let digits: Vec<char> = text.chars().collect();
    let part = |part: &[char]| u64::from_str_radix(&String::from_iter(part), 16).unwrap();
    digits.rchunks(16).map(part).collect()
}

fn num(text: &str) -> Num {
    let mut out = ZERO;
    for (limb, value) in out.iter_mut().zip(limbs(text)) {
        *limb = value;
    }
    out
}

fn from_bytes(bytes: &[u8]) -> Num {
    let mut out = ZERO;
    for (i, byte) in bytes.iter().rev().enumerate() {
        if *byte > 0 {
            out[i / 8] |= (*byte as u64) << (8 * (i % 8));
        }
    }
    out
}

fn to_bytes(a: &Num, size: usize) -> Vec<u8> {
    let byte = |i: usize| (a.get(i / 8).unwrap_or(&0) >> (8 * (i % 8))) as u8;
    (0..size).rev().map(byte).collect()
}

fn word(a: &Num) -> [u8; 32] {
    to_bytes(a, 32).try_into().unwrap()
}

fn is_less(a: &Num, b: &Num) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

fn plus(a: &Num, b: &Num) -> Num {
    let mut out = ZERO;
    let mut carry = 0;
    for i in 0..7 {
        let sum = a[i] as u128 + b[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    assert_eq!(carry, 0);
    out
}

/// `a - b`, which can't be below zero.
fn minus(a: &Num, b: &Num) -> Num {
    let mut out = ZERO;
    let mut borrow = 0;
    for i in 0..7 {
        let rest = a[i] as i128 - b[i] as i128 + borrow;
        out[i] = rest as u64;
        borrow = rest >> 64;
    }
    assert_eq!(borrow, 0);
    out
}

fn bit(a: &[u64], i: usize) -> bool {
    a[i / 64] >> (i % 64) & 1 == 1
}

/// A number divided by a small one, if nothing is left over.
fn divided(a: &[u64], by: u64) -> Option<Vec<u64>> {
    let mut out = a.to_vec();
    let mut rest = 0;
    for limb in out.iter_mut().rev() {
        let value = (rest as u128) << 64 | *limb as u128;
        *limb = (value / by as u128) as u64;
        rest = (value % by as u128) as u64;
    }
    (rest == 0).then_some(out)
}

/// The numbers modulo a prime, and with `is_pair` those with a root of minus one.
struct Field {
    p: Num,
    is_pair: bool,
}

impl Field {
    fn once(&self, a: Num) -> Num {
        if is_less(&a, &self.p) {
            a
        } else {
            minus(&a, &self.p)
        }
    }

    fn mul1(&self, a: &Num, b: &Num) -> Num {
        let mut out = ZERO;
        for i in (0..64 * 7).rev() {
            if out != ZERO {
                out = self.once(plus(&out, &out));
            }
            if bit(b, i) {
                out = self.once(plus(&out, a));
            }
        }
        out
    }

    fn reduced(&self, a: &Num) -> Num {
        self.mul1(&ONE, a)
    }

    fn sub1(&self, a: &Num, b: &Num) -> Num {
        self.once(minus(&plus(a, &self.p), b))
    }

    fn add(&self, a: &Element, b: &Element) -> Element {
        [0, 1].map(|i| self.once(plus(&a[i], &b[i])))
    }

    fn sub(&self, a: &Element, b: &Element) -> Element {
        [0, 1].map(|i| self.sub1(&a[i], &b[i]))
    }

    fn mul(&self, a: &Element, b: &Element) -> Element {
        if !self.is_pair {
            return [self.mul1(&a[0], &b[0]), ZERO];
        }
        let [low, high] = [0, 1].map(|i| self.mul1(&a[i], &b[i]));
        let [left, right] = [0, 1].map(|i| self.mul1(&a[i], &b[1 - i]));
        [self.sub1(&low, &high), self.once(plus(&left, &right))]
    }

    fn times(&self, a: &Element, count: u64) -> Element {
        (0..count).fold([ZERO; 2], |sum, _| self.add(&sum, a))
    }

    fn pow1(&self, a: &Num, exponent: &[u64]) -> Num {
        let mut out = ONE;
        for i in (0..64 * exponent.len()).rev() {
            if out != ONE {
                out = self.mul1(&out, &out);
            }
            if bit(exponent, i) {
                out = self.mul1(&out, a);
            }
        }
        out
    }

    fn invert(&self, a: &Element) -> Element {
        // By Fermat's little theorem. The norm of a + b i is a^2 + b^2.
        let squares = [0, 1].map(|i| self.mul1(&a[i], &a[i]));
        let norm = self.once(plus(&squares[0], &squares[1]));
        let inverse = self.pow1(&norm, &minus(&self.p, &[2, 0, 0, 0, 0, 0, 0]));
        self.mul(&[a[0], self.sub1(&ZERO, &a[1])], &[inverse, ZERO])
    }

    /// A root, for a prime that is 3 modulo 4.
    fn sqrt1(&self, a: &Num) -> Option<Num> {
        let root = self.pow1(a, &divided(&plus(&self.p, &ONE), 4).unwrap());
        (self.mul1(&root, &root) == *a).then_some(root)
    }

    fn sqrt(&self, a: &Element) -> Option<Element> {
        if !self.is_pair {
            return self.sqrt1(&a[0]).map(|root| [root, ZERO]);
        }
        // (x + y i)^2 = x^2 - y^2 + 2 x y i, and x^2 + y^2 is the root of the norm.
        let squares = [0, 1].map(|i| self.mul1(&a[i], &a[i]));
        let norm = self.sqrt1(&self.once(plus(&squares[0], &squares[1])))?;
        let half: Num = divided(&plus(&self.p, &ONE), 2)
            .unwrap()
            .try_into()
            .unwrap();
        for norm in [norm, self.sub1(&ZERO, &norm)] {
            let square = self.mul1(&self.once(plus(&a[0], &norm)), &half);
            let Some(x) = self.sqrt1(&square) else {
                continue;
            };
            let twice = [self.once(plus(&x, &x)), ZERO];
            let y = self.mul(&self.invert(&twice), &[a[1], ZERO])[0];
            if self.mul(&[x, y], &[x, y]) == *a {
                return Some([x, y]);
            }
        }
        None
    }
}

/// `y^2 = x^3 + a x + b`, and a point whose multiples are a group of a prime order.
struct Curve {
    field: Field,
    a: Element,
    b: Element,
    start: Point,
    order: Num,
}

impl Curve {
    fn neg(&self, p: &Point) -> Point {
        p.map(|(x, y)| (x, self.field.sub(&[ZERO; 2], &y)))
    }

    fn add(&self, p: &Point, q: &Point) -> Point {
        self.flat(&self.add_long(&self.long(p), &self.long(q)))
    }

    /// A point as (X, Y, Z), which stands for (X / Z^2, Y / Z^3), or for infinity if Z is zero.
    fn long(&self, p: &Point) -> [Element; 3] {
        let one = [ONE, ZERO];
        p.map_or([one, one, [ZERO; 2]], |(x, y)| [x, y, one])
    }

    fn flat(&self, p: &[Element; 3]) -> Point {
        let f = &self.field;
        if p[2] == [ZERO; 2] {
            return None;
        }
        let inverse = f.invert(&p[2]);
        let square = f.mul(&inverse, &inverse);
        let x = f.mul(&p[0], &square);
        Some((x, f.mul(&p[1], &f.mul(&square, &inverse))))
    }

    fn double(&self, [x, y, z]: &[Element; 3]) -> [Element; 3] {
        let f = &self.field;
        let (yy, zz) = (f.mul(y, y), f.mul(z, z));
        let s = f.times(&f.mul(x, &yy), 4);
        let slope = f.add(&f.times(&f.mul(x, x), 3), &f.mul(&self.a, &f.mul(&zz, &zz)));
        let x3 = f.sub(&f.mul(&slope, &slope), &f.add(&s, &s));
        let y3 = f.sub(
            &f.mul(&slope, &f.sub(&s, &x3)),
            &f.times(&f.mul(&yy, &yy), 8),
        );
        [x3, y3, f.times(&f.mul(y, z), 2)]
    }

    fn add_long(&self, p: &[Element; 3], q: &[Element; 3]) -> [Element; 3] {
        let f = &self.field;
        if p[2] == [ZERO; 2] {
            return *q;
        }
        if q[2] == [ZERO; 2] {
            return *p;
        }
        let (pp, qq) = (f.mul(&p[2], &p[2]), f.mul(&q[2], &q[2]));
        let (u, v) = (f.mul(&p[0], &qq), f.mul(&q[0], &pp));
        let s = f.mul(&p[1], &f.mul(&qq, &q[2]));
        let t = f.mul(&q[1], &f.mul(&pp, &p[2]));
        if u == v {
            return if s == t {
                self.double(p)
            } else {
                self.long(&None)
            };
        }
        let (h, r) = (f.sub(&v, &u), f.sub(&t, &s));
        let hh = f.mul(&h, &h);
        let (hhh, w) = (f.mul(&hh, &h), f.mul(&u, &hh));
        let x3 = f.sub(&f.sub(&f.mul(&r, &r), &hhh), &f.add(&w, &w));
        let y3 = f.sub(&f.mul(&r, &f.sub(&w, &x3)), &f.mul(&s, &hhh));
        [x3, y3, f.mul(&h, &f.mul(&p[2], &q[2]))]
    }

    fn mul(&self, p: &Point, times: &[u64]) -> Point {
        let p = self.long(p);
        let mut out = self.long(&None);
        for i in (0..64 * times.len()).rev() {
            out = self.double(&out);
            if bit(times, i) {
                out = self.add_long(&out, &p);
            }
        }
        self.flat(&out)
    }

    /// A point with this x, if there is one.
    fn lift(&self, x: &Element) -> Point {
        let f = &self.field;
        let cube = f.mul(x, &f.mul(x, x));
        let right = f.add(&f.add(&cube, &f.mul(&self.a, x)), &self.b);
        f.sqrt(&right).map(|y| (*x, y))
    }

    /// Any point of the curve, which hardly ever is a multiple of `start`, unless all are.
    fn any(&self, random: &mut Random) -> Point {
        loop {
            let mut x = [ZERO; 2];
            for part in x.iter_mut().take(1 + self.field.is_pair as usize) {
                *part = self.field.reduced(&random.near(&self.field.p));
            }
            let point = self.lift(&x);
            if point.is_some() {
                return if random.next(2) == 0 {
                    point
                } else {
                    self.neg(&point)
                };
            }
        }
    }
}

const BN_P: &str = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";
const BN_R: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
const BLS_P: &str = "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";
const BLS_R: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
/// How many points of the twist there are for each of the group's.
const BLS_COFACTOR_2: &str = "5d543a95414e7f1091d50792876a202cd91de4547085abaa68a205b2e5a7ddfa628f1cb4d9e82ef21537e293a6691ae1616ec6e786f0c70cf1c38e31c7238e5";

fn plain(x: &str, y: &str) -> Point {
    Some(([num(x), ZERO], [num(y), ZERO]))
}

fn bn1() -> Curve {
    Curve {
        field: Field {
            p: num(BN_P),
            is_pair: false,
        },
        a: [ZERO; 2],
        b: [num("3"), ZERO],
        start: plain("1", "2"),
        order: num(BN_R),
    }
}

fn bn2() -> Curve {
    let field = Field {
        p: num(BN_P),
        is_pair: true,
    };
    let x = [
        num("1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"),
        num("198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"),
    ];
    let y = [
        num("12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"),
        num("90689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"),
    ];
    let b = field.mul(&[num("3"), ZERO], &field.invert(&[num("9"), ONE]));
    Curve {
        field,
        a: [ZERO; 2],
        b,
        start: Some((x, y)),
        order: num(BN_R),
    }
}

fn bls1() -> Curve {
    Curve {
        field: Field {
            p: num(BLS_P),
            is_pair: false,
        },
        a: [ZERO; 2],
        b: [num("4"), ZERO],
        start: plain(
            "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
            "8b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
        ),
        order: num(BLS_R),
    }
}

fn bls2() -> Curve {
    let x = [
        "24aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
        "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
    ];
    let y = [
        "ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
        "606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
    ];
    Curve {
        field: Field {
            p: num(BLS_P),
            is_pair: true,
        },
        a: [ZERO; 2],
        b: [num("4"), num("4")],
        start: Some((x.map(num), y.map(num))),
        order: num(BLS_R),
    }
}

fn secp256k1() -> Curve {
    Curve {
        field: Field {
            p: num("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
            is_pair: false,
        },
        a: [ZERO; 2],
        b: [num("7"), ZERO],
        start: plain(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        ),
        order: num("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
    }
}

fn secp256r1() -> Curve {
    let p = num("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    Curve {
        field: Field { p, is_pair: false },
        a: [minus(&p, &num("3")), ZERO],
        b: [
            num("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
            ZERO,
        ],
        start: plain(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        ),
        order: num("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self, below: usize) -> usize {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        ((self.0 >> 32) as usize) % below
    }

    fn limb(&mut self) -> u64 {
        // Some limbs are full or empty, where carries are most likely to go wrong.
        match self.next(6) {
            0 => 0,
            1 => u64::MAX,
            _ => (self.next(1 << 32) as u64) << 32 | self.next(1 << 32) as u64,
        }
    }

    /// Any number of 256 bits, small ones, and those next to `edge`, a part of it, or a power
    /// of two.
    fn near(&mut self, edge: &Num) -> Num {
        let small = [self.next(4) as u64, 0, 0, 0, 0, 0, 0];
        match self.next(8) {
            0 => small,
            1 => minus(edge, &small),
            2 => plus(edge, &small),
            3 => {
                let mut power = ZERO;
                power[self.next(4)] = 1 << self.next(64);
                minus(&plus(&power, &num("3")), &small)
            }
            4 => {
                let mut half = *edge;
                for i in 0..7 {
                    half[i] = edge[i] >> 1 | edge.get(i + 1).unwrap_or(&0) << 63;
                }
                plus(&half, &small)
            }
            _ => [self.limb(), self.limb(), self.limb(), self.limb(), 0, 0, 0],
        }
    }

    /// The same, if it fits in a word.
    fn word_near(&mut self, edge: &Num) -> Num {
        loop {
            let value = self.near(edge);
            if value[4..] == [0; 3] {
                return value;
            }
        }
    }
}

/// What a precompiled contract returns.
fn run(number: u16, input: &[u8]) -> Option<Vec<u8>> {
    let mut address = [0; 20];
    address[18..].copy_from_slice(&number.to_be_bytes());
    let result = run_precompile(Fork::Osaka, &address, input, u64::MAX);
    result.ok().map(|(_, output)| output)
}

/// A point in the encoding of the precompiled contracts.
fn encode(curve: &Curve, point: &Point) -> Vec<u8> {
    let (x, y) = point.unwrap_or(([ZERO; 2], [ZERO; 2]));
    let is_long = curve.field.p[4] > 0;
    let mut out = Vec::new();
    for [low, high] in [x, y] {
        match (is_long, curve.field.is_pair) {
            (false, false) => out.extend(to_bytes(&low, 32)),
            (false, true) => {
                out.extend(to_bytes(&high, 32));
                out.extend(to_bytes(&low, 32));
            }
            (true, false) => out.extend(to_bytes(&low, 64)),
            (true, true) => {
                out.extend(to_bytes(&low, 64));
                out.extend(to_bytes(&high, 64));
            }
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn check_sums(number: u16, curve: &Curve, count: usize) {
    let random = &mut Random(number as u64);
    for round in 0..count {
        let p = curve.any(random);
        let q = match round % 8 {
            0 => p,
            1 => curve.neg(&p),
            2 => None,
            _ => curve.any(random),
        };
        for (p, q) in [(p, q), (q, p)] {
            let input = [encode(curve, &p), encode(curve, &q)].concat();
            let right = encode(curve, &curve.add(&p, &q));
            assert_eq!(run(number, &input), Some(right), "{}", hex(&input));
        }
    }
    let nothing = encode(curve, &None);
    assert_eq!(run(number, &nothing.repeat(2)), Some(nothing));
}

#[test]
fn sums_are_right() {
    check_sums(0x06, &bn1(), 200);
    check_sums(0x0b, &bls1(), 120);
    check_sums(0x0d, &bls2(), 40);
}

#[test]
fn products_on_bn254_are_right() {
    let curve = bn1();
    let random = &mut Random(7);
    for _ in 0..150 {
        let p = curve.any(random);
        let times = random.word_near(&curve.order);
        let input = [encode(&curve, &p), to_bytes(&times, 32)].concat();
        let right = encode(&curve, &curve.mul(&p, &times));
        assert_eq!(run(0x07, &input), Some(right), "{}", hex(&input));
    }
}

/// Sums of many products. All points are known multiples of the first one, so that it takes a
/// single product to know the sum.
fn check_long_sums(number: u16, curve: &Curve, seed: u64) {
    let random = &mut Random(seed);
    let scalars = Field {
        p: curve.order,
        is_pair: false,
    };
    for count in [
        1, 1, 1, 1, 1, 1, 2, 2, 2, 3, 4, 5, 8, 13, 31, 32, 33, 70, 200,
    ] {
        let mut factor = scalars.reduced(&random.near(&curve.order));
        let step = scalars.reduced(&random.near(&curve.order));
        let mut point = curve.mul(&curve.start, &factor);
        let forward = curve.mul(&curve.start, &step);
        let mut input = Vec::new();
        let mut sum = ZERO;
        for _ in 0..count {
            // The same point may come again, or its negative, or none.
            (point, factor) = match random.next(6) {
                0 => (point, factor),
                1 => (curve.neg(&point), scalars.sub1(&ZERO, &factor)),
                2 if count > 4 => (None, ZERO),
                _ => (
                    curve.add(&point, &forward),
                    scalars.once(plus(&factor, &step)),
                ),
            };
            let times = random.word_near(&curve.order);
            input.extend(encode(curve, &point));
            input.extend(to_bytes(&times, 32));
            sum = scalars.once(plus(&sum, &scalars.mul1(&factor, &times)));
        }
        let right = encode(curve, &curve.mul(&curve.start, &sum));
        assert_eq!(run(number, &input), Some(right), "{}", hex(&input));
    }
}

#[test]
fn long_sums_on_g1_are_right() {
    check_long_sums(0x0c, &bls1(), 1);
    check_long_sums(0x0c, &bls1(), 2);
}

#[test]
fn long_sums_on_g2_are_right() {
    check_long_sums(0x0e, &bls2(), 3);
}

/// Points of the curve outside of the group are refused, also those of a small order and their
/// sums with one of the group. `cofactor` is how many points there are for each of the group's,
/// and has the primes `small`.
fn check_strangers(curve: &Curve, cofactor: &[u64], small: &[u64], is_refused: impl Fn(&Point)) {
    let random = &mut Random(11);
    for prime in small {
        // Without this prime in the factor, what is left of a point has a power of it as its order.
        let mut part = cofactor.to_vec();
        while let Some(less) = divided(&part, *prime) {
            part = less;
        }
        let mut stranger = None;
        while stranger.is_none() {
            stranger = curve.mul(&curve.mul(&curve.any(random), &curve.order), &part);
        }
        while let Some(next) = curve.mul(&stranger, &[*prime]) {
            stranger = Some(next);
        }
        is_refused(&stranger);
        is_refused(&curve.add(&stranger, &curve.start));
    }
    for _ in 0..10 {
        let point = curve.any(random);
        assert!(curve.mul(&point, &curve.order).is_some());
        is_refused(&point);
    }
}

#[test]
fn points_outside_of_the_group_are_refused() {
    let one = bls1();
    let two = bls2();
    let bn_two = bn2();
    // (x - 1)^2 / 3 for the curve's parameter x.
    let cofactor = limbs("396c8c005555e1568c00aaab0000aaab");
    check_strangers(&one, &cofactor, &[3, 11, 10177, 859267, 52437899], |p| {
        let mut input = encode(&one, p);
        input.extend(to_bytes(&ONE, 32));
        assert_eq!(run(0x0c, &input), None);
        // It is also refused when it would count for nothing.
        input[159] = 0;
        assert_eq!(run(0x0c, &input), None);
        let pair = [encode(&one, p), encode(&two, &None)].concat();
        assert_eq!(run(0x0f, &pair), None);
    });
    let cofactor = limbs(BLS_COFACTOR_2);
    check_strangers(&two, &cofactor, &[13, 23, 2713, 11953, 262069], |p| {
        let mut input = encode(&two, p);
        input.extend(to_bytes(&ONE, 32));
        assert_eq!(run(0x0e, &input), None);
        input[287] = 0;
        assert_eq!(run(0x0e, &input), None);
        let pair = [encode(&one, &None), encode(&two, p)].concat();
        assert_eq!(run(0x0f, &pair), None);
        let pair = [encode(&one, &one.start), encode(&two, p)].concat();
        assert_eq!(run(0x0f, &pair), None);
    });
    // 2 p - r.
    let twice = plus(&num(BN_P), &num(BN_P));
    let cofactor = minus(&twice, &num(BN_R));
    check_strangers(&bn_two, &cofactor, &[10069, 5864401], |p| {
        for first in [None, bn1().start] {
            let pair = [encode(&bn1(), &first), encode(&bn_two, p)].concat();
            assert_eq!(run(0x08, &pair), None);
        }
    });
}

/// The product of the pairings of a_i P and b_i Q is one when the sum of all a_i b_i is zero.
fn check_pairings(number: u16, one: &Curve, two: &Curve) {
    let random = &mut Random(number as u64);
    let scalars = Field {
        p: one.order,
        is_pair: false,
    };
    for round in 0..16 {
        let mut input = Vec::new();
        let mut sum = ZERO;
        for _ in 0..round % 5 {
            let [a, b] = [0; 2].map(|_| scalars.reduced(&random.near(&one.order)));
            sum = scalars.once(plus(&sum, &scalars.mul1(&a, &b)));
            input.extend(encode(one, &one.mul(&one.start, &a)));
            input.extend(encode(two, &two.mul(&two.start, &b)));
        }
        let is_one = |input: &[u8]| run(number, input).unwrap()[31] == 1;
        if input.is_empty() {
            // Only EIP-197 has a product of no pairings, which is one.
            let nothing = (number == 0x08).then(|| word(&ONE).to_vec());
            assert_eq!(run(number, &input), nothing);
        } else {
            assert_eq!(is_one(&input), sum == ZERO);
        }
        // One more pair makes the sum zero, and any other doesn't.
        let rest = scalars.sub1(&ZERO, &sum);
        for (rest, is_right) in [(rest, true), (scalars.once(plus(&rest, &ONE)), false)] {
            let mut input = input.clone();
            input.extend(encode(one, &one.mul(&one.start, &rest)));
            input.extend(encode(two, &two.start));
            assert_eq!(is_one(&input), is_right, "{}", hex(&input));
        }
    }
}

#[test]
fn pairings_on_bn254_are_right() {
    check_pairings(0x08, &bn1(), &bn2());
}

#[test]
fn pairings_on_bls12381_are_right() {
    check_pairings(0x0f, &bls1(), &bls2());
}

/// `a P + b Q`.
fn sum_of_two(curve: &Curve, a: &Num, p: &Point, b: &Num, q: &Point) -> Point {
    curve.add(&curve.mul(p, a), &curve.mul(q, b))
}

/// Whose signature it is, by the definition: (s R - h G) / r, for the point R with r as its x.
fn recover(curve: &Curve, hash: &Num, r: &Num, s: &Num, is_odd: bool) -> Point {
    let scalars = Field {
        p: curve.order,
        is_pair: false,
    };
    let is_right = |a: &Num| *a != ZERO && is_less(a, &curve.order);
    if !is_right(r) || !is_right(s) {
        return None;
    }
    let mut point = curve.lift(&[*r, ZERO])?;
    if (point.1[0][0] & 1 == 1) != is_odd {
        point = curve.neg(&Some(point))?;
    }
    let inverse = scalars.invert(&[*r, ZERO])[0];
    let hash = scalars.sub1(&ZERO, &scalars.reduced(hash));
    sum_of_two(
        curve,
        &scalars.mul1(&hash, &inverse),
        &curve.start,
        &scalars.mul1(s, &inverse),
        &Some(point),
    )
}

/// A hash and a signature of it with some key, unless a number happens to be zero.
fn signed(curve: &Curve, random: &mut Random, key: &Num) -> Option<[Num; 3]> {
    let scalars = Field {
        p: curve.order,
        is_pair: false,
    };
    let hash = random.word_near(&curve.order);
    let nonce = scalars.reduced(&random.word_near(&curve.order));
    let r = scalars.reduced(&curve.mul(&curve.start, &nonce)?.0[0]);
    let sum = scalars.once(plus(&scalars.reduced(&hash), &scalars.mul1(&r, key)));
    let s = scalars.mul1(&sum, &scalars.invert(&[nonce, ZERO])[0]);
    Some([hash, r, s])
}

fn concat(point: &(Element, Element)) -> [u8; 64] {
    let bytes = [point.0, point.1]
        .map(|part| to_bytes(&part[0], 32))
        .concat();
    bytes.try_into().unwrap()
}

#[test]
fn recovered_keys_are_right() {
    let curve = secp256k1();
    let random = &mut Random(21);
    let mut found = 0;
    for round in 0..60 {
        let key = random.word_near(&curve.order);
        let [mut hash, mut r, mut s] = signed(&curve, random, &key_of(&curve, &key))
            .unwrap_or([0; 3].map(|_| random.word_near(&curve.order)));
        match round % 5 {
            0 => hash = random.word_near(&curve.order),
            1 => r = random.word_near(&curve.order),
            2 => s = random.word_near(&curve.order),
            _ => {}
        }
        for is_odd in [false, true] {
            let right = recover(&curve, &hash, &r, &s, is_odd).map(|point| concat(&point));
            let what = format!("{hash:x?} {r:x?} {s:x?} {is_odd}");
            let got = curves::recover(&word(&hash), &word(&r), &word(&s), is_odd);
            assert_eq!(got, right, "{what}");
            let v = num(if is_odd { "1c" } else { "1b" });
            let input = [&hash, &v, &r, &s].map(word).concat();
            let output = run(0x01, &input).unwrap();
            assert_eq!(output.len(), if right.is_some() { 32 } else { 0 }, "{what}");
            found += right.is_some() as usize;
        }
    }
    assert!(found > 50);
}

/// A key from any number.
fn key_of(curve: &Curve, number: &Num) -> Num {
    let scalars = Field {
        p: curve.order,
        is_pair: false,
    };
    scalars.reduced(number)
}

#[test]
fn keys_are_right() {
    let curve = secp256k1();
    let random = &mut Random(23);
    for _ in 0..50 {
        let [secret, other] = [0; 2].map(|_| random.word_near(&curve.order));
        let [first, second] = [0; 2].map(|_| word(&random.word_near(&curve.order)));
        let is_key = secret != ZERO && is_less(&secret, &curve.order);
        let right = curve.mul(&curve.start, &secret);
        let public = curves::public_key(&word(&secret), &first);
        assert_eq!(public.is_some(), is_key, "{secret:x?}");
        let (Some(public), Some(point)) = (public, right) else {
            continue;
        };
        assert_eq!(public, concat(&point), "{secret:x?}");
        let short = curves::shorten(&public);
        assert_eq!(short[0], 2 + (public[63] & 1));
        assert_eq!(short[1..], public[..32]);
        assert_eq!(curves::expand(&short), Some(public));

        let shared = curves::shared_point(&word(&other), &public, &second);
        let is_key = other != ZERO && is_less(&other, &curve.order);
        let right = curve.mul(&right, &other).filter(|_| is_key);
        assert_eq!(shared, right.map(|point| concat(&point)), "{other:x?}");

        let hash = random.word_near(&curve.order);
        if let Some(signature) = curves::sign(&word(&hash), &word(&secret), &word(&other), &second)
        {
            assert!(curves::is_low_s(&signature.s));
            let [r, s] = [signature.r, signature.s].map(|bytes| from_bytes(&bytes));
            assert_eq!(recover(&curve, &hash, &r, &s, signature.odd), Some(point));
        }
    }
}

#[test]
fn signatures_on_p256_are_right() {
    let curve = secp256r1();
    let random = &mut Random(25);
    let scalars = Field {
        p: curve.order,
        is_pair: false,
    };
    let mut found = 0;
    for round in 0..80 {
        let key = key_of(&curve, &random.word_near(&curve.order));
        let Some(public) = curve.mul(&curve.start, &key) else {
            continue;
        };
        let Some([mut hash, mut r, mut s]) = signed(&curve, random, &key) else {
            continue;
        };
        match round % 8 {
            0 => hash = random.word_near(&curve.order),
            1 => r = random.word_near(&curve.order),
            2 => s = random.word_near(&curve.order),
            _ => {}
        }
        let is_number = |a: &Num| *a != ZERO && is_less(a, &curve.order);
        let is_right = is_number(&r) && is_number(&s) && {
            let inverse = scalars.invert(&[s, ZERO])[0];
            let point = sum_of_two(
                &curve,
                &scalars.mul1(&scalars.reduced(&hash), &inverse),
                &curve.start,
                &scalars.mul1(&r, &inverse),
                &Some(public),
            );
            point.is_some_and(|(x, _)| scalars.reduced(&x[0]) == r)
        };
        let mut input = [&hash, &r, &s].map(word).concat();
        input.extend(concat(&public));
        let right = if is_right {
            word(&ONE).to_vec()
        } else {
            vec![]
        };
        assert_eq!(run(0x100, &input), Some(right), "{}", hex(&input));
        found += is_right as usize;
    }
    assert!(found > 25);
}
