// Checks blobs against their KZG commitments and proofs: with one proof for
// each blob, as in EIP-4844, or with one for each cell, as in EIP-7594. The
// rules are those of the consensus specs' polynomial commitments, for Deneb and
// for Fulu.
//
// A blob has the values of a polynomial at the roots of unity of order 4096. With
// its extension it has those of order 8192, in 128 cells. Both are in the order of
// the roots' exponents with their bits reversed, so each cell has the values at h w
// for one h and all w of order 64.

use std::sync::OnceLock;

use hashes::sha256;

use crate::InvalidInput;
use crate::bls12381::{Bls12381, Lines, SCALARS};
use crate::constants::KZG_S_G2;
use crate::field::{Arithmetic, Fe, Field, SHORT_ZERO, Short, from_be_bytes};
use crate::point::Affine;
use crate::setup::{POWERS_G1, S64_G2};

/// How many bytes a blob has.
pub const BLOB_SIZE: usize = 32 * BLOB_VALUES;
/// How many cells a blob has with its extension.
pub const CELLS: usize = 128;

const BLOB_VALUES: usize = 4096;
const CELL_VALUES: usize = 64;
const CELL_SIZE: usize = 32 * CELL_VALUES;
/// How many roots of unity the extension has.
const ROOTS: usize = 8192;

/// A cell with its proof.
pub struct Cell {
    /// Which one of the commitments is its blob's.
    pub blob: usize,
    /// Its place in the blob with its extension.
    pub column: usize,
    pub values: Vec<u8>,
    pub proof: Vec<u8>,
}

/// A sum of products of points and numbers.
type Terms = Vec<(Affine<Fe>, Short)>;

/// Whether e(left, power) = e(right, G2), where each side is a sum of points of
/// G1.
fn are_equal(curves: &Bls12381, left: &Terms, power: Power, right: &Terms) -> bool {
    let curve = curves.g1();
    let left = curve.affine(&curves.sum_g1(left));
    let right = curve.affine(&curves.sum_g1(right));
    let [first, many, minus_one] = LINES.get_or_init(find_lines);
    let power = match power {
        Power::One => first,
        Power::Many => many,
    };
    curves.product_of_is_one(&[(left, power), (right, minus_one)])
}

/// The powers of the setup's secret s in G2 that the checks need: s, and s^64.
#[derive(Clone, Copy)]
enum Power {
    One,
    Many,
}

/// The lines of those two, and of minus the generator. Each check needs the pairing with two
/// of them, which takes much less work if they are known.
static LINES: OnceLock<[Lines; 3]> = OnceLock::new();

fn find_lines() -> [Lines; 3] {
    let curves = Bls12381::new();
    let one = curves.lines(&curves.convert(&KZG_S_G2));
    let many = curves.lines(&curves.convert(&S64_G2));
    [one, many, curves.lines(&curves.minus_generator2())]
}

/// Whether the polynomial behind `commitment` takes the value `y` at `z`.
pub fn verify_kzg_proof(
    commitment: &[u8],
    z: &[u8],
    y: &[u8],
    proof: &[u8],
) -> Result<bool, InvalidInput> {
    if z.len() != 32 || y.len() != 32 {
        return Err(InvalidInput);
    }
    let curves = Bls12381::new();
    let f = SCALARS;
    let commitment = curves.read_compressed(commitment)?;
    let proof = curves.read_compressed(proof)?;
    let z = f.read(z).ok_or(InvalidInput)?;
    let y = f.read(y).ok_or(InvalidInput)?;
    // e(proof, [s]G2) = e(commitment - y G1 + z proof, G2).
    let one = f.value(&f.one());
    let right = vec![
        (commitment, one),
        (Some(curves.generator1()), f.value(&f.neg(&y))),
        (proof, f.value(&z)),
    ];
    Ok(are_equal(&curves, &vec![(proof, one)], Power::One, &right))
}

struct Kzg {
    curves: Bls12381,
    /// The numbers that are the values in blobs, and by which points are
    /// multiplied.
    scalars: Field<4>,
    /// The powers of a root of unity of order 8192.
    roots: Vec<Short>,
}

/// The lowest bits of a number in reverse.
fn reversed(value: usize, count: u32) -> usize {
    value.reverse_bits() >> (usize::BITS - count)
}

fn put_number(message: &mut Vec<u8>, value: usize) {
    message.extend_from_slice(&(value as u64).to_be_bytes());
}

impl Kzg {
    fn new() -> Kzg {
        let scalars = SCALARS;
        // Seven generates the field's group, whose order is the modulus minus
        // one. 8192 divides that.
        let root = scalars.pow(&scalars.small(7), &scalars.exponent(-1, 13));
        let mut roots = Vec::with_capacity(ROOTS);
        let mut power = scalars.one();
        while roots.len() < ROOTS {
            roots.push(power);
            power = scalars.mul(&power, &root);
        }
        Kzg {
            curves: Bls12381::new(),
            scalars,
            roots,
        }
    }

    /// Turns the values of a polynomial at the roots of unity, in the order that
    /// blobs have, into its coefficients.
    fn interpolate(&self, values: &mut [Short]) {
        let f = &self.scalars;
        let count = values.len();
        let mut half = 1;
        while half < count {
            let step = ROOTS / (2 * half);
            let mut start = 0;
            while start < count {
                let mut i = 0;
                while i < half {
                    let root = &self.roots[(ROOTS - i * step) % ROOTS];
                    let a = values[start + i];
                    let b = f.mul(&values[start + i + half], root);
                    values[start + i] = f.add(&a, &b);
                    values[start + i + half] = f.sub(&a, &b);
                    i += 1;
                }
                start += 2 * half;
            }
            half *= 2;
        }
        let scale = f.invert(&f.small(count as u64));
        for value in values.iter_mut() {
            *value = f.mul(value, &scale);
        }
    }

    /// The reverse of `interpolate`.
    fn evaluate(&self, values: &mut [Short]) {
        let f = &self.scalars;
        let count = values.len();
        let mut half = count / 2;
        while half > 0 {
            let step = ROOTS / (2 * half);
            let mut start = 0;
            while start < count {
                let mut i = 0;
                while i < half {
                    let a = values[start + i];
                    let b = values[start + i + half];
                    values[start + i] = f.add(&a, &b);
                    values[start + i + half] = f.mul(&f.sub(&a, &b), &self.roots[i * step]);
                    i += 1;
                }
                start += 2 * half;
            }
            half /= 2;
        }
    }

    /// Reads this many values, which all have to be below the modulus.
    fn read_values(&self, bytes: &[u8], count: usize) -> Result<Vec<Short>, InvalidInput> {
        if bytes.len() != 32 * count {
            return Err(InvalidInput);
        }
        let mut out = Vec::with_capacity(count);
        for value in bytes.as_chunks::<32>().0 {
            out.push(self.scalars.read(value).ok_or(InvalidInput)?);
        }
        Ok(out)
    }

    fn read_points(&self, points: &[Vec<u8>]) -> Result<Vec<Affine<Fe>>, InvalidInput> {
        let mut out = Vec::with_capacity(points.len());
        for point in points {
            out.push(self.curves.read_compressed(point)?);
        }
        Ok(out)
    }

    /// The coefficients of a blob's polynomial.
    fn coefficients(&self, blob: &[u8]) -> Result<Vec<Short>, InvalidInput> {
        let mut values = self.read_values(blob, BLOB_VALUES)?;
        self.interpolate(&mut values);
        Ok(values)
    }

    fn hash_to_scalar(&self, message: &[u8]) -> Short {
        self.scalars.reduced(&from_be_bytes(&sha256(message)))
    }

    fn put_scalar(&self, message: &mut Vec<u8>, value: &Short) {
        let mut bytes = [0u8; 32];
        self.scalars.write(value, &mut bytes);
        message.extend_from_slice(&bytes);
    }

    /// The place where a blob's only proof says what its value is.
    fn place(&self, blob: &[u8], commitment: &[u8]) -> Short {
        let mut message = b"FSBLOBVERIFY_V1_".to_vec();
        put_number(&mut message, 0);
        put_number(&mut message, BLOB_VALUES);
        message.extend_from_slice(blob);
        message.extend_from_slice(commitment);
        self.hash_to_scalar(&message)
    }

    /// A number that nobody can choose who makes cells and proofs.
    fn challenge(&self, commitments: &[Vec<u8>], cells: &[Cell]) -> Short {
        let mut message = b"RCKZGCBATCH__V1_".to_vec();
        put_number(&mut message, BLOB_VALUES);
        put_number(&mut message, CELL_VALUES);
        put_number(&mut message, commitments.len());
        put_number(&mut message, cells.len());
        for commitment in commitments {
            message.extend_from_slice(commitment);
        }
        for cell in cells {
            put_number(&mut message, cell.blob);
            put_number(&mut message, cell.column);
            message.extend_from_slice(&cell.values);
            message.extend_from_slice(&cell.proof);
        }
        self.hash_to_scalar(&message)
    }

    fn verify_blobs(
        &self,
        blobs: &[Vec<u8>],
        commitments: &[Vec<u8>],
        proofs: &[Vec<u8>],
    ) -> Result<bool, InvalidInput> {
        let f = &self.scalars;
        let commitment_points = self.read_points(commitments)?;
        let proof_points = self.read_points(proofs)?;
        let mut message = b"RCKZGBATCH___V1_".to_vec();
        put_number(&mut message, BLOB_VALUES);
        put_number(&mut message, blobs.len());
        let mut found = Vec::with_capacity(blobs.len());
        let mut i = 0;
        while i < blobs.len() {
            let coefficients = self.coefficients(&blobs[i])?;
            let place = self.place(&blobs[i], &commitments[i]);
            let mut value = SHORT_ZERO;
            for coefficient in coefficients.iter().rev() {
                value = f.add(&f.mul(&value, &place), coefficient);
            }
            message.extend_from_slice(&commitments[i]);
            self.put_scalar(&mut message, &place);
            self.put_scalar(&mut message, &value);
            message.extend_from_slice(&proofs[i]);
            found.push((place, value));
            i += 1;
        }

        // For each blob, e(proof, [s]G2) = e(commitment - value G1 + place proof,
        // G2). These are added up, each times another power of the challenge.
        let challenge = self.hash_to_scalar(&message);
        let (mut left, mut right) = (Terms::new(), Terms::new());
        let mut power = f.one();
        let mut sum = SHORT_ZERO;
        i = 0;
        while i < found.len() {
            let (place, value) = &found[i];
            left.push((proof_points[i], f.value(&power)));
            right.push((proof_points[i], f.value(&f.mul(&power, place))));
            right.push((commitment_points[i], f.value(&power)));
            sum = f.add(&sum, &f.mul(&power, value));
            power = f.mul(&power, &challenge);
            i += 1;
        }
        right.push((Some(self.curves.generator1()), f.value(&f.neg(&sum))));
        Ok(are_equal(&self.curves, &left, Power::One, &right))
    }

    /// The cells of a blob with its extension.
    fn cells(&self, blob: &[u8]) -> Result<Vec<Vec<u8>>, InvalidInput> {
        let mut values = self.coefficients(blob)?;
        values.resize(ROOTS, SHORT_ZERO);
        self.evaluate(&mut values);
        let mut out = Vec::with_capacity(CELLS);
        for part in values.chunks(CELL_VALUES) {
            let mut cell = Vec::with_capacity(CELL_SIZE);
            for value in part {
                self.put_scalar(&mut cell, value);
            }
            out.push(cell);
        }
        Ok(out)
    }

    fn verify_cells(&self, commitments: &[Vec<u8>], cells: &[Cell]) -> Result<bool, InvalidInput> {
        let f = &self.scalars;
        let commitment_points = self.read_points(commitments)?;
        let challenge = self.challenge(commitments, cells);

        // Let I be the polynomial of degree below 64 that has a cell's values. For
        // each cell, e(proof, [s^64]G2) = e(commitment - [I(s)]G1 + h^64 proof, G2).
        // These are added up, each times another power of the challenge. Values in
        // the same column can be added before they are interpolated.
        let (mut left, mut right) = (Terms::new(), Terms::new());
        let mut weights = vec![SHORT_ZERO; commitments.len()];
        let mut columns: Vec<Vec<Short>> = vec![Vec::new(); CELLS];
        let mut power = f.one();
        for cell in cells {
            if cell.blob >= commitments.len() || cell.column >= CELLS {
                return Err(InvalidInput);
            }
            let values = self.read_values(&cell.values, CELL_VALUES)?;
            let proof = self.curves.read_compressed(&cell.proof)?;
            let root = &self.roots[CELL_VALUES * reversed(cell.column, 7)];
            left.push((proof, f.value(&power)));
            right.push((proof, f.value(&f.mul(&power, root))));
            weights[cell.blob] = f.add(&weights[cell.blob], &power);
            let sums = &mut columns[cell.column];
            sums.resize(CELL_VALUES, SHORT_ZERO);
            let mut i = 0;
            while i < CELL_VALUES {
                sums[i] = f.add(&sums[i], &f.mul(&values[i], &power));
                i += 1;
            }
            power = f.mul(&power, &challenge);
        }
        let mut i = 0;
        while i < commitments.len() {
            right.push((commitment_points[i], f.value(&weights[i])));
            i += 1;
        }
        let sum = self.sum_of_columns(&mut columns);
        i = 0;
        while i < CELL_VALUES {
            let point = self.curves.read_g1_compressed(&POWERS_G1[i])?;
            right.push((point, f.value(&f.neg(&sum[i]))));
            i += 1;
        }
        Ok(are_equal(&self.curves, &left, Power::Many, &right))
    }

    /// The coefficients of the sum of the polynomials that have the values of
    /// each column. A column without any has none.
    fn sum_of_columns(&self, columns: &mut [Vec<Short>]) -> Vec<Short> {
        let f = &self.scalars;
        let mut sum = vec![SHORT_ZERO; CELL_VALUES];
        for (column, values) in columns.iter_mut().enumerate() {
            if values.is_empty() {
                continue;
            }
            // This gives the coefficients of I(h x), from which each power of h
            // has to go.
            self.interpolate(values);
            let exponent = reversed(column, 7);
            let mut i = 0;
            while i < CELL_VALUES {
                let root = &self.roots[(ROOTS - i * exponent) % ROOTS];
                sum[i] = f.add(&sum[i], &f.mul(&values[i], root));
                i += 1;
            }
        }
        sum
    }
}

/// Whether each blob has the commitment and the proof at the same place. This is
/// `verify_blob_kzg_proof_batch`.
pub fn verify_blobs(
    blobs: &[Vec<u8>],
    commitments: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Result<bool, InvalidInput> {
    if commitments.len() != blobs.len() || proofs.len() != blobs.len() {
        return Err(InvalidInput);
    }
    Kzg::new().verify_blobs(blobs, commitments, proofs)
}

/// The 128 cells of a blob with its extension. The first half is the blob. This is
/// `compute_cells`.
pub fn compute_cells(blob: &[u8]) -> Result<Vec<Vec<u8>>, InvalidInput> {
    Kzg::new().cells(blob)
}

/// Whether all cells and proofs belong to their commitments. This is
/// `verify_cell_kzg_proof_batch`.
pub fn verify_cells(commitments: &[Vec<u8>], cells: &[Cell]) -> Result<bool, InvalidInput> {
    Kzg::new().verify_cells(commitments, cells)
}

/// Whether each blob has the commitment at the same place, and the proofs of all
/// its 128 cells.
pub fn verify_blobs_by_cells(
    blobs: &[Vec<u8>],
    commitments: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Result<bool, InvalidInput> {
    if commitments.len() != blobs.len() || proofs.len() != CELLS * blobs.len() {
        return Err(InvalidInput);
    }
    let kzg = Kzg::new();
    let mut cells = Vec::with_capacity(proofs.len());
    for (blob, bytes) in blobs.iter().enumerate() {
        for (column, values) in kzg.cells(bytes)?.into_iter().enumerate() {
            cells.push(Cell {
                blob,
                column,
                values,
                proof: proofs[CELLS * blob + column].clone(),
            });
        }
    }
    kzg.verify_cells(commitments, &cells)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All tests that c-kzg-4844 has for the functions here. Rattle can't prove
    /// anything yet about a constant of this size, so it is read from its file.
    fn tests() -> String {
        std::fs::read_to_string("tests/kzg.txt").unwrap()
    }

    fn hex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0);
        let mut out = Vec::new();
        for digits in text.as_bytes().chunks(2) {
            let digits = std::str::from_utf8(digits).unwrap();
            out.push(u8::from_str_radix(digits, 16).unwrap());
        }
        out
    }

    fn list(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for item in text.split(',') {
            let (item, count) = item.split_once('*').unwrap_or((item, "1"));
            if item != "-" {
                out.resize(out.len() + count.parse::<usize>().unwrap(), item);
            }
        }
        out
    }

    fn bytes(text: &str) -> Vec<Vec<u8>> {
        list(text).into_iter().map(hex).collect()
    }

    fn numbers(text: &str) -> Vec<usize> {
        list(text)
            .iter()
            .map(|item| item.parse().unwrap())
            .collect()
    }

    fn powers(base: u64) -> Vec<u8> {
        let f = SCALARS;
        let base = f.small(base);
        let mut power = f.pow(&base, &[256]);
        let mut out = vec![0; BLOB_SIZE];
        for value in out.chunks_mut(32) {
            f.write(&power, value);
            power = f.mul(&power, &base);
        }
        out
    }

    fn blob(name: &str) -> Vec<u8> {
        let (name, size) = name.split_once('/').unwrap_or((name, "131072"));
        let parts: Vec<&str> = name.split(':').collect();
        let mut out = match parts[0] {
            "all" => hex(parts[1]).repeat(BLOB_VALUES),
            "one" => {
                let at = 32 * parts[1].parse::<usize>().unwrap();
                let mut out = vec![0; BLOB_SIZE];
                out[at..at + 32].copy_from_slice(&hex(parts[2]));
                out
            }
            _ => powers(parts[1].parse().unwrap()),
        };
        out.resize(size.parse().unwrap(), 0);
        out
    }

    fn blobs(text: &str) -> Vec<Vec<u8>> {
        list(text).into_iter().map(blob).collect()
    }

    fn cells(text: &str) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for item in list(text) {
            match item.split_once('@') {
                Some((name, "0-127")) => out.extend(compute_cells(&blob(name)).unwrap()),
                Some((name, column)) => {
                    let column: usize = column.parse().unwrap();
                    out.push(compute_cells(&blob(name)).unwrap()[column].clone());
                }
                None => out.push(hex(item)),
            }
        }
        out
    }

    fn join(owners: &[usize], columns: &[usize], cells: &[Vec<u8>], proofs: &str) -> Vec<Cell> {
        let proofs = bytes(proofs);
        let mut out = Vec::new();
        for i in 0..cells.len() {
            out.push(Cell {
                blob: owners[i],
                column: columns[i],
                values: cells[i].clone(),
                proof: proofs[i].clone(),
            });
        }
        out
    }

    fn digits(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn scalar(kzg: &Kzg, value: &Short) -> String {
        let mut out = Vec::new();
        kzg.put_scalar(&mut out, value);
        digits(&out)
    }

    fn outcome(result: Result<bool, InvalidInput>) -> String {
        match result {
            Ok(is_right) => is_right.to_string(),
            Err(InvalidInput) => String::from("null"),
        }
    }

    /// What comes out of a test.
    fn run(kzg: &Kzg, function: &str, input: &[&str]) -> String {
        match function {
            "verify_kzg_proof" => {
                let [c, z, y, proof] = [0, 1, 2, 3].map(|i| hex(input[i]));
                outcome(verify_kzg_proof(&c, &z, &y, &proof))
            }
            "verify_blob_kzg_proof" | "verify_blob_kzg_proof_batch" => {
                let (commitments, proofs) = (bytes(input[1]), bytes(input[2]));
                outcome(verify_blobs(&blobs(input[0]), &commitments, &proofs))
            }
            "compute_challenge" => scalar(kzg, &kzg.place(&blob(input[0]), &hex(input[1]))),
            "compute_cells" => match compute_cells(&blob(input[0])) {
                Ok(cells) => digits(&sha256(&cells.concat())),
                Err(InvalidInput) => String::from("null"),
            },
            "verify_cell_kzg_proof_batch" => {
                let (commitments, columns) = (bytes(input[0]), numbers(input[1]));
                let (cells, proofs) = (cells(input[2]), bytes(input[3]));
                let count = cells.len();
                if [commitments.len(), columns.len(), proofs.len()] != [count; 3] {
                    // `Cell` has no room for this mistake.
                    return String::from("null");
                }
                let owners: Vec<usize> = (0..count).collect();
                let all = join(&owners, &columns, &cells, input[3]);
                let found = outcome(verify_cells(&commitments, &all));
                if let Some(name) = input[2].strip_suffix("@0-127") {
                    let whole = verify_blobs_by_cells(&[blob(name)], &commitments[..1], &proofs);
                    assert_eq!(outcome(whole), found);
                }
                found
            }
            "compute_verify_cell_kzg_proof_batch_challenge" => {
                let (owners, columns) = (numbers(input[1]), numbers(input[2]));
                let all = join(&owners, &columns, &cells(input[3]), input[4]);
                scalar(kzg, &kzg.challenge(&bytes(input[0]), &all))
            }
            _ => panic!("no function {function}"),
        }
    }

    #[test]
    fn passes_the_tests_of_c_kzg() {
        let kzg = Kzg::new();
        let mut count = 0;
        for line in tests().lines() {
            if !line.starts_with('#') {
                let parts: Vec<&str> = line.split(' ').collect();
                let found = run(&kzg, parts[0], &parts[3..]);
                assert_eq!(found, parts[2], "{} {}", parts[0], parts[1]);
                count += 1;
            }
        }
        assert_eq!(count, 237);
    }

    /// The commitment to a blob and the proofs of its cells, from one of the
    /// tests.
    fn official(test: &str) -> (Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
        let start = format!("verify_cell_kzg_proof_batch {test} true ");
        let tests = tests();
        let line = tests.lines().find(|line| line.starts_with(&start)).unwrap();
        let parts: Vec<&str> = line.split(' ').collect();
        let name = parts[5].strip_suffix("@0-127").unwrap();
        (blob(name), bytes(parts[3])[0].clone(), bytes(parts[6]))
    }

    #[test]
    fn checks_many_blobs_at_once() {
        let (mut blobs, mut commitments, mut proofs) = (Vec::new(), Vec::new(), Vec::new());
        for test in [
            "valid_2", "valid_3", "valid_4", "valid_6", "valid_2", "valid_1",
        ] {
            let (blob, commitment, its_proofs) = official(test);
            blobs.push(blob);
            commitments.push(commitment);
            proofs.extend(its_proofs);
        }
        assert_eq!(
            verify_blobs_by_cells(&blobs, &commitments, &proofs),
            Ok(true)
        );

        // Every part matters.
        proofs.swap(500, 501);
        assert_eq!(
            verify_blobs_by_cells(&blobs, &commitments, &proofs),
            Ok(false)
        );
        proofs.swap(500, 501);
        commitments.swap(1, 2);
        assert_eq!(
            verify_blobs_by_cells(&blobs, &commitments, &proofs),
            Ok(false)
        );
        commitments.swap(1, 2);
        blobs[3][BLOB_SIZE - 1] ^= 1;
        assert_eq!(
            verify_blobs_by_cells(&blobs, &commitments, &proofs),
            Ok(false)
        );
        blobs[3][0] = 0xff;
        let refused = Err(InvalidInput);
        assert_eq!(
            verify_blobs_by_cells(&blobs, &commitments, &proofs),
            refused
        );
        proofs.pop();
        assert_eq!(
            verify_blobs_by_cells(&blobs, &commitments, &proofs),
            refused
        );
    }

    /// Each point of the setup is the one before it times s.
    #[test]
    fn has_the_powers_of_the_setup() {
        let curves = Bls12381::new();
        let one = [1, 0, 0, 0];
        let points = POWERS_G1.map(|point| curves.read_compressed(&point).unwrap());
        assert_eq!(points[0], Some(curves.generator1()));
        for i in 1..CELL_VALUES {
            let (left, right) = (vec![(points[i - 1], one)], vec![(points[i], one)]);
            assert!(are_equal(&curves, &left, Power::One, &right), "power {i}");
        }
        // e([s^63]G1, [s]G2) = e(G1, [s^64]G2).
        let curve = curves.g1();
        let minus_one = curves.field.neg(&curves.field.one());
        let minus_g1 = points[0].map(|(x, y)| (x, curves.field.mul(&y, &minus_one)));
        assert!(curve.contains(&minus_g1.unwrap().0, &minus_g1.unwrap().1));
        let found = curves.product_is_one(&[
            (points[63], Some(curves.convert(&KZG_S_G2))),
            (minus_g1, Some(curves.convert(&S64_G2))),
        ]);
        assert_eq!(found, Ok(true));
    }

    #[test]
    fn adds_products_as_one_by_one() {
        let curves = Bls12381::new();
        let curve = curves.g1();
        let points = POWERS_G1.map(|point| curves.read_compressed(&point).unwrap());
        let mut number = [u64::MAX; 4];
        let mut terms = vec![(None, number)];
        let mut sum = curve.infinity();
        assert!(curve.is_infinity(&curve.sum_of_products(&terms)));
        for i in 0..200 {
            // Some points come twice with the same number.
            let point = points[i * 2 / 3 % 64];
            terms.push((point, number));
            let product = curve.mul(&curve.jacobian(&point), &number);
            sum = curve.add(&sum, &product);
            let found = curve.affine(&curve.sum_of_products(&terms));
            assert_eq!(found, curve.affine(&sum), "{i}");
            let by_tables = curve.affine(&curve.sum_by_tables(&terms, 256));
            assert_eq!(by_tables, curve.affine(&sum), "{i}");
            let by_digits = curve.affine(&curve.sum_by_digits(&terms, 256, 1 + i % 9));
            assert_eq!(by_digits, curve.affine(&sum), "{i}");
            if i % 2 == 0 {
                let bytes = [number[0].to_be_bytes(), number[3].to_be_bytes()].concat();
                number = from_be_bytes(&sha256(&bytes));
            }
        }
    }
}
