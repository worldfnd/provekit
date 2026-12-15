use {
    crate::utils::workload_size,
    ark_ff::{Field, One, Zero},
    rayon::prelude::*,
    whir::{
        algebra::{
            embedding::Embedding,
            linear_form::{encode_tag, encode_vector, LinearForm},
            multilinear_extend,
        },
        buffer::{Buffer, BufferOps},
        transcript::{codecs::U64, Encoding},
    },
};

/// Append a `usize` as a fixed-width transcript integer.
fn encode_usize(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&U64(value as u64).encode());
}

/// Evaluate the multilinear extension of `evals` at `point`, reading only the
/// entries that its trailing zero-or-one coordinates select. A verifier asking
/// for single coefficients of a partly folded form evaluates at such points.
fn multilinear_extend_at<F: Field>(evals: &[F], point: &[F]) -> F {
    let free = point
        .iter()
        .rposition(|p| !(p.is_zero() || p.is_one()))
        .map_or(0, |last| last + 1);
    if free == point.len() {
        return multilinear_extend(evals, point);
    }
    let fixed = point[free..]
        .iter()
        .fold(0usize, |index, p| (index << 1) | usize::from(p.is_one()));
    let stride = 1usize << (point.len() - free);
    let selected: Vec<F> = evals.iter().skip(fixed).step_by(stride).copied().collect();
    multilinear_extend(&selected, &point[..free])
}

/// A covector that stores only a power-of-two prefix, with the rest
/// implicitly zero-padded to `domain_size`. Saves memory when the
/// covector is known to be zero beyond the prefix (e.g. R1CS alpha
/// weights that are zero-padded from witness_size to 2^m).
///
/// Implements whir's [`LinearForm`] so it can be passed directly to
/// `prove()` / `verify()` in place of a full-length `Covector`.
///
/// [`LinearForm`]: https://github.com/WizardOfMenlo/whir/blob/main/src/algebra/linear_form/mod.rs
pub struct PrefixCovector<F: Field> {
    /// The non-zero prefix. Length must be a power of two.
    vector:      Vec<F>,
    /// The full logical domain size (also a power of two, >= vector.len()).
    domain_size: usize,
}

impl<F: Field> PrefixCovector<F> {
    /// Create a new `PrefixCovector` from a prefix vector and domain size.
    ///
    /// # Panics
    ///
    /// Debug-asserts that both `vector.len()` and `domain_size` are powers of
    /// two, and that `domain_size >= vector.len()`.
    #[must_use]
    pub fn new(vector: Vec<F>, domain_size: usize) -> Self {
        debug_assert!(vector.len().is_power_of_two());
        debug_assert!(domain_size.is_power_of_two());
        assert!(
            domain_size >= vector.len(),
            "PrefixCovector: domain_size ({domain_size}) must be >= vector.len() ({})",
            vector.len()
        );
        Self {
            vector,
            domain_size,
        }
    }

    /// Access the underlying prefix vector.
    #[must_use]
    pub fn vector(&self) -> &[F] {
        &self.vector
    }

    /// Length of the non-zero prefix.
    #[must_use]
    pub fn len(&self) -> usize {
        self.vector.len()
    }

    /// Returns `true` if the prefix vector is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vector.is_empty()
    }
}

/// Layout: tag, domain size, prefix length, prefix elements.
impl<F: Field> Encoding for PrefixCovector<F> {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = Vec::new();
        encode_tag(&mut out, "provekit/prefix-covector");
        encode_usize(&mut out, self.domain_size);
        encode_vector(&mut out, &self.vector);
        out
    }
}

impl<F: Field> LinearForm<F> for PrefixCovector<F> {
    fn size(&self) -> usize {
        self.domain_size
    }

    fn mle_evaluate(&self, point: &[F]) -> F {
        let k = self.vector.len().trailing_zeros() as usize;
        let r = point.len() - k;
        let head_factor: F = point[..r].iter().map(|p| F::one() - p).product();
        if head_factor.is_zero() {
            return F::zero();
        }
        head_factor * multilinear_extend_at(&self.vector, &point[r..])
    }

    fn accumulate(&self, accumulator: &mut [F], scalar: F) {
        accumulator[..self.vector.len()]
            .par_iter_mut()
            .zip(&self.vector)
            .with_min_len(workload_size::<F>())
            .for_each(|(acc, &val)| *acc += scalar * val);
    }
}

/// A covector that is zero everywhere except at positions
/// `[offset .. offset + weights.len())` within a `domain_size`-length domain.
pub struct OffsetCovector<F: Field> {
    weights:     Vec<F>,
    offset:      usize,
    domain_size: usize,
}

impl<F: Field> OffsetCovector<F> {
    #[must_use]
    pub fn new(weights: Vec<F>, offset: usize, domain_size: usize) -> Self {
        debug_assert!(domain_size.is_power_of_two());
        assert!(
            offset + weights.len() <= domain_size,
            "OffsetCovector: offset ({offset}) + weights.len() ({}) exceeds domain_size \
             ({domain_size})",
            weights.len()
        );
        Self {
            weights,
            offset,
            domain_size,
        }
    }
}

/// Layout: tag, domain size, offset, weight count, weights.
impl<F: Field> Encoding for OffsetCovector<F> {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = Vec::new();
        encode_tag(&mut out, "provekit/offset-covector");
        encode_usize(&mut out, self.domain_size);
        encode_usize(&mut out, self.offset);
        encode_vector(&mut out, &self.weights);
        out
    }
}

impl<F: Field> LinearForm<F> for OffsetCovector<F> {
    fn size(&self) -> usize {
        self.domain_size
    }

    fn mle_evaluate(&self, point: &[F]) -> F {
        let n = point.len();
        let mut result = F::zero();
        for (i, &w) in self.weights.iter().enumerate() {
            if w.is_zero() {
                continue;
            }
            let idx = self.offset + i;
            // point[0] = MSB, matching whir's multilinear_extend convention
            let mut basis = F::one();
            for (k, pk) in point.iter().enumerate() {
                if (idx >> (n - 1 - k)) & 1 == 1 {
                    basis *= pk;
                } else {
                    basis *= F::one() - pk;
                }
            }
            result += w * basis;
        }
        result
    }

    fn accumulate(&self, accumulator: &mut [F], scalar: F) {
        for (acc, &w) in accumulator[self.offset..self.offset + self.weights.len()]
            .iter_mut()
            .zip(&self.weights)
        {
            *acc += scalar * w;
        }
    }
}

/// Expand each field element into `[1, x, x², …, x^{D-1}]`.
///
/// Used to build weight vectors for the spartan blinding polynomial
/// evaluation in both prover and verifier.
#[must_use]
pub fn expand_powers<const D: usize, F: Field>(values: &[F]) -> Vec<F> {
    let mut result = Vec::with_capacity(values.len() * D);
    for &value in values {
        let mut power = F::one();
        for _ in 0..D {
            result.push(power);
            power *= value;
        }
    }
    result
}

/// Create a public weight [`PrefixCovector`] from Fiat-Shamir randomness `x`.
///
/// Builds the vector `[1, x, x², …, x^{n-1}]` where `n = num_public_inputs +
/// 1`.
#[must_use]
pub fn make_public_weight<F: Field>(x: F, num_public_inputs: usize, m: usize) -> PrefixCovector<F> {
    let n = num_public_inputs + 1;
    let domain_size = 1 << m;
    let prefix_len = n.next_power_of_two().max(2);
    let mut public_weights = vec![F::zero(); prefix_len];

    let mut current_pow = F::one();
    for slot in public_weights.iter_mut().take(n) {
        *slot = current_pow;
        current_pow *= x;
    }

    PrefixCovector::new(public_weights, domain_size)
}

/// Collect `&dyn LinearForm` references to a slice of covectors.
#[must_use]
pub fn linear_form_refs<F: Field, W: LinearForm<F>>(weights: &[W]) -> Vec<&dyn LinearForm<F>> {
    weights.iter().map(|w| w as &dyn LinearForm<F>).collect()
}

/// Build [`PrefixCovector`] weights from alpha vectors, consuming the alphas.
///
/// Each alpha vector is padded to a power-of-two length (min 2) and wrapped
/// in a `PrefixCovector` with the given domain size `2^m`.
#[must_use]
pub fn build_prefix_covectors<const N: usize, F: Field>(
    m: usize,
    alphas: [Vec<F>; N],
) -> Vec<PrefixCovector<F>> {
    let domain_size = 1usize << m;
    alphas
        .into_iter()
        .map(|mut w| {
            let base_len = w.len().next_power_of_two().max(2);
            w.resize(base_len, F::zero());
            PrefixCovector::new(w, domain_size)
        })
        .collect()
}

/// Compute the public weight evaluation `⟨[1, x, x², …, x^N], poly[0..=N]⟩`
/// without allocating a [`PrefixCovector`]. Covers the R1CS constant at
/// position 0 and `num_public_inputs` public input positions.
#[must_use]
pub fn compute_public_eval<M: Embedding>(
    embedding: &M,
    x: M::Target,
    num_public_inputs: usize,
    polynomial: &Buffer<M::Source>,
) -> M::Target {
    let polynomial = polynomial.to_slice();
    let n = num_public_inputs + 1;
    let mut eval = M::Target::zero();
    let mut x_pow = M::Target::one();
    for &p in polynomial.iter().take(n) {
        eval += embedding.mixed_mul(x_pow, p);
        x_pow *= x;
    }
    eval
}

/// A covector with non-zero weights at arbitrary scattered positions within a
/// `domain_size`-length domain. Used for challenge binding where challenge
/// positions in w2 may not be contiguous.
pub struct SparseCovector<F: Field> {
    /// (position, weight) pairs.
    entries:     Vec<(usize, F)>,
    domain_size: usize,
}

impl<F: Field> SparseCovector<F> {
    /// Create a new `SparseCovector` from position-weight pairs.
    ///
    /// # Panics
    ///
    /// Asserts that `domain_size` is a power of two and all positions are
    /// within bounds.
    #[must_use]
    pub fn new(entries: Vec<(usize, F)>, domain_size: usize) -> Self {
        debug_assert!(domain_size.is_power_of_two());
        for &(pos, _) in &entries {
            assert!(
                pos < domain_size,
                "SparseCovector: position {pos} >= domain_size {domain_size}"
            );
        }
        Self {
            entries,
            domain_size,
        }
    }
}

/// Layout: tag, domain size, entry count, then each entry's position and
/// weight in the order given at construction.
impl<F: Field> Encoding for SparseCovector<F> {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = Vec::new();
        encode_tag(&mut out, "provekit/sparse-covector");
        encode_usize(&mut out, self.domain_size);
        encode_usize(&mut out, self.entries.len());
        for (position, weight) in &self.entries {
            encode_usize(&mut out, *position);
            weight
                .serialize_compressed(&mut out)
                .expect("writing to a Vec cannot fail");
        }
        out
    }
}

impl<F: Field> LinearForm<F> for SparseCovector<F> {
    fn size(&self) -> usize {
        self.domain_size
    }

    fn mle_evaluate(&self, point: &[F]) -> F {
        let n = point.len();
        let mut result = F::zero();
        for &(idx, w) in &self.entries {
            if w.is_zero() {
                continue;
            }
            let mut basis = F::one();
            for (k, pk) in point.iter().enumerate() {
                if (idx >> (n - 1 - k)) & 1 == 1 {
                    basis *= pk;
                } else {
                    basis *= F::one() - pk;
                }
            }
            result += w * basis;
        }
        result
    }

    fn accumulate(&self, accumulator: &mut [F], scalar: F) {
        for &(pos, w) in &self.entries {
            accumulator[pos] += scalar * w;
        }
    }
}

/// Create a challenge-binding weight [`SparseCovector`] from Fiat-Shamir
/// randomness `x`.
///
/// Places `[1, x, x², …]` at the given `challenge_offsets` positions within a
/// `2^m`-length domain.
#[must_use]
pub fn make_challenge_weight<F: Field>(
    x: F,
    challenge_offsets: &[usize],
    m: usize,
) -> SparseCovector<F> {
    let domain_size = 1 << m;
    let mut entries = Vec::with_capacity(challenge_offsets.len());
    let mut x_pow = F::one();
    for &offset in challenge_offsets {
        entries.push((offset, x_pow));
        x_pow *= x;
    }
    SparseCovector::new(entries, domain_size)
}

/// Compute the challenge weight evaluation
/// `⟨[1, x, x², …], poly[offsets[0]], poly[offsets[1]], …⟩` without
/// allocating a [`SparseCovector`].
#[must_use]
pub fn compute_challenge_eval<M: Embedding>(
    embedding: &M,
    x: M::Target,
    challenge_offsets: &[usize],
    polynomial: &Buffer<M::Source>,
) -> M::Target {
    let polynomial = polynomial.to_slice();
    let mut eval = M::Target::zero();
    let mut x_pow = M::Target::one();
    for &offset in challenge_offsets {
        eval += embedding.mixed_mul(x_pow, polynomial[offset]);
        x_pow *= x;
    }
    eval
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        ark_std::{One, Zero},
        whir::algebra::{fields::Field64 as FieldElement, multilinear_extend},
    };

    /// Build a full domain-size vector that is zero everywhere except at
    /// `[offset .. offset + weights.len())`.
    fn full_vector(
        weights: &[FieldElement],
        offset: usize,
        domain_size: usize,
    ) -> Vec<FieldElement> {
        let mut v = vec![FieldElement::zero(); domain_size];
        for (i, &w) in weights.iter().enumerate() {
            v[offset + i] = w;
        }
        v
    }

    /// Deterministic field elements for reproducible tests.
    fn fe(n: u64) -> FieldElement {
        FieldElement::from(n)
    }

    #[test]
    fn prefix_accumulation_preserves_existing_values_and_padding() {
        use whir::algebra::fields::Field64_3;

        let scalar = Field64_3::new(fe(2), fe(3), fe(5));
        for size in [4, 1 << 14] {
            let weights: Vec<_> = (0..size)
                .map(|i| Field64_3::new(fe(i as u64), fe(7), fe(11)))
                .collect();
            let mut expected = vec![scalar; 2 * size];
            let mut actual = expected.clone();
            for (acc, &weight) in expected.iter_mut().zip(&weights) {
                *acc += scalar * weight;
            }
            PrefixCovector::new(weights, 2 * size).accumulate(&mut actual, scalar);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn prefix_mle_at_points_with_bit_coordinates_matches_full_vector() {
        let weights: Vec<_> = (1..=16).map(fe).collect();
        let covector = PrefixCovector::new(weights.clone(), 64);
        let full = full_vector(&weights, 0, 64);
        let (zero, one) = (fe(0), fe(1));
        for point in [
            // No coordinate is a bit.
            vec![fe(2), fe(9), fe(3), fe(5), fe(7), fe(11)],
            // Trailing bits select every fourth entry.
            vec![zero, zero, fe(3), fe(5), one, zero],
            // A bit ahead of a free coordinate is not part of the selection.
            vec![zero, zero, fe(3), one, fe(7), one],
            // All bits: one entry inside the prefix, one outside it.
            vec![zero, zero, one, zero, one, one],
            vec![zero, one, one, zero, one, one],
            // Free padding coordinates.
            vec![fe(2), fe(9), zero, one, zero, zero],
        ] {
            assert_eq!(
                covector.mle_evaluate(&point),
                multilinear_extend(&full, &point)
            );
        }
    }

    #[test]
    fn mle_evaluate_matches_full_vector() {
        let domain_size = 16; // 2^4
        let offset = 5;
        let weights = vec![fe(7), fe(3), fe(11)];
        let point = vec![fe(2), fe(5), fe(13), fe(17)];

        let covector = OffsetCovector::new(weights.clone(), offset, domain_size);
        let full = full_vector(&weights, offset, domain_size);

        let expected = multilinear_extend(&full, &point);
        let actual = covector.mle_evaluate(&point);

        assert_eq!(actual, expected);
    }

    #[test]
    fn mle_evaluate_offset_zero_matches_prefix() {
        // With offset=0, OffsetCovector should give the same result as
        // evaluating a full vector with a non-zero prefix.
        let domain_size = 8; // 2^3
        let weights = vec![fe(1), fe(2), fe(3), fe(4)];
        let point = vec![fe(7), fe(11), fe(13)];

        let covector = OffsetCovector::new(weights.clone(), 0, domain_size);
        let full = full_vector(&weights, 0, domain_size);

        let expected = multilinear_extend(&full, &point);
        let actual = covector.mle_evaluate(&point);

        assert_eq!(actual, expected);
    }

    #[test]
    fn mle_evaluate_at_end_of_domain() {
        // Weights placed at the very end of the domain.
        let domain_size = 8;
        let weights = vec![fe(42), fe(99)];
        let offset = 6; // positions 6, 7 in an 8-element domain
        let point = vec![fe(3), fe(5), fe(7)];

        let covector = OffsetCovector::new(weights.clone(), offset, domain_size);
        let full = full_vector(&weights, offset, domain_size);

        let expected = multilinear_extend(&full, &point);
        let actual = covector.mle_evaluate(&point);

        assert_eq!(actual, expected);
    }

    #[test]
    fn mle_evaluate_single_weight() {
        // Single non-zero weight — Lagrange basis for one index.
        let domain_size = 4; // 2^2
        let weights = vec![fe(1)];
        let point = vec![fe(3), fe(7)];

        for offset in 0..4 {
            let covector = OffsetCovector::new(weights.clone(), offset, domain_size);
            let full = full_vector(&weights, offset, domain_size);

            let expected = multilinear_extend(&full, &point);
            let actual = covector.mle_evaluate(&point);

            assert_eq!(actual, expected, "failed for offset={offset}");
        }
    }

    #[test]
    fn mle_evaluate_skips_zero_weights() {
        // Zero weights should not contribute to the result.
        let domain_size = 8;
        let weights = vec![fe(0), fe(5), fe(0)];
        let offset = 2;
        let point = vec![fe(3), fe(7), fe(11)];

        let covector = OffsetCovector::new(weights.clone(), offset, domain_size);
        let full = full_vector(&weights, offset, domain_size);

        let expected = multilinear_extend(&full, &point);
        let actual = covector.mle_evaluate(&point);

        assert_eq!(actual, expected);
    }

    #[test]
    fn accumulate_writes_correct_positions() {
        let domain_size = 16;
        let offset = 5;
        let weights = vec![fe(7), fe(3), fe(11)];
        let scalar = fe(4);

        let covector = OffsetCovector::new(weights.clone(), offset, domain_size);
        let mut accumulator = vec![FieldElement::zero(); domain_size];
        covector.accumulate(&mut accumulator, scalar);

        for i in 0..domain_size {
            if i >= offset && i < offset + weights.len() {
                assert_eq!(
                    accumulator[i],
                    scalar * weights[i - offset],
                    "mismatch at position {i}"
                );
            } else {
                assert_eq!(
                    accumulator[i],
                    FieldElement::zero(),
                    "expected zero at position {i}"
                );
            }
        }
    }

    #[test]
    fn accumulate_adds_to_existing_values() {
        let domain_size = 8;
        let offset = 2;
        let weights = vec![fe(3), fe(5)];
        let scalar = fe(2);

        let covector = OffsetCovector::new(weights.clone(), offset, domain_size);
        let mut accumulator = vec![fe(100); domain_size];
        covector.accumulate(&mut accumulator, scalar);

        assert_eq!(accumulator[0], fe(100));
        assert_eq!(accumulator[1], fe(100));
        assert_eq!(accumulator[2], fe(100) + scalar * fe(3));
        assert_eq!(accumulator[3], fe(100) + scalar * fe(5));
        assert_eq!(accumulator[4], fe(100));
    }

    #[test]
    fn mle_and_accumulate_are_consistent() {
        // For a given covector v and polynomial p (as full vector),
        // dot(v_full, p) should equal mle_evaluate(point) when p = basis,
        // but more practically: accumulate followed by dot should give
        // the same linear combination as the mle on random-ish points.
        let domain_size = 8;
        let offset = 3;
        let weights = vec![fe(2), fe(7), fe(13)];

        let covector = OffsetCovector::new(weights.clone(), offset, domain_size);

        // Build the full weight vector via accumulate
        let mut full_weights = vec![FieldElement::zero(); domain_size];
        covector.accumulate(&mut full_weights, FieldElement::one());

        // Verify it matches the expected sparse layout
        let expected_full = full_vector(&weights, offset, domain_size);
        assert_eq!(full_weights, expected_full);

        // Now verify MLE evaluation consistency: the MLE of the accumulated
        // vector should equal what mle_evaluate returns.
        let point = vec![fe(5), fe(11), fe(17)];
        let mle_from_full = multilinear_extend(&full_weights, &point);
        let mle_from_covector = covector.mle_evaluate(&point);

        assert_eq!(mle_from_full, mle_from_covector);
    }

    #[test]
    fn encodings_bind_the_form_type_and_its_placement() {
        let weights = vec![fe(1), fe(2)];
        let prefix = PrefixCovector::new(weights.clone(), 8).encode();
        let wider = PrefixCovector::new(weights.clone(), 16).encode();
        let offset_zero = OffsetCovector::new(weights.clone(), 0, 8).encode();
        let offset_two = OffsetCovector::new(weights.clone(), 2, 8).encode();
        let sparse = SparseCovector::new(vec![(0, fe(1)), (1, fe(2))], 8).encode();
        let sparse_moved = SparseCovector::new(vec![(0, fe(1)), (5, fe(2))], 8).encode();
        let all = [prefix, wider, offset_zero, offset_two, sparse, sparse_moved];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(all[0], PrefixCovector::new(weights, 8).encode());
    }

    #[test]
    fn size_returns_domain_size() {
        let covector = OffsetCovector::new(vec![fe(1)], 3, 16);
        assert_eq!(covector.size(), 16);
    }

    #[test]
    #[should_panic(expected = "exceeds domain_size")]
    fn new_panics_on_out_of_bounds() {
        // offset + weights.len() = 7 + 2 = 9 > 8
        let _ = OffsetCovector::new(vec![fe(1), fe(2)], 7, 8);
    }

    fn sparse_full_vector(
        entries: &[(usize, FieldElement)],
        domain_size: usize,
    ) -> Vec<FieldElement> {
        let mut v = vec![FieldElement::zero(); domain_size];
        for &(pos, w) in entries {
            v[pos] = w;
        }
        v
    }

    #[test]
    fn sparse_mle_evaluate_matches_full_vector() {
        let domain_size = 16;
        let entries = vec![(2, fe(7)), (5, fe(3)), (11, fe(13))];
        let point = vec![fe(2), fe(5), fe(13), fe(17)];

        let covector = SparseCovector::new(entries.clone(), domain_size);
        let full = sparse_full_vector(&entries, domain_size);

        let expected = multilinear_extend(&full, &point);
        let actual = covector.mle_evaluate(&point);
        assert_eq!(actual, expected);
    }

    #[test]
    fn sparse_accumulate_writes_correct_positions() {
        let domain_size = 16;
        let entries = vec![(2, fe(7)), (5, fe(3)), (11, fe(13))];
        let scalar = fe(4);

        let covector = SparseCovector::new(entries.clone(), domain_size);
        let mut accumulator = vec![FieldElement::zero(); domain_size];
        covector.accumulate(&mut accumulator, scalar);

        let expected = sparse_full_vector(&entries, domain_size);
        for i in 0..domain_size {
            assert_eq!(accumulator[i], scalar * expected[i], "mismatch at {i}");
        }
    }

    #[test]
    fn sparse_mle_and_accumulate_are_consistent() {
        let domain_size = 8;
        let entries = vec![(1, fe(5)), (3, fe(11)), (6, fe(7))];

        let covector = SparseCovector::new(entries.clone(), domain_size);

        let mut full_weights = vec![FieldElement::zero(); domain_size];
        covector.accumulate(&mut full_weights, FieldElement::one());
        assert_eq!(full_weights, sparse_full_vector(&entries, domain_size));

        let point = vec![fe(3), fe(7), fe(11)];
        let mle_from_full = multilinear_extend(&full_weights, &point);
        let mle_from_covector = covector.mle_evaluate(&point);
        assert_eq!(mle_from_full, mle_from_covector);
    }

    #[test]
    #[should_panic(expected = "position 8 >= domain_size 8")]
    fn sparse_panics_on_out_of_bounds() {
        let _ = SparseCovector::new(vec![(8, fe(1))], 8);
    }

    #[test]
    fn compute_challenge_eval_matches_weight() {
        let offsets = vec![1, 5, 11];
        let x = fe(7);

        let mut poly = vec![FieldElement::zero(); 16];
        poly[1] = fe(42);
        poly[5] = fe(99);
        poly[11] = fe(17);
        let poly = Buffer::from(poly);

        let embedding = whir::algebra::embedding::Identity::<FieldElement>::new();
        let eval = compute_challenge_eval(&embedding, x, &offsets, &poly);
        let expected = fe(42) + fe(7) * fe(99) + fe(49) * fe(17);
        assert_eq!(eval, expected);
    }
}
