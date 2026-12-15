pub use crate::types::Memory;
use {
    crate::types::{MatrixDimensions, SparkMatrix},
    anyhow::{anyhow, Result},
    ark_ff::{AdditiveGroup, Field, Zero},
    provekit_backend_bn254::{FieldElement, TranscriptSponge, WhirConfig},
    provekit_common::utils::sumcheck::calculate_evaluations_over_boolean_hypercube_for_eq,
    whir::{
        algebra::linear_form::{LinearForm, MultilinearExtension},
        buffer::Buffer,
        transcript::VerifierState,
    },
};

/// 1/2 for BN254.
pub(crate) const HALF: FieldElement = ark_ff::MontFp!(
    "10944121435919637611123202872628637544274182200208017171849102093287904247809"
);

pub fn read_hint(
    arthur: &mut VerifierState<'_, TranscriptSponge>,
    label: &str,
) -> Result<FieldElement> {
    arthur
        .prover_hint()
        .map_err(|e| anyhow!("Failed to read {label} hint: {e}"))
}

pub fn read_hints<const N: usize>(
    arthur: &mut VerifierState<'_, TranscriptSponge>,
    label: &str,
) -> Result<[FieldElement; N]> {
    let hints: Vec<FieldElement> = arthur
        .prover_hints_vec(N)
        .map_err(|e| anyhow!("Failed to read {label} hint: {e}"))?;
    hints
        .try_into()
        .map_err(|_| anyhow!("Failed to read {label} hint: wrong count"))
}

/// Number of equally sized blocks a commitment to `count` vectors is split
/// into.
const fn batch_blocks(count: usize) -> usize {
    count.next_power_of_two()
}

/// The single vector `config` commits to for a batch of `vectors`: each vector
/// zero-padded to one block, the blocks concatenated, unused blocks zero.
pub(crate) fn batch_vector(
    config: &WhirConfig,
    vectors: &[&[FieldElement]],
) -> Buffer<FieldElement> {
    let size = config.params().size;
    let block_size = size / batch_blocks(vectors.len());
    let mut batch = vec![FieldElement::ZERO; size];
    for (block, vector) in batch.chunks_mut(block_size).zip(vectors) {
        block[..vector.len()].copy_from_slice(vector);
    }
    Buffer::from(batch)
}

/// Linear forms over the vector `config` commits to that evaluate the
/// multilinear extension of each of a batch's `count` vectors at each of
/// `points`. Ordered by point, then by vector.
///
/// Fixing the leading coordinates to the bits of a vector's index selects its
/// block, and the zero coordinates that follow select the unpadded prefix of
/// that block.
pub(crate) fn batch_forms(
    config: &WhirConfig,
    count: usize,
    points: &[&[FieldElement]],
) -> Vec<MultilinearExtension<FieldElement>> {
    let dimensions = config.params().size.trailing_zeros() as usize;
    let selector_bits = batch_blocks(count).trailing_zeros() as usize;
    let mut forms = Vec::with_capacity(points.len() * count);
    for point in points {
        for index in 0..count {
            let mut full = Vec::with_capacity(dimensions);
            full.extend((0..selector_bits).rev().map(|bit| {
                if (index >> bit) & 1 == 1 {
                    FieldElement::ONE
                } else {
                    FieldElement::ZERO
                }
            }));
            full.resize(dimensions - point.len(), FieldElement::ZERO);
            full.extend_from_slice(point);
            forms.push(MultilinearExtension::new(full));
        }
    }
    forms
}

/// Borrow linear forms as the trait objects WHIR opens against.
pub(crate) fn form_refs(
    forms: &[MultilinearExtension<FieldElement>],
) -> Vec<&dyn LinearForm<FieldElement>> {
    forms
        .iter()
        .map(|form| form as &dyn LinearForm<FieldElement>)
        .collect()
}

#[tracing::instrument(skip_all)]
pub fn alphas_from_spark(
    spark: &SparkMatrix,
    dims: &MatrixDimensions,
    alpha: &[FieldElement],
) -> [Vec<FieldElement>; 3] {
    let row_cnt = dims.num_rows / 2;
    let col_cnt = dims.num_cols / 2;

    let eq_alpha = calculate_evaluations_over_boolean_hypercube_for_eq(alpha, row_cnt);

    let mut a = vec![FieldElement::zero(); col_cnt];
    let mut b = vec![FieldElement::zero(); col_cnt];
    let mut c = vec![FieldElement::zero(); col_cnt];

    for i in 0..spark.coo.val.len() {
        let v = spark.coo.val[i];
        if v.is_zero() {
            continue;
        }
        let r = spark.coo.row[i];
        let col = spark.coo.col[i];
        if r < row_cnt && col < col_cnt {
            a[col] += v * eq_alpha[r];
        } else if r < row_cnt {
            b[col - col_cnt] += v * eq_alpha[r];
        } else {
            c[col - col_cnt] += v * eq_alpha[r - row_cnt];
        }
    }

    [a, b, c]
}

#[tracing::instrument(skip_all)]
pub fn calculate_memory(
    b: FieldElement,
    point_row: &[FieldElement],
    point_col: &[FieldElement],
) -> Memory {
    let row_point: Vec<_> = std::iter::once(b)
        .chain(point_row.iter().copied())
        .collect();
    let col_point: Vec<_> = std::iter::once(b)
        .chain(point_col.iter().copied())
        .collect();
    Memory {
        eq_rx: calculate_evaluations_over_boolean_hypercube_for_eq(
            &row_point,
            1 << row_point.len(),
        ),
        eq_ry: calculate_evaluations_over_boolean_hypercube_for_eq(
            &col_point,
            1 << col_point.len(),
        ),
    }
}
