use {
    ark_ff::PrimeField,
    mavros_artifacts::{Goldilocks, MavrosField},
    provekit_backend_bn254::Bn254Field,
    provekit_backend_goldilocks::GoldilocksField,
    provekit_common::{Base, Ext, FieldHash},
    whir::algebra::fields::{Field64, Field64_3},
};

/// A proof field the Mavros VM can generate witnesses for.
///
/// The VM runs over the base field in its own element type, [`Self::Vm`]. The
/// extension is a vector space over the base, so a base-linear map applied to
/// extension values is that map applied to each coordinate.
pub trait MavrosProofField: FieldHash {
    /// The base field as the Mavros VM represents it.
    type Vm: MavrosField;

    /// Degree of the extension (challenge) field over the base field.
    const EXT_DEGREE: usize;

    fn base_from_vm(value: Self::Vm) -> Base<Self>;

    fn vm_from_base(value: Base<Self>) -> Self::Vm;

    /// Coordinate `index` of `value` in the basis
    /// [`Self::ext_from_coordinates`] uses.
    fn ext_coordinate(value: &Ext<Self>, index: usize) -> Self::Vm;

    /// The extension element whose coordinate `index`, for each index below
    /// [`Self::EXT_DEGREE`], is `coordinate(index)`.
    fn ext_from_coordinates(coordinate: impl Fn(usize) -> Self::Vm) -> Ext<Self>;
}

impl MavrosProofField for Bn254Field {
    type Vm = mavros_artifacts::Bn254;

    const EXT_DEGREE: usize = 1;

    fn base_from_vm(value: Self::Vm) -> Base<Self> {
        value
    }

    fn vm_from_base(value: Base<Self>) -> Self::Vm {
        value
    }

    fn ext_coordinate(value: &Ext<Self>, _index: usize) -> Self::Vm {
        *value
    }

    fn ext_from_coordinates(coordinate: impl Fn(usize) -> Self::Vm) -> Ext<Self> {
        coordinate(0)
    }
}

fn goldilocks_from_vm(value: Goldilocks) -> Field64 {
    Field64::from(value.value())
}

fn goldilocks_to_vm(value: Field64) -> Goldilocks {
    // The canonical integer is below the modulus, so `From<u64>` reduces nothing.
    Goldilocks::from(value.into_bigint().0[0])
}

impl MavrosProofField for GoldilocksField {
    type Vm = Goldilocks;

    const EXT_DEGREE: usize = 3;

    fn base_from_vm(value: Self::Vm) -> Base<Self> {
        goldilocks_from_vm(value)
    }

    fn vm_from_base(value: Base<Self>) -> Self::Vm {
        goldilocks_to_vm(value)
    }

    fn ext_coordinate(value: &Ext<Self>, index: usize) -> Self::Vm {
        goldilocks_to_vm([value.c0, value.c1, value.c2][index])
    }

    fn ext_from_coordinates(coordinate: impl Fn(usize) -> Self::Vm) -> Ext<Self> {
        Field64_3::new(
            goldilocks_from_vm(coordinate(0)),
            goldilocks_from_vm(coordinate(1)),
            goldilocks_from_vm(coordinate(2)),
        )
    }
}

#[cfg(test)]
mod tests {
    use {super::*, ark_ff::Field};

    #[test]
    fn goldilocks_elements_cross_unchanged() {
        for value in [0u64, 1, 7, 0xffff_ffff, 0xffff_ffff_0000_0000] {
            let vm = Goldilocks::from(value);
            let base = GoldilocksField::base_from_vm(vm);
            assert_eq!(base, Field64::from(value));
            assert_eq!(GoldilocksField::vm_from_base(base), vm);
        }
    }

    #[test]
    fn goldilocks_extension_is_its_coordinates() {
        let x = Field64_3::new(
            Field64::from(3u64),
            Field64::from(5u64),
            Field64::from(11u64),
        );
        let x = x.square() + x;
        let coordinates: Vec<_> = (0..GoldilocksField::EXT_DEGREE)
            .map(|index| GoldilocksField::ext_coordinate(&x, index))
            .collect();
        assert_eq!(
            GoldilocksField::ext_from_coordinates(|index| coordinates[index]),
            x
        );
    }
}
