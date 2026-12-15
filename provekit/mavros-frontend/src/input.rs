use {
    crate::MavrosProofField,
    anyhow::{anyhow, bail, ensure, Context, Result},
    mavros_artifacts::MavrosField,
    mavros_noirc_abi::{
        bytes::{self, Value},
        input_parser::Format,
        Abi, AbiType, Sign,
    },
    noir_bigint::{BigInt, BigUint},
    std::{fs, path::Path},
};

/// The widest limb the VM holds in one host word.
const HOST_LIMB_BITS: usize = u64::BITS as usize;

/// The entry blob of the program whose ABI is `abi_json`, read from the input
/// file at `path`, and the return value the file declares, if any. Both are in
/// the VM's field, laid out as Mavros lays them out.
pub fn read_inputs<P: MavrosProofField>(
    abi_json: &str,
    path: &Path,
) -> Result<(Vec<P::Vm>, Option<Vec<P::Vm>>)> {
    let abi: Abi =
        serde_json::from_str(abi_json).context("while decoding the ABI in the prover key")?;
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    let Some(format) = Format::from_ext(extension) else {
        bail!("unsupported input extension: {extension}");
    };
    let source = fs::read_to_string(path)
        .with_context(|| format!("while reading inputs from {}", path.display()))?;
    let inputs = bytes::parse(&format, &source, &abi)
        .map_err(|error| anyhow!("{error}"))
        .with_context(|| format!("while parsing inputs from {}", path.display()))?;
    bytes::encode_params(&abi, &inputs.params).map_err(|error| anyhow!("parameters: {error}"))?;

    let mut params = Vec::new();
    for (param, value) in abi.parameters.iter().zip(&inputs.params) {
        push_elements::<P::Vm>(&param.typ, value, &mut params)?;
    }

    let declared = match (&abi.return_type, &inputs.ret) {
        (Some(return_type), Some(value)) => {
            bytes::encode_return(&abi, value).map_err(|error| anyhow!("{error}"))?;
            let mut elements = Vec::new();
            push_elements::<P::Vm>(&return_type.abi_type, value, &mut elements)?;
            Some(elements)
        }
        _ => None,
    };
    Ok((params, declared))
}

/// The widest integer whose every value is a distinct element of `F`.
fn widest_injective_bits<F: MavrosField>() -> usize {
    F::CONFIG.field_bit_size() as usize - 1
}

/// The width of the limbs Mavros cuts an integer into when one element cannot
/// carry it: the widest power of two whose doubled width is still injective.
fn witness_limb_bits<F: MavrosField>() -> usize {
    let widest = widest_injective_bits::<F>();
    let mut limb_bits = HOST_LIMB_BITS;
    while 2 * limb_bits > widest {
        limb_bits /= 2;
    }
    limb_bits
}

/// Appends the elements of `value`, a value of `abi_type` that the byte codec
/// accepts: an integer as its two's complement bit pattern at its width (as
/// little-endian limbs when one element cannot carry it), a boolean as `0` or
/// `1`, a string as one element per byte.
fn push_elements<F: MavrosField>(
    abi_type: &AbiType,
    value: &Value,
    out: &mut Vec<F>,
) -> Result<()> {
    match (abi_type, value) {
        (AbiType::Integer { sign, width }, Value::Int(value)) => {
            let width = *width as usize;
            let pattern = match (sign, value.sign()) {
                (Sign::Signed, noir_bigint::Sign::Minus) => (BigInt::from(1u8) << width) + value,
                _ => value.clone(),
            };
            let pattern = pattern
                .to_biguint()
                .context("the byte codec holds an integer to its width")?;
            let element = |pattern: &BigUint| {
                F::try_from_canonical_limbs(&pattern.to_u64_digits())
                    .context("an injective width is below the modulus")
            };
            if width > widest_injective_bits::<F>() {
                let limb_bits = witness_limb_bits::<F>();
                let mut low = 0;
                while low < width {
                    let limb_width = (width - low).min(limb_bits);
                    let limb = (&pattern >> low) & ((BigUint::from(1u8) << limb_width) - 1u8);
                    out.push(element(&limb)?);
                    low += limb_width;
                }
            } else {
                out.push(element(&pattern)?);
            }
        }
        (AbiType::Boolean, Value::Bool(value)) => out.push(F::from(u64::from(*value))),
        (AbiType::String { .. }, Value::Str(string)) => {
            out.extend(string.iter().map(|byte| F::from(u64::from(*byte))));
        }
        (AbiType::Array { typ, .. }, Value::Seq(elements)) => {
            for element in elements {
                push_elements(typ, element, out)?;
            }
        }
        (AbiType::Struct { fields, .. }, Value::Seq(values)) => {
            ensure!(
                fields.len() == values.len(),
                "a struct value has one entry per field"
            );
            for ((_, typ), value) in fields.iter().zip(values) {
                push_elements(typ, value, out)?;
            }
        }
        (AbiType::Tuple { fields }, Value::Seq(values)) => {
            ensure!(
                fields.len() == values.len(),
                "a tuple value has one entry per field"
            );
            for (typ, value) in fields.iter().zip(values) {
                push_elements(typ, value, out)?;
            }
        }
        _ => bail!("the byte codec accepted a value that does not match its ABI type"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        mavros_artifacts::{Bn254, Goldilocks},
    };

    #[test]
    fn limb_widths_match_mavros() {
        assert_eq!(widest_injective_bits::<Bn254>(), 253);
        assert_eq!(witness_limb_bits::<Bn254>(), 64);
        assert_eq!(widest_injective_bits::<Goldilocks>(), 63);
        assert_eq!(witness_limb_bits::<Goldilocks>(), 16);
    }

    #[test]
    fn a_u64_is_four_limbs_on_goldilocks_and_one_element_on_bn254() {
        let typ = AbiType::Integer {
            sign:  Sign::Unsigned,
            width: 64,
        };
        let value = Value::Int(BigInt::from(0x0123_4567_89ab_cdefu64));

        let mut goldilocks = Vec::<Goldilocks>::new();
        push_elements(&typ, &value, &mut goldilocks).unwrap();
        let limbs: Vec<u64> = goldilocks.iter().map(|limb| limb.value()).collect();
        assert_eq!(limbs, [0xcdef, 0x89ab, 0x4567, 0x0123]);

        let mut bn254 = Vec::<Bn254>::new();
        push_elements(&typ, &value, &mut bn254).unwrap();
        assert_eq!(bn254, [Bn254::from(0x0123_4567_89ab_cdefu64)]);
    }
}
