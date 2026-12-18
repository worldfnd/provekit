use {
    anyhow::{ensure, Result},
    ark_ff::PrimeField,
    ark_std::Zero,
    provekit_common::{
        witness::{SpiceMemoryOperation, SpiceWitnesses},
        FieldElement,
    },
};

pub(crate) trait SpiceWitnessesSolver {
    fn solve(&self, witness: &mut [Option<FieldElement>], checked: bool) -> Result<()>;
}

/// Grows the memory for an unchecked solve, which can address past its end.
fn grow_memory_to(
    addr: usize,
    rv_final: &mut Vec<Option<FieldElement>>,
    rt_final: &mut Vec<usize>,
) {
    if addr >= rt_final.len() {
        rv_final.resize(addr + 1, Some(FieldElement::zero()));
        rt_final.resize(addr + 1, 0);
    }
}

impl SpiceWitnessesSolver for SpiceWitnesses {
    fn solve(&self, witness: &mut [Option<FieldElement>], checked: bool) -> Result<()> {
        debug_assert_eq!(
            self.initial_value_witnesses.len(),
            self.memory_length,
            "initial_value_witnesses length must equal memory_length"
        );

        // Read from actual witness indices (may be non-contiguous)
        let mut rv_final: Vec<Option<FieldElement>> = self
            .initial_value_witnesses
            .iter()
            .map(|&idx| witness[idx])
            .collect();
        let mut rt_final = vec![0; self.memory_length];
        for (mem_op_index, mem_op) in self.memory_operations.iter().enumerate() {
            match mem_op {
                SpiceMemoryOperation::Load(addr, value, read_timestamp) => {
                    let addr = witness[*addr].unwrap();
                    let addr_as_usize = addr.into_bigint().0[0] as usize;
                    ensure!(
                        !checked || addr_as_usize < self.memory_length,
                        "RAM Load: address {addr_as_usize} out of bounds for memory of size {}",
                        self.memory_length
                    );
                    grow_memory_to(addr_as_usize, &mut rv_final, &mut rt_final);
                    witness[*read_timestamp] =
                        Some(FieldElement::from(rt_final[addr_as_usize] as u64));
                    rv_final[addr_as_usize] = witness[*value];
                    rt_final[addr_as_usize] = mem_op_index + 1;
                }
                SpiceMemoryOperation::Store(addr, old_value, new_value, read_timestamp) => {
                    let addr = witness[*addr].unwrap();
                    let addr_as_usize = addr.into_bigint().0[0] as usize;
                    ensure!(
                        !checked || addr_as_usize < self.memory_length,
                        "RAM Store: address {addr_as_usize} out of bounds for memory of size {}",
                        self.memory_length
                    );
                    grow_memory_to(addr_as_usize, &mut rv_final, &mut rt_final);
                    witness[*old_value] = rv_final[addr_as_usize];
                    witness[*read_timestamp] =
                        Some(FieldElement::from(rt_final[addr_as_usize] as u64));
                    let new_value = witness[*new_value];
                    rv_final[addr_as_usize] = new_value;
                    rt_final[addr_as_usize] = mem_op_index + 1;
                }
            }
        }
        // Copy the final values and read timestamps into the witness vector
        for i in 0..self.memory_length {
            witness[self.rv_final_start + i] = rv_final[i];
            witness[self.rt_final_start + i] = Some(FieldElement::from(rt_final[i] as u64));
        }
        Ok(())
    }
}
