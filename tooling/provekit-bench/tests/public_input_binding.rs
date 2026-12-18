use {
    ark_ff::{AdditiveGroup, Field},
    provekit_common::{
        FieldElement, PublicInputs, TranscriptSponge, WhirR1CSProof, WhirR1CSScheme, R1CS,
    },
    provekit_prover::WhirR1CSProver,
    provekit_r1cs_compiler::WhirR1CSSchemeBuilder,
    provekit_verifier::WhirR1CSVerifier,
    whir::transcript::{Encoding, ProverState, VerifierMessage},
};

const CASES: [bool; 2] = [false, true];

fn prove(
    pair: bool,
    num_public_inputs: usize,
    constant: FieldElement,
    public: &PublicInputs,
) -> (R1CS, WhirR1CSScheme, WhirR1CSProof) {
    provekit_common::register_ntt();
    let mut witness = vec![constant, FieldElement::from(3u64), FieldElement::from(7u64)];
    let w1_size = witness.len();
    let mut r1cs = R1CS::new();
    r1cs.add_witnesses(w1_size + usize::from(pair));
    r1cs.num_public_inputs = num_public_inputs;
    // Both zero and one satisfy these matrices (`w[0] * w[0] = w[0]`).
    // The public claim must bind witness[0] to one.
    for _ in 0..2 {
        r1cs.add_constraint(&[(FieldElement::ONE, 0)], &[(FieldElement::ONE, 0)], &[(
            FieldElement::ONE,
            0,
        )]);
    }
    let scheme = WhirR1CSScheme::new_for_r1cs(
        &r1cs,
        w1_size,
        usize::from(pair),
        if pair { vec![0] } else { vec![] },
        num_public_inputs > 0,
    )
    .expect("valid WHIR scheme");
    let instance = public.hash_bytes();
    let ds = scheme.create_domain_separator().instance(&instance);
    let mut prover = ProverState::<TranscriptSponge>::new(&ds);
    let mut commitments = vec![scheme
        .commit(
            &mut prover,
            r1cs.num_witnesses(),
            r1cs.num_constraints(),
            witness.clone(),
            true,
        )
        .unwrap()];
    if pair {
        let challenge: FieldElement = prover.verifier_message();
        witness.push(challenge);
        commitments.push(
            scheme
                .commit(
                    &mut prover,
                    r1cs.num_witnesses(),
                    r1cs.num_constraints(),
                    vec![challenge],
                    false,
                )
                .unwrap(),
        );
    }
    let proof = scheme
        .prove(prover, r1cs.clone(), commitments, witness, public)
        .expect("proving must succeed so each rejection tests the verifier");
    (r1cs, scheme, proof)
}

#[test]
fn constant_one_is_bound_without_public_inputs() {
    let public = PublicInputs::new();
    for pair in CASES {
        let (r1cs, scheme, proof) = prove(pair, 0, FieldElement::ZERO, &public);
        let err = scheme
            .verify(&proof, &public, &r1cs)
            .expect_err(&format!("invalid constant must fail: pair={pair}"));
        assert!(
            err.to_string()
                .contains("Public input binding check failed"),
            "rejected for unexpected reason (pair={pair}): {err:#}"
        );
    }
}

#[test]
fn spoofed_public_eval_hint_is_rejected_by_whir() {
    let public = PublicInputs::new();
    let zero_encoded = FieldElement::ZERO.encode();
    let one_encoded = FieldElement::ONE.encode();
    let zero_bytes: &[u8] = zero_encoded.as_ref();
    let one_bytes: &[u8] = one_encoded.as_ref();
    let elem_len = one_bytes.len();

    for pair in CASES {
        let (r1cs, scheme, mut proof) = prove(pair, 0, FieldElement::ZERO, &public);
        // Hint layout before WHIR: blinding_eval (1), alpha evals (3 or 6), public_eval
        // (1).
        let offset = if pair { 7 * elem_len } else { 4 * elem_len };
        assert_eq!(
            &proof.hints[offset..offset + elem_len],
            zero_bytes,
            "public_eval hint slot mismatch (pair={pair})"
        );
        // Spoof the hint to the verifier's expected value so the early check passes;
        // WHIR must still reject the forged witness commitment.
        proof.hints[offset..offset + elem_len].copy_from_slice(one_bytes);

        let err = scheme.verify(&proof, &public, &r1cs).expect_err(&format!(
            "spoofed public_eval hint must still fail in WHIR: pair={pair}"
        ));
        assert!(
            err.to_string().contains("WHIR verification failed"),
            "rejected for unexpected reason (pair={pair}): {err:#}"
        );
    }
}

#[test]
fn forged_public_input_is_rejected() {
    let forged = PublicInputs::from_vec(vec![FieldElement::from(99u64)]);
    for pair in CASES {
        let (r1cs, scheme, proof) = prove(pair, 1, FieldElement::ONE, &forged);
        let err = scheme
            .verify(&proof, &forged, &r1cs)
            .expect_err(&format!("forged public input must fail: pair={pair}"));
        assert!(
            err.to_string()
                .contains("Public input binding check failed"),
            "rejected for unexpected reason (pair={pair}): {err:#}"
        );
    }
}

#[test]
fn public_input_count_must_match_r1cs() {
    // Use matching inputs for proving and verification to avoid a transcript hash
    // mismatch.
    for inputs in [vec![], vec![
        FieldElement::from(3u64),
        FieldElement::from(7u64),
    ]] {
        let public = PublicInputs::from_vec(inputs);
        for pair in CASES {
            let (r1cs, scheme, proof) = prove(pair, 1, FieldElement::ONE, &public);
            let err = scheme.verify(&proof, &public, &r1cs).expect_err(&format!(
                "wrong public input count must fail: pair={pair}, count={}",
                public.len()
            ));
            assert!(
                err.to_string().contains("Public input count mismatch"),
                "rejected for unexpected reason (pair={pair}, count={}): {err:#}",
                public.len()
            );
        }
    }
}

#[test]
fn valid_constant_and_public_inputs_verify() {
    for inputs in [vec![], vec![FieldElement::from(3u64)]] {
        let public = PublicInputs::from_vec(inputs);
        for pair in CASES {
            let (r1cs, scheme, proof) = prove(pair, public.len(), FieldElement::ONE, &public);
            scheme.verify(&proof, &public, &r1cs).unwrap_or_else(|err| {
                panic!(
                    "valid proof must verify (pair={pair}, count={}): {err:#}",
                    public.len()
                )
            });
        }
    }
}

#[test]
fn public_inputs_cannot_exceed_w1_size() {
    let public = PublicInputs::from_vec(vec![FieldElement::from(3u64)]);
    let (mut r1cs, mut scheme, proof) = prove(false, 1, FieldElement::ONE, &public);

    let oversized = PublicInputs::from_vec(vec![FieldElement::ONE; scheme.w1_size]);
    r1cs.num_public_inputs = scheme.w1_size;
    scheme.r1cs_hash = r1cs.hash();

    let err = scheme
        .verify(&proof, &oversized, &r1cs)
        .expect_err("public inputs reaching w1_size must fail");
    assert!(
        err.to_string()
            .contains("Constant and public inputs exceed w1_size"),
        "rejected for unexpected reason: {err:#}"
    );
}
