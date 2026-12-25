/// Executable for profiling NTT
use {ark_bn254::Fr, reed_solomon::ark_interleaved::ntt_nr_ark, std::hint::black_box};

fn main() {
    rayon::ThreadPoolBuilder::new().build_global().unwrap();

    let mut input = vec![Fr::from(1); 2_usize.pow(24)];
    let codeword_size = input.len();
    ntt_nr_ark(&mut input, codeword_size, 1);
    black_box(input);
}
